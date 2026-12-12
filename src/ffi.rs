use super::*;
use std::{
    ffi::{CStr, c_char},
    ptr,
    sync::mpsc::{self, Receiver},
};
use tokio::sync::oneshot;
const ORIGIN: Option<&str> = option_env!("TESSERA_PROVIDER");
#[unsafe(no_mangle)]
pub extern "C" fn tessera_capabilities_v1() -> u32 {
    if cfg!(target_os = "macos") && ORIGIN.is_some_and(|p| provider(p).is_ok()) {
        3
    } else {
        0
    }
}
pub struct TesseraJob {
    result: Receiver<Result<Zeroizing<Vec<u8>>>>,
    cancel: Option<oneshot::Sender<()>>,
}
/// # Safety
/// Paths must be valid NUL-terminated strings until this call returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tessera_start_v1(
    command: u32,
    database: *const c_char,
    kit: *const c_char,
) -> *mut TesseraJob {
    if tessera_capabilities_v1() == 0
        || !(1..=6).contains(&command)
        || database.is_null()
        || kit.is_null()
    {
        return ptr::null_mut();
    }
    // SAFETY: caller supplies valid borrowed C strings. No pointer escapes the call.
    let (db, file) = unsafe { (CStr::from_ptr(database), CStr::from_ptr(kit)) };
    let (Ok(db), Ok(file)) = (db.to_str(), file.to_str()) else {
        return ptr::null_mut();
    };
    if db.len() > 4096 || file.len() > 4096 {
        return ptr::null_mut();
    }
    let (db, file) = (db.to_owned(), file.to_owned());
    let (sender, result) = mpsc::channel();
    let (cancel, stop) = oneshot::channel();
    if std::thread::Builder::new()
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            rt.block_on(async move {
                tokio::select! {biased;
                _=stop=>{},
                v=execute(command,&db,&file)=>{let _=sender.send(v);}
                }
            });
        })
        .is_err()
    {
        return ptr::null_mut();
    }
    Box::into_raw(Box::new(TesseraJob {
        result,
        cancel: Some(cancel),
    }))
}
/// # Safety
/// Job must be live and exclusively accessed. Output must be writable for capacity bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tessera_poll_v1(
    job: *mut TesseraJob,
    output: *mut u8,
    capacity: usize,
) -> i32 {
    if job.is_null() || output.is_null() {
        return -1;
    }
    // SAFETY: caller holds the unique live job handle until release.
    let job = unsafe { &mut *job };
    match job.result.try_recv() {
        Err(mpsc::TryRecvError::Empty) => 0,
        Ok(Ok(b)) if b.len() <= capacity && b.len() <= 16384 => {
            // SAFETY: checked destination capacity. Source is an SDK-owned allocation.
            unsafe { ptr::copy_nonoverlapping(b.as_ptr(), output, b.len()) };
            b.len() as i32
        }
        Ok(Err(Denied)) => -2,
        Ok(Err(Storage)) => -3,
        Ok(Err(Offline)) => -4,
        Ok(Err(Unsupported)) => -5,
        Ok(Err(Conflict)) => -6,
        _ => -1,
    }
}
/// # Safety
/// Pass a previously returned job exactly once. No concurrent polling.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tessera_release_v1(job: *mut TesseraJob) {
    if !job.is_null() {
        // SAFETY: this consumes the unique allocation returned by start.
        let mut job = unsafe { Box::from_raw(job) };
        if let Some(stop) = job.cancel.take() {
            let _ = stop.send(());
        }
    }
}
#[cfg(not(target_os = "macos"))]
async fn execute(_: u32, _: &str, _: &str) -> Result<Zeroizing<Vec<u8>>> {
    Err(Unsupported)
}
#[cfg(target_os = "macos")]
fn kit_file(file: &str, write: Option<&str>) -> Result<Zeroizing<String>> {
    use std::{
        fs::OpenOptions,
        io::{Read, Seek, Write},
        os::unix::fs::OpenOptionsExt,
    };
    let path = std::path::Path::new(file);
    if !path.is_absolute() || path.is_symlink() {
        return Err(Storage);
    }
    let mut f = OpenOptions::new()
        .read(true)
        .write(write.is_some())
        .create_new(write.is_some())
        .mode(0o600)
        .open(path)
        .map_err(|_| Storage)?;
    if !f.metadata().map_err(|_| Storage)?.is_file() {
        return Err(Storage);
    }
    if let Some(s) = write {
        f.write_all(s.as_bytes())
            .and_then(|_| f.sync_all())
            .and_then(|_| f.rewind())
            .map_err(|_| Storage)?;
        std::fs::File::open(path.parent().ok_or(Storage)?)
            .and_then(|d| d.sync_all())
            .map_err(|_| Storage)?;
    }
    let mut s = Zeroizing::new(String::with_capacity(1025));
    f.take(1025).read_to_string(&mut s).map_err(|_| Storage)?;
    if s.len() > 1024 {
        return Err(Invalid);
    }
    Ok(s)
}
#[cfg(target_os = "macos")]
async fn execute(op: u32, db: &str, file: &str) -> Result<Zeroizing<Vec<u8>>> {
    use client::{Client, Https, ServiceRequest as Req, ServiceResponse as Res};
    use serde_json::json;
    let p = ORIGIN.ok_or(Unsupported)?;
    let store = store::Store::open(db.as_ref(), p, &mut store::MacKeychain)?;
    let mut c = Client::open(p, Https::new()?, store)?;
    if op == 1 {
        let draft = c.prepare()?;
        let read = kit_file(file, Some(&draft.export()))?;
        c.commit_draft(draft, &read)?;
    }
    if op == 2 {
        let kit = Kit::parse(p, &kit_file(file, None)?)?;
        c.recover_and_revoke_all(&kit).await?
    } else {
        c.resume().await?
    }
    if op == 4 {
        let k = c.replacement()?;
        let read = kit_file(file, Some(&k.export()))?;
        c.rotate(k, &read).await?
    }
    let chain = c.membership().ok_or(Denied)?;
    let mut v = json!({"device":encode(&c.device().ok_or(Denied)?),"generation":chain.generation,"rights":chain.device(c.device().ok_or(Denied)?,0)?.rights});
    let request = match op {
        5 => Req::Checkout,
        6 => Req::Portal,
        _ => Req::Entitlements,
    };
    match c.service(request).await {
        Ok(Res::Entitlement { capability, active }) => {
            v["capability"] = json!(capability);
            v["active"] = json!(active);
        }
        Ok(Res::HostedUrl(url)) => v["url"] = json!(url),
        Err(_) if op <= 4 => v["unavailable"] = json!(true),
        Err(e) => return Err(e),
    }
    Ok(Zeroizing::new(serde_json::to_vec(&v).map_err(|_| Invalid)?))
}
