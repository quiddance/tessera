use super::*;
#[cfg(tessera_platform)]
use crate::operation::Stage;
use crate::operation::{self, Outcome};
use std::{
    ffi::{CStr, c_char},
    ptr,
    sync::mpsc::{self, Receiver},
};
use tokio::sync::oneshot;
#[cfg(tessera_platform)]
mod kit;
#[cfg(tessera_platform)]
pub(crate) mod management;
#[cfg(tessera_platform)]
pub use management::tessera_manage_v1;

#[cfg(not(tessera_platform))]
#[cfg_attr(not(tessera_service_only), unsafe(no_mangle))]
pub extern "C" fn tessera_manage_v1(
    _: u32,
    _: *const c_char,
    _: *const c_char,
    _: *const c_char,
    _: *const c_char,
    _: u32,
) -> *mut TesseraJob {
    ptr::null_mut()
}
#[cfg(tessera_platform)]
use kit::kit_file;

#[cfg(all(tessera_platform, not(target_os = "macos")))]
const APP: Option<&str> = option_env!("TESSERA_APP_ID");

fn configured() -> bool {
    #[cfg(all(tessera_platform, not(target_os = "macos")))]
    return APP.is_some_and(store::desktop::valid_app);
    #[cfg(any(not(tessera_platform), target_os = "macos"))]
    cfg!(target_os = "macos")
}

#[cfg(tessera_platform)]
fn credentials(_db: &str, _origin: &str) -> Result<impl custos::KeyStore + use<>> {
    #[cfg(any(target_os = "ios", target_os = "android"))]
    return store::desktop::mobile_credentials(APP.ok_or(Unsupported)?, _origin)
        .map_err(|_| Storage);
    #[cfg(target_os = "macos")]
    return Ok(store::MacKeychain);
    #[cfg(target_os = "linux")]
    return store::desktop::linux_secret_service(APP.ok_or(Unsupported)?, _origin)
        .map_err(|_| Storage);
    #[cfg(windows)]
    return store::desktop::windows_dpapi(
        APP.ok_or(Unsupported)?,
        _origin,
        std::path::Path::new(_db).parent().ok_or(Storage)?,
    )
    .map_err(|_| Storage);
}

const PROVIDER: Option<&str> = option_env!("TESSERA_PROVIDER");
const ORIGIN: Option<&str> = if cfg!(tessera_service_only) {
    None
} else {
    PROVIDER
};
#[cfg_attr(not(feature = "host-commands"), unsafe(no_mangle))]
pub extern "C" fn tessera_capabilities_v1() -> u32 {
    if configured() && ORIGIN.is_some_and(|p| provider(p).is_ok()) {
        1
    } else {
        0
    }
}
#[cfg(all(feature = "pairing-preview", tessera_platform))]
mod pair;
#[cfg(all(feature = "pairing-preview", tessera_platform))]
pub use pair::*;
#[cfg_attr(not(tessera_service_only), unsafe(no_mangle))]
pub extern "C" fn tessera_pair_available_v1() -> u32 {
    u32::from(
        cfg!(all(feature = "pairing-preview", tessera_platform)) && tessera_capabilities_v1() != 0,
    )
}
#[cfg(not(all(feature = "pairing-preview", tessera_platform)))]
#[cfg_attr(not(tessera_service_only), unsafe(no_mangle))]
pub extern "C" fn tessera_pair_v2(
    _: u32,
    _: *const c_char,
    _: *const c_char,
    _: *const u8,
    _: usize,
    _: *const c_char,
    _: *const c_char,
    _: *const c_char,
) -> *mut TesseraJob {
    ptr::null_mut()
}
#[cfg(not(all(feature = "pairing-preview", tessera_platform)))]
#[cfg_attr(not(tessera_service_only), unsafe(no_mangle))]
pub extern "C" fn tessera_pair_v1(
    _: u32,
    _: *const c_char,
    _: *const c_char,
    _: *const u8,
    _: usize,
) -> *mut TesseraJob {
    ptr::null_mut()
}
#[cfg(not(all(feature = "pairing-preview", tessera_platform)))]
#[cfg_attr(not(tessera_service_only), unsafe(no_mangle))]
pub extern "C" fn tessera_pair_notice_v1(_: *mut TesseraJob, _: *mut u8, _: *mut usize) -> i32 {
    -1
}
#[cfg(not(all(feature = "pairing-preview", tessera_platform)))]
#[cfg_attr(not(tessera_service_only), unsafe(no_mangle))]
pub extern "C" fn tessera_pair_reply_v1(_: *mut TesseraJob, _: u32, _: *const u8, _: usize) -> i32 {
    -1
}
pub struct TesseraJob {
    #[cfg(all(feature = "pairing-preview", tessera_platform))]
    pairing: Option<pair::Port>,
    progress: operation::Progress,
    result: Receiver<Result<Zeroizing<Vec<u8>>>>,
    cancel: Option<oneshot::Sender<()>>,
}
/// # Safety
/// Paths must be valid NUL-terminated strings until this call returns.
#[cfg_attr(
    not(any(tessera_service_only, feature = "host-commands")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn tessera_start_v1(
    command: u32,
    database: *const c_char,
    kit: *const c_char,
) -> *mut TesseraJob {
    // SAFETY: paths satisfy the same requirements as start.
    unsafe { start_with_service_v1(command, database, kit, false, None) }
}
/// # Safety
/// Paths must be valid NUL-terminated strings until this call returns.
#[cfg_attr(
    not(any(tessera_service_only, feature = "host-commands")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn tessera_start_v2(
    command: u32,
    database: *const c_char,
    kit: *const c_char,
) -> *mut TesseraJob {
    // SAFETY: paths satisfy the same requirements as start.
    unsafe { start_with_service_v1(command, database, kit, true, None) }
}
/// Optional operation selected by the embedding Rust library. Public reads
/// cannot access credentials. Signed responses may only add fields.
pub enum ServiceV1 {
    Public {
        path: &'static str,
        project: fn(serde_json::Value) -> Result<serde_json::Value>,
    },
    Signed {
        request: client::ServiceRequest,
        project: fn(serde_json::Value) -> Result<serde_json::Value>,
    },
}

/// Start an identity command or a trusted, fixed application operation.
/// Standalone builds always pass None. No C caller supplies a route or callback.
///
/// # Safety
/// Both paths must be valid NUL-terminated strings until this call returns.
pub unsafe fn start_with_service_v1(
    command: u32,
    database: *const c_char,
    kit: *const c_char,
    v2: bool,
    service: Option<ServiceV1>,
) -> *mut TesseraJob {
    let accepted = match (command, &service) {
        (0, None) | (7, None | Some(ServiceV1::Signed { .. })) => v2,
        (1..=4, None | Some(ServiceV1::Signed { .. })) => true,
        (5 | 6, Some(ServiceV1::Signed { .. })) => true,
        (8 | 9, Some(ServiceV1::Signed { .. })) => v2,
        (10, Some(ServiceV1::Public { path, .. })) => v2 && wire::http::valid_path(path),
        _ => false,
    };
    if tessera_capabilities_v1() == 0 || !accepted || database.is_null() || kit.is_null() {
        return ptr::null_mut();
    }
    // SAFETY: caller supplies valid borrowed C strings. No pointer escapes the call.
    let (db, file) = unsafe { (CStr::from_ptr(database), CStr::from_ptr(kit)) };
    let (Ok(db), Ok(file)) = (db.to_str(), file.to_str()) else {
        return ptr::null_mut();
    };
    if db.len() > 4096
        || file.len() > 4096
        || (command == 10 && (!db.is_empty() || !file.is_empty()))
        || ((7..=9).contains(&command)
            && (!file.is_empty() || !std::path::Path::new(db).is_absolute()))
    {
        return ptr::null_mut();
    }
    let (db, file) = (db.to_owned(), file.to_owned());
    spawn_job(move || async move { execute(command, &db, &file, v2, service).await })
}

/// # Safety
/// Both borrowed strings must be NUL-terminated UTF-8 until return.
#[cfg_attr(not(tessera_service_only), unsafe(no_mangle))]
pub unsafe extern "C" fn tessera_preview_recovery_v1(
    database: *const c_char,
    kit: *const c_char,
) -> *mut TesseraJob {
    // SAFETY: both strings satisfy the same requirements as recovery_job.
    unsafe { recovery_job(database, kit, RecoveryIntent::Preview) }
}

/// # Safety
/// All three borrowed strings must be NUL-terminated UTF-8 until return.
#[cfg_attr(not(tessera_service_only), unsafe(no_mangle))]
pub unsafe extern "C" fn tessera_recover_confirmed_v1(
    database: *const c_char,
    kit: *const c_char,
    confirmed_head: *const c_char,
) -> *mut TesseraJob {
    if confirmed_head.is_null() {
        return ptr::null_mut();
    }
    // SAFETY: the caller guarantees a borrowed C string for the duration of this call.
    let Ok(text) = unsafe { CStr::from_ptr(confirmed_head) }.to_str() else {
        return ptr::null_mut();
    };
    if text.len() != 43 {
        return ptr::null_mut();
    }
    let Ok(head) = key(text) else {
        return ptr::null_mut();
    };
    // SAFETY: both paths satisfy the same requirements as recovery_job.
    unsafe { recovery_job(database, kit, RecoveryIntent::Confirm(head)) }
}
/// Resume only a previously authorized, durable pending takeover.
/// # Safety
/// Both borrowed paths must be NUL-terminated UTF-8 until return.
#[cfg_attr(not(tessera_service_only), unsafe(no_mangle))]
pub unsafe extern "C" fn tessera_resume_recovery_v1(
    database: *const c_char,
    kit: *const c_char,
) -> *mut TesseraJob {
    // SAFETY: the strings satisfy recovery_job's borrowing contract.
    unsafe { recovery_job(database, kit, RecoveryIntent::Resume) }
}

pub(crate) enum RecoveryIntent {
    Preview,
    Confirm(Key),
    Resume,
}

unsafe fn recovery_job(
    database: *const c_char,
    kit: *const c_char,
    intent: RecoveryIntent,
) -> *mut TesseraJob {
    if tessera_capabilities_v1() == 0
        || database.is_null()
        || kit.is_null()
        || matches!(intent, RecoveryIntent::Confirm(ZERO))
    {
        return ptr::null_mut();
    }
    // SAFETY: strings are valid until return. The worker gets owned copies.
    let [Ok(db), Ok(file)] = [database, kit].map(|s| unsafe { CStr::from_ptr(s) }.to_str()) else {
        return ptr::null_mut();
    };
    if [db, file]
        .iter()
        .any(|s| s.len() > 4096 || !std::path::Path::new(s).is_absolute())
    {
        return ptr::null_mut();
    }
    let (db, file) = (db.to_owned(), file.to_owned());
    spawn_job(move || async move { recovery_file(&db, &file, intent).await })
}
#[cfg(not(tessera_platform))]
async fn recovery_file(_: &str, _: &str, _: RecoveryIntent) -> Result<Zeroizing<Vec<u8>>> {
    Err(Unsupported)
}

#[cfg(tessera_platform)]
async fn recovery_file(db: &str, file: &str, intent: RecoveryIntent) -> Result<Zeroizing<Vec<u8>>> {
    let p = ORIGIN.ok_or(Unsupported)?;
    let kit = Kit::parse(p, &kit_file(file, None)?)?;
    recovery_result(
        db.as_ref(),
        kit,
        intent,
        client::Https::new()?,
        &mut credentials(db, p)?,
    )
    .await
}
#[cfg(tessera_platform)]
pub(crate) async fn recovery_result(
    db: &std::path::Path,
    kit: Kit,
    intent: RecoveryIntent,
    io: impl client::Transport,
    keys: &mut impl custos::KeyStore,
) -> Result<Zeroizing<Vec<u8>>> {
    use client::{Client, State};
    use serde_json::json;
    use store::Store;
    operation::stage(Stage::Storage);
    let origin = &kit.origin;
    let result = match intent {
        RecoveryIntent::Confirm(_) | RecoveryIntent::Resume => {
            let store = match intent {
                RecoveryIntent::Confirm(_) => Store::open(db, origin, keys)?,
                _ => Store::open_existing(db, origin, keys)?,
            };
            let mut client = Client::open(origin, io, store)?;
            if let RecoveryIntent::Confirm(head) = intent {
                client.recover_confirmed(&kit, head).await?;
            } else {
                // Check the exact client we use below. A stale retry must never
                // fall through to the fresh takeover path after a store change.
                if !client.pending_recovery()? {
                    return Err(Conflict);
                }
                client.recover_and_revoke_all(&kit).await?;
            }
            let chain = client.membership().ok_or(Denied)?;
            json!({"state":"recovered","generation":chain.generation,"revision":chain.revision})
        }
        RecoveryIntent::Preview => {
            let preview = if Store::has_saved_identity(db, origin)? {
                let store = Store::open_read_only(db, origin, keys)?;
                let client = Client::open(origin, io, store)?;
                if client.state() == State::Empty {
                    return Err(Conflict);
                }
                client.preview_recovery(&kit).await?
            } else {
                kit.preview_new_device(&io).await?
            };
            json!({"state":"recoveryPreview","generation":preview.generation,"revision":preview.revision,
            "deviceCount":preview.device_count,"head":encode(&preview.head),"canRecover":preview.can_recover})
        }
    };
    Ok(Zeroizing::new(
        serde_json::to_vec(&result).map_err(|_| Invalid)?,
    ))
}

/// # Safety
/// All strings must be valid NUL-terminated UTF-8 until this call returns.
#[cfg_attr(not(tessera_service_only), unsafe(no_mangle))]
pub unsafe extern "C" fn tessera_rename_device_v1(
    database: *const c_char,
    device: *const c_char,
    revision: u64,
    previous: *const c_char,
    name: *const c_char,
) -> *mut TesseraJob {
    if tessera_capabilities_v1() == 0
        || revision == 0
        || [database, device, previous, name]
            .iter()
            .any(|p| p.is_null())
    {
        return ptr::null_mut();
    }
    // SAFETY: inputs are borrowed until return and copied before scheduling.
    let [Ok(db), Ok(id), Ok(old), Ok(new)] =
        [database, device, previous, name].map(|s| unsafe { CStr::from_ptr(s) }.to_str())
    else {
        return ptr::null_mut();
    };
    if db.len() > 4096 || id.len() != 43 || !valid_device_name(old) || !valid_device_name(new) {
        return ptr::null_mut();
    }
    let Ok(target) = key(id) else {
        return ptr::null_mut();
    };
    let db = db.to_owned();
    let old = Zeroizing::new(old.to_owned());
    let new = Zeroizing::new(new.to_owned());
    spawn_job(move || async move { rename(&db, target, revision, &old, &new) })
}
#[cfg(tessera_platform)]
fn rename(
    db: &str,
    target: Key,
    revision: u64,
    previous: &str,
    name: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    let p = ORIGIN.ok_or(Unsupported)?;
    operation::stage(Stage::Storage);
    let mut store = store::Store::open_existing(db.as_ref(), p, &mut credentials(db, p)?)?;
    operation::stage(Stage::Rename);
    operation::reconcile();
    store.rename_current_device(p, target, revision, previous, name)?;
    status("renamed")
}
#[cfg(not(tessera_platform))]
fn rename(_: &str, _: Key, _: u64, _: &str, _: &str) -> Result<Zeroizing<Vec<u8>>> {
    Err(Unsupported)
}

fn spawn_job<F: Future<Output = Result<Zeroizing<Vec<u8>>>>>(
    run: impl FnOnce() -> F + Send + 'static,
) -> *mut TesseraJob {
    spawn_bounded(run, 16384, false)
}

fn spawn_bounded<F: Future<Output = Result<Zeroizing<Vec<u8>>>>>(
    run: impl FnOnce() -> F + Send + 'static,
    limit: usize,
    pooled: bool,
) -> *mut TesseraJob {
    let (progress, monitor) = operation::monitor();
    let (sender, result) = mpsc::channel();
    let (cancel, stop) = oneshot::channel();
    if std::thread::Builder::new()
        .spawn(move || {
            // Hyper's connection tasks must outlive an individual application job.
            // Keep blocking storage and non-Send work on the original job thread.
            static POOL: std::sync::OnceLock<std::io::Result<tokio::runtime::Runtime>> =
                std::sync::OnceLock::new();
            let standalone;
            let runtime = if pooled {
                POOL.get_or_init(|| {
                    tokio::runtime::Builder::new_multi_thread()
                        .worker_threads(1)
                        .enable_all()
                        .build()
                })
            } else {
                standalone = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build();
                &standalone
            };
            let Ok(rt) = runtime else {
                monitor.failed(&Unsupported);
                let _ = sender.send(Err(Unsupported));
                return;
            };
            let result = rt.block_on(async move {
                let tracked = monitor.track(async move {
                    let bytes = run().await?;
                    if bytes.is_empty() || bytes.len() > limit {
                        return Err(Invalid);
                    }
                    Ok(bytes)
                });
                tokio::select! {biased;
                    _=stop=>None,
                    v=tracked=>Some(v),
                }
            });
            if let Some(value) = result {
                let _ = sender.send(value);
            }
        })
        .is_err()
    {
        return ptr::null_mut();
    }
    Box::into_raw(Box::new(TesseraJob {
        progress,
        result,
        #[cfg(all(feature = "pairing-preview", tessera_platform))]
        pairing: None,
        cancel: Some(cancel),
    }))
}
/// Layout is frozen in tessera.h. Each field is an unsigned 32-bit integer.
#[repr(C)]
#[derive(Default, Debug, Clone, Copy)]
pub struct TesseraJobStatusV1 {
    pub stage: u32,
    pub outcome: u32,
    pub cause: u32,
    pub action: u32,
    pub verified_pages: u32,
    pub expiry: u32,
    pub remaining_ms: u32,
    pub retry_after_ms: u32,
}
impl From<operation::Snapshot> for TesseraJobStatusV1 {
    fn from(s: operation::Snapshot) -> Self {
        Self {
            stage: s.stage as u32,
            outcome: s.outcome as u32,
            cause: s.cause as u32,
            action: s.action as u32,
            verified_pages: s.verified_pages,
            expiry: s.expiry as u32,
            remaining_ms: s
                .remaining
                .unwrap_or_default()
                .as_millis()
                .min(u32::MAX as u128) as u32,
            retry_after_ms: s
                .retry_after
                .as_nanos()
                .div_ceil(1_000_000)
                .min(u32::MAX as u128) as u32,
        }
    }
}
/// # Safety
/// Job must be live and exclusively accessed. Output must be writable and aligned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tessera_job_status_v1(
    job: *const TesseraJob,
    output: *mut TesseraJobStatusV1,
) -> i32 {
    if job.is_null() || output.is_null() {
        return -1;
    }
    // SAFETY: caller supplies a live handle and a separate writable status struct.
    unsafe {
        output.write((*job).progress.snapshot().into());
    }
    0
}
/// # Safety
/// Job must be live and exclusively accessed. The caller still owns the handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tessera_cancel_v1(job: *mut TesseraJob) {
    // SAFETY: caller supplies a unique live handle or null.
    if let Some(job) = unsafe { job.as_mut() }
        && let Some(stop) = job.cancel.take()
    {
        let _ = stop.send(());
    }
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
        Err(mpsc::TryRecvError::Disconnected)
            if job.cancel.is_none() && job.progress.snapshot().outcome == Outcome::Cancelled =>
        {
            -7
        }
        Ok(Ok(b)) if b.len() <= capacity => {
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
#[cfg(not(tessera_platform))]
async fn execute(
    _: u32,
    _: &str,
    _: &str,
    _: bool,
    _: Option<ServiceV1>,
) -> Result<Zeroizing<Vec<u8>>> {
    Err(Unsupported)
}
#[cfg(tessera_platform)]
fn status(state: &str) -> Result<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(
        serde_json::to_vec(&serde_json::json!({"state": state})).map_err(|_| Invalid)?,
    ))
}
#[cfg(tessera_platform)]
fn membership(chain: &Chain, device: Key, v2: bool) -> Result<serde_json::Value> {
    use serde_json::json;
    let mut v = json!({"device":encode(&device),"generation":chain.generation,"rights":chain.device(device,0)?.rights});
    if v2 {
        v["state"] = json!("connected");
        v["revision"] = json!(chain.revision);
        v["identity"] = json!(encode(&chain.id));
        v["head"] = json!(encode(&chain.head));
        v["devices"] = chain
            .devices
            .iter()
            .map(|(id, d)| json!({"id":encode(id),"rights":d.rights}))
            .collect();
    }
    Ok(v)
}
#[cfg(tessera_platform)]
async fn execute(
    op: u32,
    db: &str,
    file: &str,
    v2: bool,
    service: Option<ServiceV1>,
) -> Result<Zeroizing<Vec<u8>>> {
    use client::{Client, Https, State};
    use serde_json::json;
    let p = ORIGIN.ok_or(Unsupported)?;
    if let Some(ServiceV1::Public { path, project }) = service {
        use client::Transport;
        operation::stage(Stage::ServiceRead);
        let bytes = Https::new()?
            .post(
                p,
                path,
                vec![("content-type", "application/json".into())],
                b"{}".to_vec(),
            )
            .await?;
        let result: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| Invalid)?;
        let projected = project(result)?;
        return Ok(Zeroizing::new(
            serde_json::to_vec(&projected).map_err(|_| Invalid)?,
        ));
    }
    operation::stage(Stage::Storage);
    if v2 && (op == 0 || op >= 3) {
        if !store::Store::has_saved_identity(db.as_ref(), p)? {
            return status("empty");
        }
        if op == 0 {
            return status("saved");
        }
    }
    // Refuse malformed kits before creating local storage or opening the keystore.
    let recovery = if op == 2 {
        Some(Kit::parse(p, &kit_file(file, None)?)?)
    } else {
        None
    };
    operation::stage(Stage::Storage);
    let overview = v2 && op == 7;
    let store = if overview {
        store::Store::open_existing(db.as_ref(), p, &mut credentials(db, p)?)?
    } else {
        store::Store::open(db.as_ref(), p, &mut credentials(db, p)?)?
    };
    let mut c = Client::open(p, Https::new()?, store)?;
    // A pane visit may verify membership, but must never submit a pending signed change.
    if overview && c.state() == State::Pending {
        return status(if c.pending_recovery()? {
            "pendingRecovery"
        } else {
            "pending"
        });
    }
    let op = if overview { 3 } else { op };
    if op == 1 {
        let draft = c.prepare()?;
        let read = kit_file(file, Some(&draft.export()))?;
        c.commit_draft(draft, &read)?;
    }
    if let Some(kit) = recovery {
        c.recover_and_revoke_all(&kit).await?
    } else if v2 && op == 3 {
        match c.state() {
            State::Empty => return status("empty"),
            State::Closed => return status("closed"),
            State::RecoveryRequired => return status("recoveryRequired"),
            _ => (),
        }
        match c.resume().await {
            Err(Denied) if c.pending_recovery()? => {
                operation::partial(&Denied);
                return status("pendingRecovery");
            }
            Err(Offline) if c.state() == State::Pending => {
                operation::partial(&Offline);
                return status("pending");
            }
            Ok(()) if c.state() == State::Closed => return status("closed"),
            other => other?,
        }
    } else {
        c.resume().await?
    }
    if op == 4 {
        let k = c.replacement()?;
        let read = kit_file(file, Some(&k.export()))?;
        c.rotate(k, &read).await?
    }
    let chain = c.membership().ok_or(Denied)?;
    let device = c.device().ok_or(Denied)?;
    let mut v = membership(chain, device, v2)?;
    if v2 && let Some(name) = c.current_device_name() {
        v["currentDeviceName"] = json!(name);
    }
    if v2 {
        // Keep peer labels optional even on large memberships. Leave room for hosted URLs.
        let mut budget =
            12000usize.saturating_sub(serde_json::to_vec(&v).map_err(|_| Invalid)?.len());
        for (entry, id) in v["devices"]
            .as_array_mut()
            .ok_or(Invalid)?
            .iter_mut()
            .zip(chain.devices.keys())
        {
            if let Some(info) = c.peer_info(*id) {
                let value = info.json();
                let size = serde_json::to_vec(&value).map_err(|_| Invalid)?.len() + 8;
                if let Some(left) = budget.checked_sub(size) {
                    entry["info"] = value;
                    budget = left;
                }
            }
        }
    }
    let Some(ServiceV1::Signed { request, project }) = service else {
        return Ok(Zeroizing::new(serde_json::to_vec(&v).map_err(|_| Invalid)?));
    };
    if v2 && op <= 4 && chain.device(device, 4).is_err() {
        v["unavailable"] = json!(true);
        return Ok(Zeroizing::new(serde_json::to_vec(&v).map_err(|_| Invalid)?));
    }
    match c.service(request).await.and_then(project) {
        Ok(fields) => {
            for (key, value) in fields.as_object().ok_or(Invalid)? {
                if v.get(key).is_some() {
                    return Err(Invalid);
                }
                v[key] = value.clone();
            }
        }
        Err(Denied) if v2 => return Err(Denied),
        Err(e) if op <= 4 => {
            operation::partial(&e);
            v["unavailable"] = json!(true)
        }
        Err(e) => return Err(e),
    }
    Ok(Zeroizing::new(serde_json::to_vec(&v).map_err(|_| Invalid)?))
}

#[cfg(all(test, tessera_platform))]
#[test]
fn membership_versions_only_project_active_device_metadata() {
    let f: serde_json::Value =
        serde_json::from_slice(include_bytes!("../tests/fixtures/v1.json")).unwrap();
    let chain = Chain::read(
        "https://identity.example",
        &[decode(f["genesis"].as_str().unwrap()).unwrap()],
        None,
    )
    .unwrap();
    let id = *chain.devices.keys().next().unwrap();
    let v1 = membership(&chain, id, false).unwrap();
    assert_eq!(
        v1,
        serde_json::json!({"device":encode(&id),"rights":7,"generation":1})
    );
    let v2 = membership(&chain, id, true).unwrap();
    assert_eq!(
        v2,
        serde_json::json!({"state":"connected","device":encode(&id),"rights":7,"generation":1,
        "revision":1,"identity":encode(&chain.id),"head":encode(&chain.head),"devices":[{"id":encode(&id),"rights":7}]})
    );
    assert_eq!(membership(&chain, ZERO, true), Err(Denied));
}

/// Start a bounded job for a protocol chosen by the embedding library.
/// No C entry point accepts an arbitrary path, identity or enrollment policy.
///
/// # Safety
/// The host supplies a terminated UTF-8 database path and length readable bytes.
#[cfg(tessera_platform)]
pub unsafe fn start_application<P: client::ApplicationProtocol + 'static>(
    database: *const c_char,
    body: *const u8,
    length: usize,
) -> *mut TesseraJob {
    // SAFETY: Same path and input contracts as this function.
    let Ok(scope) = (unsafe { ApplicationJobs::<P>::new(database) }) else {
        return ptr::null_mut();
    };
    unsafe { scope.start(body, length) }
}

/// Host-owned application scope. Release on workspace change or lock.
/// Each job owns a reference until cancellation or completion.
#[cfg(tessera_platform)]
pub struct ApplicationJobs<P> {
    db: String,
    session: std::sync::Arc<std::sync::OnceLock<client::ApplicationSession<P, client::Https>>>,
}

#[cfg(tessera_platform)]
impl<P: client::ApplicationProtocol + 'static> ApplicationJobs<P> {
    /// # Safety
    /// Supply a terminated UTF-8 path, copied before returning.
    pub unsafe fn new(database: *const c_char) -> Result<Self> {
        if database.is_null() || !configured() {
            return Err(Unsupported);
        }
        provider(PROVIDER.ok_or(Unsupported)?)?;
        let path = unsafe { CStr::from_ptr(database) }
            .to_str()
            .map_err(|_| Invalid)?;
        if path.is_empty() {
            return Err(Invalid);
        }
        Ok(Self {
            db: path.to_owned(),
            session: Default::default(),
        })
    }

    /// # Safety
    /// Supply length readable bytes, copied before returning.
    pub unsafe fn start(&self, body: *const u8, length: usize) -> *mut TesseraJob {
        if body.is_null() || !(1..=P::MAX_BYTES).contains(&length) {
            return ptr::null_mut();
        }
        let bytes = unsafe { std::slice::from_raw_parts(body, length) }.to_vec();
        let db = self.db.clone();
        let session = self.session.clone();
        spawn_bounded(
            move || async move {
                let p = PROVIDER.ok_or(Unsupported)?;
                let enrollment = client::application_policy::<P>(&bytes)?;
                let store = credentials(&db, p)
                    .and_then(|mut keys| {
                        if enrollment == client::Enrollment::CreateIfMissing {
                            store::Store::open(db.as_ref(), p, &mut keys)
                        } else {
                            store::Store::open_existing(db.as_ref(), p, &mut keys)
                        }
                    })
                    .inspect_err(|_| {
                        if let Some(scope) = session.get() {
                            scope.clear();
                        }
                    })?;
                if session.get().is_none() {
                    let io = client::Https::for_application::<P>()?;
                    let _ = session.set(client::ApplicationSession::new(p, io)?);
                }
                Ok(Zeroizing::new(
                    session
                        .get()
                        .ok_or(Unsupported)?
                        .exchange_checked(store, bytes, enrollment)
                        .await?,
                ))
            },
            P::MAX_BYTES,
            true,
        )
    }
}

#[cfg(test)]
mod job_tests {
    use super::*;
    use crate::operation::{Action, Cause, Expiry, Stage};
    use std::time::{Duration, Instant};

    #[test]
    fn cancellation_wakes_the_worker_and_keeps_the_receipt_readable() {
        let (send, recv) = mpsc::channel();
        let job = spawn_job(move || async move {
            operation::expiring(
                Stage::Commit,
                Expiry::Session,
                Instant::now() + Duration::from_secs(60),
            );
            operation::reconcile();
            send.send(()).unwrap();
            std::future::pending().await
        });
        assert!(!job.is_null());
        recv.recv_timeout(Duration::from_secs(5)).unwrap();
        let mut status = TesseraJobStatusV1::default();
        let mut output = [0; 16384];
        // SAFETY: this test owns the returned job and uses all calls serially.
        unsafe {
            assert_eq!(tessera_job_status_v1(job, &mut status), 0);
            assert_eq!(status.stage, Stage::Commit as u32);
            assert_eq!(status.expiry, Expiry::Session as u32);
            assert!((1..=60000).contains(&status.remaining_ms));
            assert_eq!(tessera_poll_v1(job, output.as_mut_ptr(), output.len()), 0);
            tessera_cancel_v1(job);
            tessera_cancel_v1(job);
            let start = Instant::now();
            let result = loop {
                let result = tessera_poll_v1(job, output.as_mut_ptr(), output.len());
                if result != 0 {
                    break result;
                }
                assert!(start.elapsed() < Duration::from_secs(5));
                std::thread::sleep(Duration::from_millis(1));
            };
            assert_eq!(result, -7);
            assert_eq!(tessera_job_status_v1(job, &mut status), 0);
            assert_eq!(status.outcome, Outcome::Cancelled as u32);
            assert_eq!(status.action, Action::Refresh as u32);
            assert_eq!(status.cause, Cause::None as u32);
            assert_eq!(status.remaining_ms, 0);
            tessera_release_v1(job);
        }
    }

    #[cfg(tessera_platform)]
    #[test]
    fn usable_membership_does_not_hide_throttled_service_reads() {
        let (p, job) = operation::observe(async {
            operation::stage(Stage::ServiceRead);
            let err = operation::http_status(429, Some("90")).unwrap_err();
            operation::partial(&err);
            Ok(())
        });
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(job)
            .unwrap();
        let view = TesseraJobStatusV1::from(p.snapshot());
        assert_eq!(view.outcome, Outcome::Partial as u32);
        assert_eq!(view.cause, Cause::Throttled as u32);
        assert!((89000..=90000).contains(&view.retry_after_ms));
    }
}
