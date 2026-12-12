//! Native pairing interaction. Sensitive payloads never enter job status or logs.
use super::*;
use crate::client::{
    Client, Https,
    reservations::{
        Mode,
        enrollment::{Answer, Interaction, Prompt},
    },
};
use crate::pairing::Progress;
use std::time::Duration;
use tokio::sync::oneshot;

type Bytes = Zeroizing<Vec<u8>>;
struct Notice {
    kind: u32,
    data: Bytes,
    reply: Option<oneshot::Sender<Answer>>,
}
pub(super) struct Port {
    notices: Receiver<Notice>,
    pending: Option<(u32, oneshot::Sender<Answer>)>,
}
struct Bridge(mpsc::Sender<Notice>);
impl Bridge {
    fn send(&self, kind: u32, data: &[u8], reply: Option<oneshot::Sender<Answer>>) -> Result<()> {
        self.0
            .send(Notice {
                kind,
                data: Zeroizing::new(data.to_vec()),
                reply,
            })
            .map_err(|_| Denied)
    }
    async fn ask(&self, kind: u32, data: &[u8]) -> Result<Answer> {
        let (tx, rx) = oneshot::channel();
        self.send(kind, data, Some(tx))?;
        rx.await.map_err(|_| Denied)
    }
}
impl Interaction for Bridge {
    async fn respond(&mut self, prompt: Prompt<'_>) -> Result<Answer> {
        match prompt {
            Prompt::Wait => tokio::time::sleep(Duration::from_millis(900)).await,
            Prompt::Enter => return self.ask(4, b"").await,
            Prompt::Display(n) => self.send(3, n.as_bytes(), None)?,
            Prompt::Approve { device, rights: 4 } => {
                return self.ask(5, encode(&device).as_bytes()).await;
            }
            Prompt::Approve { .. } => return Err(Denied),
            Prompt::AwaitApproval => self.send(6, b"", None)?,
        }
        Ok(Answer::Continue)
    }
}
async fn run(mode: u32, db: &str, scheme: &str, input: &[u8], mut bridge: Bridge) -> Result<Bytes> {
    let p = ORIGIN.ok_or(Unsupported)?;
    client::reservations::preflight(p, scheme, mode, input)?;
    operation::stage(Stage::Storage);
    let mut keys = credentials(db, p)?;
    let store = if mode < 3 {
        store::Store::open_existing(db.as_ref(), p, &mut keys)?
    } else {
        store::Store::open(db.as_ref(), p, &mut keys)?
    };
    let mut client = Client::open(p, Https::new()?, store)?;
    if mode < 3 {
        client.resume().await?;
        let mut host = client.reserve_pairing(if mode == 1 {
            Mode::Desktop
        } else {
            Mode::Mobile
        })?;
        let limit = host.remaining();
        let head = tokio::time::timeout(limit, async {
            host.refresh().await?;
            if mode == 1 {
                bridge.send(1, host.desktop_link(scheme)?.as_bytes(), None)?
            } else {
                bridge.send(2, &host.qr_payload()?, None)?
            }
            loop {
                bridge.respond(Prompt::Wait).await?;
                if host.refresh().await? == Progress::Requested {
                    break;
                }
            }
            host.enroll(&mut bridge).await
        })
        .await
        .map_err(|_| Denied)??;
        client.resume().await?;
        if client.membership().ok_or(Denied)?.head != head {
            return Err(Conflict);
        }
    } else {
        let mut guest = if mode == 3 {
            client.join_desktop(scheme, std::str::from_utf8(input).map_err(|_| Invalid)?)?
        } else {
            client.join_mobile(input)?
        };
        let limit = guest.remaining();
        let enrollment = tokio::time::timeout(limit, async {
            guest.submit().await?;
            guest.authenticate(&mut bridge).await
        })
        .await
        .map_err(|_| Denied)??;
        client.accept_enrollment(enrollment).await?;
    }
    status("paired")
}
/// # Safety
/// Valid borrowed NUL-terminated strings and input bytes until return.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tessera_pair_v1(
    mode: u32,
    db: *const c_char,
    scheme: *const c_char,
    input: *const u8,
    len: usize,
) -> *mut TesseraJob {
    if tessera_capabilities_v1() == 0
        || db.is_null()
        || scheme.is_null()
        || !(1..=4).contains(&mode)
        || len > 512
        || (mode < 3) != (len == 0)
        || (len != 0 && input.is_null())
    {
        return ptr::null_mut();
    }
    // SAFETY: caller supplies borrowed C strings and a valid byte range.
    let (db, scheme) = unsafe { (CStr::from_ptr(db), CStr::from_ptr(scheme)) };
    let (Ok(db), Ok(scheme)) = (db.to_str(), scheme.to_str()) else {
        return ptr::null_mut();
    };
    if db.len() > 4096 || scheme.len() > 32 || !std::path::Path::new(db).is_absolute() {
        return ptr::null_mut();
    }
    let (db, scheme) = (db.to_owned(), scheme.to_owned());
    // SAFETY: zero-length input may be null. All other input is copied immediately.
    let data = Zeroizing::new(if len == 0 {
        vec![]
    } else {
        unsafe { std::slice::from_raw_parts(input, len) }.to_vec()
    });
    let (tx, notices) = mpsc::channel();
    let job = spawn_job(move || async move { run(mode, &db, &scheme, &data, Bridge(tx)).await });
    // SAFETY: handle has not yet been returned to the caller.
    if let Some(job) = unsafe { job.as_mut() } {
        job.pairing = Some(Port {
            notices,
            pending: None,
        });
    }
    job
}
/// # Safety
/// Serialize handle access. Supply 512 writable bytes and a distinct writable length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tessera_pair_notice_v1(
    job: *mut TesseraJob,
    out: *mut u8,
    len: *mut usize,
) -> i32 {
    // SAFETY: unique access for this call.
    let Some(j) = (unsafe { job.as_mut() }) else {
        return -1;
    };
    let Some(port) = j.pairing.as_mut() else {
        return -1;
    };
    if out.is_null() || len.is_null() {
        return -1;
    }
    if j.cancel.is_none()
        || port.pending.is_some()
        || j.progress.snapshot().outcome != Outcome::Running
    {
        return 0;
    }
    let Ok(n) = port.notices.try_recv() else {
        return 0;
    };
    if n.data.len() > 512 {
        return -1;
    }
    // SAFETY: output has the fixed capacity required by this API.
    unsafe {
        ptr::copy_nonoverlapping(n.data.as_ptr(), out, n.data.len());
        len.write(n.data.len());
    }
    port.pending = n.reply.map(|reply| (n.kind, reply));
    n.kind as i32
}
/// # Safety
/// Serialize handle access and supply len readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tessera_pair_reply_v1(
    job: *mut TesseraJob,
    kind: u32,
    data: *const u8,
    len: usize,
) -> i32 {
    // SAFETY: unique access for this call.
    let Some(j) = (unsafe { job.as_mut() }) else {
        return -1;
    };
    if j.cancel.is_none() {
        return -1;
    }
    let Some((k, reply)) = j.pairing.as_mut().and_then(|p| p.pending.take()) else {
        return -1;
    };
    if kind != k || len > 64 || data.is_null() {
        return -1;
    }
    // SAFETY: caller provides the borrowed byte range for this call.
    let raw = unsafe { std::slice::from_raw_parts(data, len) };
    let Ok(s) = std::str::from_utf8(raw) else {
        return -1;
    };
    let answer = match k {
        4 if s.len() == 8 && raw.iter().all(u8::is_ascii_digit) => {
            Answer::Code(Zeroizing::new(s.to_owned()))
        }
        5 => match key(s) {
            Ok(id) => Answer::Approve(id),
            Err(_) => return -1,
        },
        _ => return -1,
    };
    if reply.send(answer).is_ok() { 0 } else { -1 }
}
