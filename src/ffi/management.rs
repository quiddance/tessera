use super::*;

/// # Safety
/// All four strings must be valid NUL-terminated UTF-8 until return.
/// The host must obtain explicit confirmation of this exact action and head.
#[cfg_attr(not(tessera_folio_distribution), unsafe(no_mangle))]
pub unsafe extern "C" fn tessera_manage_v1(
    action: u32,
    database: *const c_char,
    identity: *const c_char,
    head: *const c_char,
    device: *const c_char,
    rights: u32,
) -> *mut TesseraJob {
    let inputs = [database, identity, head, device];
    if tessera_capabilities_v1() == 0 || inputs.iter().any(|p| p.is_null()) {
        return ptr::null_mut();
    }
    // SAFETY: every input is borrowed until return. Only owned values enter the job.
    let [Ok(db), Ok(id), Ok(head), Ok(device)] =
        inputs.map(|p| unsafe { CStr::from_ptr(p) }.to_str())
    else {
        return ptr::null_mut();
    };
    let checked_key = |s: &str| {
        (s.len() == 43)
            .then(|| key(s).ok())
            .flatten()
            .filter(|k| *k != ZERO)
    };
    let (Some(id), Some(head)) = (checked_key(id), checked_key(head)) else {
        return ptr::null_mut();
    };
    if db.len() > 4096 || !std::path::Path::new(db).is_absolute() {
        return ptr::null_mut();
    }
    let command = match (action, checked_key(device), rights) {
        (1, Some(target), 0) => Change::Revoke(target),
        (2, Some(target), 0..=7) => Change::Permissions(target, rights as u8),
        (3, None, 0) if device.is_empty() => Change::Close,
        _ => return ptr::null_mut(),
    };
    let db = db.to_owned();
    spawn_job(move || async move { manage(&db, id, head, command).await })
}

pub(crate) enum Change {
    Revoke(Key),
    Permissions(Key, u8),
    Close,
}

async fn manage(db: &str, id: Key, head: Key, command: Change) -> Result<Zeroizing<Vec<u8>>> {
    operation::stage(Stage::Storage);
    let p = ORIGIN.ok_or(Unsupported)?;
    let store = store::Store::open_existing(db.as_ref(), p, &mut credentials(db, p)?)?;
    let mut c = client::Client::open(p, client::Https::new()?, store)?;
    apply(&mut c, id, head, command).await
}

pub(crate) async fn apply(
    c: &mut client::Client<impl client::Transport>,
    id: Key,
    head: Key,
    command: Change,
) -> Result<Zeroizing<Vec<u8>>> {
    // A pending write must be reconciled by an explicit refresh, never as
    // a side effect of a newly approved change.
    if c.state() != client::State::Locked {
        return Err(Conflict);
    }
    c.resume().await?;
    let current = c.membership().ok_or(Denied)?;
    if current.id != id || current.head != head {
        return Err(Conflict);
    }
    match command {
        Change::Revoke(target) => {
            if Some(target) == c.device() {
                return Err(Denied);
            }
            c.revoke(target).await?;
            status("revoked")
        }
        Change::Permissions(target, rights) => {
            c.set_permissions(target, rights).await?;
            status("permissionsChanged")
        }
        Change::Close => {
            c.close_identity(id).await?;
            status("closed")
        }
    }
}
