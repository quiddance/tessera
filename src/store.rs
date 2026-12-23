//! The host supplies an app-private directory and an OS-backed Custos adapter.
use super::*;
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use custos::{Id, KeyStore, SecretKey};
#[cfg(feature = "native")]
use rusqlite::{Connection, OptionalExtension, params};
const MAX_SEALED: usize = 8 * 1024 * 1024;

/// Native persistence contract. Implement in an app-private store. No plaintext keys
/// or trusted membership objects cross this boundary. Reject ambiguous writes.
pub trait SealedRows: Send {
    fn read(&mut self, namespace: Key) -> Result<Option<SealedRow>>;
    /// Atomically create version 0 if absent, or replace the exact preceding
    /// version for the same credential. Report Conflict for every stale write.
    fn commit(&mut self, namespace: Key, row: &SealedRow) -> Result<()>;
}
pub struct SealedRow {
    pub credential: Id,
    pub version: i64,
    pub ciphertext: Vec<u8>,
}

#[cfg(feature = "native")]
impl SealedRows for Connection {
    fn read(&mut self, namespace: Key) -> Result<Option<SealedRow>> {
        self.query_row("SELECT credential, version, length(ciphertext), ciphertext FROM secret WHERE namespace=?",[namespace],|r|{
            let n=r.get::<_,Option<i64>>(2)?.unwrap_or_default();
            if n<0||n>MAX_SEALED as i64{return Err(rusqlite::Error::InvalidQuery)}
            Ok(SealedRow{credential:Id(r.get(0)?),version:r.get(1)?,ciphertext:r.get::<_,Option<Vec<u8>>>(3)?.unwrap_or_default()})
        }).optional().map_err(|_|Storage)
    }
    fn commit(&mut self, namespace: Key, row: &SealedRow) -> Result<()> {
        let n=if row.version==0{
            self.execute("INSERT INTO secret VALUES(?,?,0,NULL) ON CONFLICT(namespace) DO NOTHING",params![namespace,row.credential.0])
        }else{
            self.execute("UPDATE secret SET version=?,ciphertext=? WHERE namespace=? AND credential=? AND version=?",params![row.version,row.ciphertext,namespace,row.credential.0,row.version-1])
        }.map_err(|_|Storage)?;
        if n != 1 {
            return Err(Conflict);
        }
        Ok(())
    }
}

pub struct Store {
    db: Box<dyn SealedRows>,
    credential: Id,
    namespace: Key,
    root: SecretKey,
    version: i64,
}
fn storage_namespace(origin: &str) -> Key {
    hash(format!("QUiDDANCE-V1/storage/{origin}").as_bytes())
}

// Host directories can have aliases (for example /var on macOS). Resolve
// their parent consistently on creation and reopen. Never follow the leaf.
#[cfg(feature = "native")]
fn database_path(path: &std::path::Path) -> Result<std::path::PathBuf> {
    if !path.is_absolute() || path.is_symlink() {
        return Err(Storage);
    }
    Ok(path
        .parent()
        .ok_or(Storage)?
        .canonicalize()
        .map_err(|_| Storage)?
        .join(path.file_name().ok_or(Storage)?))
}

impl Store {
    /// Local presentation hint only. Does not open the keystore or authorize any operation.
    #[cfg(feature = "native")]
    pub fn has_saved_identity(path: &std::path::Path, origin: &str) -> Result<bool> {
        use rusqlite::OpenFlags;
        provider(origin)?;
        if !path.is_absolute() {
            return Err(Storage);
        }
        match path.symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Ok(meta) if meta.is_file() => (),
            _ => return Err(Storage),
        }
        let db = Connection::open_with_flags(
            database_path(path)?,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|_| Storage)?;
        let row = db
            .query_row(
                "SELECT version, length(ciphertext) FROM secret WHERE namespace=?",
                [storage_namespace(origin)],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Option<i64>>(1)?)),
            )
            .optional()
            .map_err(|_| Storage)?;
        match row {
            None | Some((0, None)) => Ok(false),
            Some((v, Some(n))) if v > 0 && n > 0 && n <= MAX_SEALED as i64 => Ok(true),
            _ => Err(Storage),
        }
    }

    #[cfg(feature = "native")]
    pub fn open(path: &std::path::Path, origin: &str, keys: &mut impl KeyStore) -> Result<Self> {
        let path = database_path(path)?;
        Self::init(
            Connection::open_with_flags(
                path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                    | rusqlite::OpenFlags::SQLITE_OPEN_CREATE
                    | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )
            .map_err(|_| Storage)?,
            origin,
            keys,
        )
    }
    #[cfg(feature = "native")]
    pub fn init(db: Connection, origin: &str, keys: &mut impl KeyStore) -> Result<Self> {
        db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA fullfsync=ON; PRAGMA synchronous=EXTRA; PRAGMA secure_delete=ON; CREATE TABLE IF NOT EXISTS secret(namespace BLOB PRIMARY KEY, credential BLOB UNIQUE NOT NULL, version INTEGER NOT NULL, ciphertext BLOB);").map_err(|_|Storage)?;
        Self::with_backend(db, origin, keys)
    }
    pub fn with_backend(
        db: impl SealedRows + 'static,
        origin: &str,
        keys: &mut impl KeyStore,
    ) -> Result<Self> {
        Self::open_backend(db, origin, keys, true)
    }
    #[cfg(all(feature = "native", tessera_platform))]
    pub(crate) fn open_read_only(
        path: &std::path::Path,
        origin: &str,
        keys: &mut impl KeyStore,
    ) -> Result<Self> {
        use rusqlite::OpenFlags;
        if !path.is_absolute() || !path.symlink_metadata().is_ok_and(|m| m.is_file()) {
            return Err(Storage);
        }
        let db = Connection::open_with_flags(
            database_path(path)?,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|_| Storage)?;
        Self::open_backend(db, origin, keys, false)
    }
    #[cfg(all(feature = "native", tessera_platform))]
    pub(crate) fn open_existing(
        path: &std::path::Path,
        origin: &str,
        keys: &mut impl KeyStore,
    ) -> Result<Self> {
        use rusqlite::OpenFlags;
        if !path.is_absolute() || !path.symlink_metadata().is_ok_and(|m| m.is_file()) {
            return Err(Storage);
        }
        let db = Connection::open_with_flags(
            database_path(path)?,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|_| Storage)?;
        db.execute_batch("PRAGMA fullfsync=ON; PRAGMA synchronous=EXTRA; PRAGMA secure_delete=ON;")
            .map_err(|_| Storage)?;
        Self::open_backend(db, origin, keys, false)
    }
    fn open_backend(
        mut db: impl SealedRows + 'static,
        origin: &str,
        keys: &mut impl KeyStore,
        create: bool,
    ) -> Result<Self> {
        provider(origin)?;
        let namespace = storage_namespace(origin);
        let (credential, root, version) = if let Some(row) = db.read(namespace)? {
            if row.version < 0 {
                return Err(Storage);
            }
            (
                row.credential,
                keys.load(row.credential).map_err(|_| Storage)?,
                row.version,
            )
        } else {
            if !create {
                return Err(Conflict);
            }
            let id = Id::random().map_err(|_| Entropy)?;
            let root = SecretKey::generate().map_err(|_| Entropy)?;
            keys.store_new(id, &root).map_err(|_| Storage)?;
            let check = keys.load(id).map_err(|_| Storage)?;
            if check.expose() != root.expose() {
                return Err(Storage);
            }
            db.commit(
                namespace,
                &SealedRow {
                    credential: id,
                    version: 0,
                    ciphertext: Vec::new(),
                },
            )?;
            (id, root, 0)
        };
        Ok(Self {
            db: Box::new(db),
            namespace,
            credential,
            root,
            version,
        })
    }
    fn cipher(&self, salt: &[u8]) -> Result<XChaCha20Poly1305> {
        let mut k = Zeroizing::new(ZERO);
        Hkdf::<Sha256>::new(Some(salt), self.root.expose())
            .expand(&self.namespace, k.as_mut())
            .map_err(|_| Storage)?;
        Ok(XChaCha20Poly1305::new((&*k).into()))
    }
    pub(crate) fn load(&mut self, p: &str) -> Result<Option<Local>> {
        if self.namespace != storage_namespace(p) {
            return Err(Storage);
        }
        let row = self.db.read(self.namespace)?.ok_or(Storage)?;
        if row.credential != self.credential || row.version != self.version {
            return Err(Conflict);
        }
        let b = row.ciphertext;
        if row.version == 0 && b.is_empty() {
            return Ok(None);
        }
        if !(72..=MAX_SEALED).contains(&b.len()) {
            return Err(Storage);
        }
        let aad = [&self.namespace[..], &self.version.to_be_bytes()].concat();
        let clear = Zeroizing::new(
            self.cipher(&b[..32])?
                .decrypt(
                    XNonce::from_slice(&b[32..56]),
                    Payload {
                        aad: &aad,
                        msg: &b[56..],
                    },
                )
                .map_err(|_| Storage)?,
        );
        let mut d = Decoder::new(&clear[..]);
        let format = (d.array()?, d.u8()?);
        if !matches!(
            format,
            (Some(8), 1) | (Some(9), 2) | (Some(10), 3) | (Some(11), 4) | (Some(11), 5)
        ) {
            return Err(Storage);
        }
        let mut local = Local {
            deferred: format.1 == 5,
            checkpoint: None,
            device_name: Zeroizing::new(String::new()),
            peers: Default::default(),
            device: bytes(&mut d)?,
            sign: Zeroizing::new(bytes(&mut d)?),
            kem: Zeroizing::new(bytes(&mut d)?),
            id: bytes(&mut d)?,
            revision: d.u64()?,
            head: bytes(&mut d)?,
            pending: d.bytes()?.to_vec(),
        };
        if format.1 >= 2 {
            let blob = d.bytes()?;
            if !blob.is_empty() {
                let c = Chain::restore_local(p, blob)?;
                if c.id != local.id || local.pin() != Some((c.revision, c.head)) {
                    return Err(Storage);
                }
                local.checkpoint = Some(c);
            }
        }
        if format.1 >= 3 {
            let name = d.str()?;
            if (name.is_empty() && format.1 == 3) || !valid_device_name(name) {
                return Err(Storage);
            }
            local.device_name = Zeroizing::new(name.to_owned());
        }
        if format.1 >= 4 {
            let count = d.array()?.ok_or(Storage)?;
            if format.1 == 5 && count == 0 && d.position() == clear.len() {
                return Ok(Some(local));
            }
            let chain = local.checkpoint.as_ref().ok_or(Storage)?;
            if count == 0
                || count >= chain.devices.len() as u64
                || !chain.devices.contains_key(&local.device)
            {
                return Err(Storage);
            }
            for _ in 0..count {
                if d.array()? != Some(2) {
                    return Err(Storage);
                }
                let id = bytes(&mut d)?;
                if id == local.device
                    || !chain.devices.contains_key(&id)
                    || local.peers.insert(id, DeviceInfo::read(&mut d)?).is_some()
                {
                    return Err(Storage);
                }
            }
        }
        if d.position() != clear.len() {
            return Err(Storage);
        }
        Ok(Some(local))
    }
    /// Rename this installation only against the displayed checkpoint and name.
    /// No transport, membership event, credential creation or pending-operation replay.
    pub fn rename_current_device(
        &mut self,
        origin: &str,
        device: Key,
        revision: u64,
        previous: &str,
        name: &str,
    ) -> Result<()> {
        if !valid_device_name(name) || !valid_device_name(previous) {
            return Err(Invalid);
        }
        let mut l = self.load(origin)?.ok_or(Conflict)?;
        let chain = l.checkpoint.as_ref().ok_or(Conflict)?;
        if !l.pending.is_empty()
            || l.device != device
            || l.revision != revision
            || l.device_name.as_str() != previous
            || chain.device(device, 0)?.keys != l.keys()
        {
            return Err(Conflict);
        }
        if previous == name {
            return Ok(());
        }
        l.device_name = Zeroizing::new(name.to_owned());
        self.save(&l)
    }
    pub(crate) fn save(&mut self, l: &Local) -> Result<()> {
        let checkpoint = l
            .checkpoint
            .as_ref()
            .map(Chain::checkpoint)
            .unwrap_or_default();
        if checkpoint.len() + 4096 > MAX_SEALED {
            return Err(Storage);
        }
        let mut e = Encoder::new(Vec::with_capacity(4096 + checkpoint.len()));
        let named = !l.device_name.is_empty();
        let extended = l.deferred || !l.peers.is_empty();
        e.array(if extended {
            11
        } else if named {
            10
        } else {
            9
        })
        .unwrap()
        .u8(if l.deferred {
            5
        } else if extended {
            4
        } else if named {
            3
        } else {
            2
        })
        .unwrap()
        .bytes(&l.device)
        .unwrap()
        .bytes(l.sign.as_ref())
        .unwrap()
        .bytes(l.kem.as_ref())
        .unwrap()
        .bytes(&l.id)
        .unwrap()
        .u64(l.revision)
        .unwrap()
        .bytes(&l.head)
        .unwrap()
        .bytes(&l.pending)
        .unwrap()
        .bytes(&checkpoint)
        .unwrap();
        if named || extended {
            e.str(&l.device_name).unwrap();
        }
        if extended {
            e.array(l.peers.len() as u64).unwrap();
            for (key, info) in &l.peers {
                e.array(2).unwrap().bytes(key).unwrap();
                info.write(&mut e);
            }
        }
        let clear = Zeroizing::new(e.into_writer());
        if clear.len() > MAX_SEALED - 72 {
            return Err(Storage);
        }
        self.seal(&clear)
    }
    fn seal(&mut self, clear: &[u8]) -> Result<()> {
        let next = self.version.checked_add(1).ok_or(Storage)?;
        let aad = [&self.namespace[..], &next.to_be_bytes()].concat();
        let salt = random()?;
        let nonce = random()?;
        let encrypted = self
            .cipher(&salt)?
            .encrypt(
                XNonce::from_slice(&nonce[..24]),
                Payload {
                    aad: &aad,
                    msg: clear,
                },
            )
            .map_err(|_| Storage)?;
        let b = [&salt[..], &nonce[..24], &encrypted].concat();
        self.db.commit(
            self.namespace,
            &SealedRow {
                credential: self.credential,
                version: next,
                ciphertext: b,
            },
        )?;
        self.version = next;
        Ok(())
    }
}
#[cfg(all(target_os = "macos", feature = "native"))]
pub struct MacKeychain;
#[cfg(all(target_os = "macos", feature = "native"))]
impl KeyStore for MacKeychain {
    fn store_new(&mut self, id: Id, key: &SecretKey) -> custos::Result<()> {
        use security_framework::os::macos::keychain::SecKeychain;
        SecKeychain::default()
            .and_then(|keychain| {
                keychain.add_generic_password("dance.quid.tessera.v1", &encode(&id.0), key.expose())
            })
            .map_err(|_| custos::Error::Unavailable)
    }
    fn load(&mut self, id: Id) -> custos::Result<SecretKey> {
        let raw = Zeroizing::new(
            security_framework::passwords::get_generic_password(
                "dance.quid.tessera.v1",
                &encode(&id.0),
            )
            .map_err(|_| custos::Error::Unavailable)?,
        );
        SecretKey::from_bytes(&raw)
    }
}

#[cfg(test)]
impl Store {
    // Exercise the exact eight-field plaintext format shipped before checkpoints.
    pub(crate) fn save_v1_fixture(&mut self, l: &Local) -> Result<()> {
        let mut e = Encoder::new(Vec::new());
        e.array(8)
            .unwrap()
            .u8(1)
            .unwrap()
            .bytes(&l.device)
            .unwrap()
            .bytes(l.sign.as_ref())
            .unwrap()
            .bytes(l.kem.as_ref())
            .unwrap()
            .bytes(&l.id)
            .unwrap()
            .u64(l.revision)
            .unwrap()
            .bytes(&l.head)
            .unwrap()
            .bytes(&l.pending)
            .unwrap();
        self.seal(&Zeroizing::new(e.into_writer()))
    }
}

#[cfg(all(test, feature = "native"))]
#[test]
fn local_presence_is_read_only_and_provider_scoped() {
    let p = "https://identity.example";
    let file = std::env::temp_dir().canonicalize().unwrap().join(format!(
        "tessera-presence-{}.sqlite",
        encode(&Id::random().unwrap().0)
    ));
    let inspect = || Store::has_saved_identity(&file, p);
    assert_eq!(inspect(), Ok(false));
    assert!(!file.exists());
    let db = Connection::open(&file).unwrap();
    assert_eq!(inspect(), Err(Storage));
    db.execute_batch("CREATE TABLE secret(namespace BLOB PRIMARY KEY, credential BLOB, version INTEGER, ciphertext BLOB)").unwrap();
    let ns = storage_namespace(p);
    db.execute(
        "INSERT INTO secret VALUES (?, ?, 0, NULL)",
        params![ns, [0u8; 16]],
    )
    .unwrap();
    assert_eq!(inspect(), Ok(false));
    db.execute("UPDATE secret SET version=1", []).unwrap();
    assert_eq!(inspect(), Err(Storage));
    db.execute("UPDATE secret SET ciphertext=zeroblob(128)", [])
        .unwrap();
    let before = std::fs::read(&file).unwrap();
    assert_eq!(inspect(), Ok(true));
    assert_eq!(
        Store::has_saved_identity(&file, "https://other.example"),
        Ok(false)
    );
    assert_eq!(std::fs::read(&file).unwrap(), before);
    drop(db);
    std::fs::remove_file(file).unwrap();
}

#[cfg(any(
    all(
        feature = "desktop-credentials",
        any(test, windows, target_os = "linux")
    ),
    all(tessera_platform, any(target_os = "ios", target_os = "android"))
))]
pub mod desktop;

#[cfg(all(test, unix, feature = "native", tessera_platform))]
#[test]
fn reopened_database_accepts_parent_alias_but_rejects_linked_leaf() {
    use std::os::unix::fs::symlink;
    let dir = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(encode(&random().unwrap()));
    std::fs::create_dir(&dir).unwrap();
    let origin = "https://identity.example";
    let db = dir.join("identity.sqlite");
    let parent = dir.join("alias");
    let leaf = dir.join("leaf");
    symlink(&dir, &parent).unwrap();
    symlink(&db, &leaf).unwrap();
    let aliased = parent.join("identity.sqlite");
    let connection = Connection::open(&db).unwrap();
    connection.execute_batch("CREATE TABLE secret(namespace BLOB PRIMARY KEY, credential BLOB, version INTEGER, ciphertext BLOB)").unwrap();
    drop(connection);
    assert_eq!(database_path(&aliased).unwrap(), db);
    assert_eq!(Store::has_saved_identity(&aliased, origin), Ok(false));
    assert_eq!(Store::has_saved_identity(&leaf, origin), Err(Storage));
    assert_eq!(database_path(&leaf), Err(Storage));
    std::fs::remove_file(leaf).unwrap();
    std::fs::remove_file(parent).unwrap();
    std::fs::remove_file(db).unwrap();
    std::fs::remove_dir(dir).unwrap();
}
