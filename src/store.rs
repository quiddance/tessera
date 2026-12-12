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
impl Store {
    #[cfg(feature = "native")]
    pub fn open(path: &std::path::Path, origin: &str, keys: &mut impl KeyStore) -> Result<Self> {
        if !path.is_absolute() || path.is_symlink() {
            return Err(Storage);
        }
        let path = path
            .parent()
            .ok_or(Storage)?
            .canonicalize()
            .map_err(|_| Storage)?
            .join(path.file_name().ok_or(Storage)?);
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
        mut db: impl SealedRows + 'static,
        origin: &str,
        keys: &mut impl KeyStore,
    ) -> Result<Self> {
        provider(origin)?;
        let namespace = hash(format!("QUiDDANCE-V1/storage/{origin}").as_bytes());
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
        if self.namespace != hash(format!("QUiDDANCE-V1/storage/{p}").as_bytes()) {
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
        if !matches!(format, (Some(8), 1) | (Some(9), 2)) {
            return Err(Storage);
        }
        let mut local = Local {
            checkpoint: None,
            device: bytes(&mut d)?,
            sign: Zeroizing::new(bytes(&mut d)?),
            kem: Zeroizing::new(bytes(&mut d)?),
            id: bytes(&mut d)?,
            revision: d.u64()?,
            head: bytes(&mut d)?,
            pending: d.bytes()?.to_vec(),
        };
        if format.1 == 2 {
            let blob = d.bytes()?;
            if !blob.is_empty() {
                let c = Chain::restore_local(p, blob)?;
                if c.id != local.id || local.pin() != Some((c.revision, c.head)) {
                    return Err(Storage);
                }
                local.checkpoint = Some(c);
            }
        }
        if d.position() != clear.len() {
            return Err(Storage);
        }
        Ok(Some(local))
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
        e.array(9)
            .unwrap()
            .u8(2)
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
        let clear = Zeroizing::new(e.into_writer());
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
