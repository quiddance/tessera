//! The host supplies an app-private directory and an OS-backed Custos adapter.
use super::*;
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use custos::{Id, KeyStore, SecretKey};
use rusqlite::{Connection, OptionalExtension, params};
pub struct Store {
    db: Connection,
    namespace: Key,
    root: SecretKey,
    version: i64,
}
impl Store {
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
    pub fn init(mut db: Connection, origin: &str, keys: &mut impl KeyStore) -> Result<Self> {
        provider(origin)?;
        let namespace = hash(format!("QUiDDANCE-V1/storage/{origin}").as_bytes());
        db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA fullfsync=ON; PRAGMA synchronous=EXTRA; PRAGMA secure_delete=ON; CREATE TABLE IF NOT EXISTS secret(namespace BLOB PRIMARY KEY, credential BLOB UNIQUE NOT NULL, version INTEGER NOT NULL, ciphertext BLOB);").map_err(|_|Storage)?;
        let tx = db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|_| Storage)?;
        let row: Option<([u8; 16], i64)> = tx
            .query_row(
                "SELECT credential,version FROM secret WHERE namespace=?",
                [namespace],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|_| Storage)?;
        let (root, version) = if let Some((id, v)) = row {
            (keys.load(Id(id)).map_err(|_| Storage)?, v)
        } else {
            let id = Id::random().map_err(|_| Entropy)?;
            let root = SecretKey::generate().map_err(|_| Entropy)?;
            keys.store_new(id, &root).map_err(|_| Storage)?;
            let check = keys.load(id).map_err(|_| Storage)?;
            if check.expose() != root.expose() {
                return Err(Storage);
            }
            tx.execute(
                "INSERT INTO secret VALUES(?,?,0,NULL)",
                params![namespace, id.0],
            )
            .map_err(|_| Storage)?;
            (root, 0)
        };
        tx.commit().map_err(|_| Storage)?;
        Ok(Self {
            db,
            namespace,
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
    pub(crate) fn load(&self, p: &str) -> Result<Option<Local>> {
        if self.namespace != hash(format!("QUiDDANCE-V1/storage/{p}").as_bytes()) {
            return Err(Storage);
        }
        let b: Option<Vec<u8>> = self
            .db
            .query_row(
                "SELECT ciphertext FROM secret WHERE namespace=? AND version=?",
                params![self.namespace, self.version],
                |r| r.get(0),
            )
            .map_err(|_| Storage)?;
        if self.version == 0 && b.is_none() {
            return Ok(None);
        }
        let b = b
            .filter(|b| (72..=8192).contains(&b.len()))
            .ok_or(Storage)?;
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
        if d.array()? != Some(8) || d.u8()? != 1 {
            return Err(Storage);
        }
        let local = Local {
            device: bytes(&mut d)?,
            sign: Zeroizing::new(bytes(&mut d)?),
            kem: Zeroizing::new(bytes(&mut d)?),
            id: bytes(&mut d)?,
            revision: d.u64()?,
            head: bytes(&mut d)?,
            pending: d.bytes()?.to_vec(),
        };
        if d.position() != clear.len() {
            return Err(Storage);
        }
        Ok(Some(local))
    }
    pub(crate) fn save(&mut self, l: &Local) -> Result<()> {
        let mut e = Encoder::new(Vec::with_capacity(4096));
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
        let clear = Zeroizing::new(e.into_writer());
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
                    msg: &clear,
                },
            )
            .map_err(|_| Storage)?;
        let b = [&salt[..], &nonce[..24], &encrypted].concat();
        let n = self
            .db
            .execute(
                "UPDATE secret SET version=?,ciphertext=? WHERE namespace=? AND version=?",
                params![next, b, self.namespace, self.version],
            )
            .map_err(|_| Storage)?;
        if n != 1 {
            return Err(Conflict);
        }
        self.version = next;
        Ok(())
    }
}
#[cfg(target_os = "macos")]
pub struct MacKeychain;
#[cfg(target_os = "macos")]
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
