//! Opt-in, synchronous desktop adapters for Custos. Run on a blocking worker.
use crate::wire::{Key, hash, provider};
use custos::{Error, Id, KeyStore, Result, SecretKey};
use zeroize::Zeroizing;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::linux_secret_service;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::windows_dpapi;

trait ProtectedRecords {
    fn insert(&self, address: &Key, record: &[u8]) -> Result<()>;
    fn read(&self, address: &Key) -> Result<Zeroizing<Vec<u8>>>;
}

struct Scoped<B> {
    scope: Key,
    records: B,
}

pub(crate) fn valid_app(app: &str) -> bool {
    !app.is_empty()
        && app.len() <= 255
        && app
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
}

impl<B> Scoped<B> {
    fn new(app: &str, origin: &str, records: B) -> Result<Self> {
        provider(origin).map_err(|_| Error::InvalidFormat)?;
        if !valid_app(app) {
            return Err(Error::InvalidFormat);
        }
        let scope = hash(format!("Tessera/v1/local-wrapping-key/{app}/{origin}").as_bytes());
        Ok(Self { scope, records })
    }

    fn address(&self, id: Id) -> Key {
        let mut bytes = [0; 48];
        bytes[..32].copy_from_slice(&self.scope);
        bytes[32..].copy_from_slice(&id.0);
        hash(&bytes)
    }
}

// Check for misfiled or garbled records even when the platform reports success.
// The checksum stays inside OS protection. It does not authenticate the OS.
fn checksum(address: &Key, key: &SecretKey) -> Key {
    let mut input = Zeroizing::new([0; 64]);
    input[..32].copy_from_slice(address);
    input[32..].copy_from_slice(key.expose());
    hash(&input[..])
}

impl<B: ProtectedRecords> KeyStore for Scoped<B> {
    fn store_new(&mut self, id: Id, key: &SecretKey) -> Result<()> {
        let address = self.address(id);
        let mut record = Zeroizing::new([0; 64]);
        record[..32].copy_from_slice(&checksum(&address, key));
        record[32..].copy_from_slice(key.expose());
        self.records.insert(&address, &record[..])
    }

    fn load(&mut self, id: Id) -> Result<SecretKey> {
        let address = self.address(id);
        let record = self.records.read(&address)?;
        if record.len() != 64 {
            return Err(Error::InvalidFormat);
        }
        let key = SecretKey::from_bytes(&record[32..])?;
        if record[..32] != checksum(&address, &key) {
            return Err(Error::Authentication);
        }
        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    const APP: &str = "org.example.test";
    const ORIGIN: &str = "https://identity.example";

    #[derive(Default)]
    struct Records(RefCell<HashMap<Key, Zeroizing<Vec<u8>>>>);

    impl ProtectedRecords for &Records {
        fn insert(&self, address: &Key, record: &[u8]) -> Result<()> {
            let mut records = self.0.borrow_mut();
            if records.contains_key(address) {
                return Err(Error::Conflict);
            }
            records.insert(*address, Zeroizing::new(record.to_vec()));
            Ok(())
        }
        fn read(&self, address: &Key) -> Result<Zeroizing<Vec<u8>>> {
            self.0
                .borrow()
                .get(address)
                .cloned()
                .ok_or(Error::Unavailable)
        }
    }

    #[test]
    fn scope_and_record_integrity() {
        let records = Records::default();
        assert!(Scoped::new("", ORIGIN, &records).is_err());
        assert!(Scoped::new("a/b", ORIGIN, &records).is_err());
        assert!(Scoped::new(APP, "http://example.org", &records).is_err());
        let mut keys = Scoped::new(APP, ORIGIN, &records).unwrap();
        let id = Id::random().unwrap();
        let key = SecretKey::generate().unwrap();
        keys.store_new(id, &key).unwrap();
        assert!(matches!(keys.store_new(id, &key), Err(Error::Conflict)));
        assert!(keys.load(id).unwrap().expose() == key.expose());
        let address = keys.address(id);
        let mut other = Scoped::new(APP, "https://other.example", &records).unwrap();
        assert!(other.load(id).is_err());
        assert!(
            Scoped::new("org.example.other", ORIGIN, &records)
                .unwrap()
                .load(id)
                .is_err()
        );
        assert!(keys.load(Id::random().unwrap()).is_err());
        let record = keys.records.read(&address).unwrap();
        records.0.borrow_mut().insert(other.address(id), record);
        assert!(matches!(other.load(id), Err(Error::Authentication)));
        records.0.borrow_mut().get_mut(&address).unwrap()[63] ^= 1;
        assert!(matches!(keys.load(id), Err(Error::Authentication)));
        records
            .0
            .borrow_mut()
            .get_mut(&address)
            .unwrap()
            .truncate(32);
        assert!(matches!(keys.load(id), Err(Error::InvalidFormat)));
    }

    #[test]
    fn sealed_identity_roundtrip() {
        let records = Records::default();
        crate::tests::desktop_roundtrip(|| Scoped::new(APP, ORIGIN, &records).unwrap());
    }
}

#[cfg(all(tessera_platform, any(target_os = "ios", target_os = "android")))]
mod mobile;
#[cfg(all(tessera_platform, any(target_os = "ios", target_os = "android")))]
pub use mobile::mobile_credentials;
