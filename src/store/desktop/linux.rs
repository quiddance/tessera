use super::*;
use crate::wire::encode;
use secret_service::{EncryptionType, blocking::SecretService};
use std::collections::HashMap;

struct Keyring;

/// Use the unlocked default Secret Service collection. Supply a stable app ID and
/// the same canonical provider passed to Store. Opening this adapter performs no I/O.
pub fn linux_secret_service(app: &str, origin: &str) -> Result<impl KeyStore + use<>> {
    Scoped::new(app, origin, Keyring)
}

fn unavailable(_: secret_service::Error) -> Error {
    Error::Unavailable
}

fn attributes(address: &str) -> HashMap<&str, &str> {
    HashMap::from([("tessera-wrapping-key-v1", address)])
}

impl ProtectedRecords for Keyring {
    fn insert(&self, address: &Key, record: &[u8]) -> Result<()> {
        let service = SecretService::connect(EncryptionType::Dh).map_err(unavailable)?;
        let collection = service.get_default_collection().map_err(unavailable)?;
        collection.ensure_unlocked().map_err(unavailable)?;
        let tag = encode(address);
        if !collection
            .search_items(attributes(&tag))
            .map_err(unavailable)?
            .is_empty()
        {
            return Err(Error::Conflict);
        }
        // Secret Service has no unique constraint. Never replace another writer's
        // item. Store reloads the key before committing the row and rejects ties.
        collection
            .create_item(
                "Tessera local wrapping key",
                attributes(&tag),
                record,
                false,
                "application/octet-stream",
            )
            .map_err(unavailable)?;
        Ok(())
    }

    fn read(&self, address: &Key) -> Result<Zeroizing<Vec<u8>>> {
        let service = SecretService::connect(EncryptionType::Dh).map_err(unavailable)?;
        let collection = service.get_default_collection().map_err(unavailable)?;
        collection.ensure_unlocked().map_err(unavailable)?;
        let tag = encode(address);
        let items = collection
            .search_items(attributes(&tag))
            .map_err(unavailable)?;
        let item = match items.as_slice() {
            [item] => item,
            [] => return Err(Error::Unavailable),
            _ => return Err(Error::Conflict),
        };
        item.ensure_unlocked().map_err(unavailable)?;
        item.get_secret().map(Zeroizing::new).map_err(unavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires a disposable bus and default keyring, locks the collection"]
    fn isolated_keyring() {
        assert_eq!(
            std::env::var("TESSERA_DISPOSABLE_KEYRING").as_deref(),
            Ok("1")
        );
        let app = "org.example.test";
        let origin = "https://identity.example";
        crate::tests::desktop_roundtrip(|| linux_secret_service(app, origin).unwrap());
        let mut keys = linux_secret_service(app, origin).unwrap();
        let id = Id::random().unwrap();
        let key = SecretKey::generate().unwrap();
        assert!(keys.load(id).is_err());
        keys.store_new(id, &key).unwrap();
        assert!(matches!(
            keys.store_new(id, &SecretKey::generate().unwrap()),
            Err(Error::Conflict)
        ));
        let mut reopened = linux_secret_service(app, origin).unwrap();
        assert!(reopened.load(id).unwrap().expose() == key.expose());
        let service = SecretService::connect(EncryptionType::Dh).unwrap();
        let collection = service.get_default_collection().unwrap();
        let tag = encode(&Scoped::new(app, origin, Keyring).unwrap().address(id));
        collection
            .create_item(
                "Duplicate",
                attributes(&tag),
                &[0; 64],
                false,
                "application/octet-stream",
            )
            .unwrap();
        assert!(matches!(keys.load(id), Err(Error::Conflict)));
        let other = Id::random().unwrap();
        keys.store_new(other, &key).unwrap();
        collection.lock().unwrap();
        assert!(matches!(keys.load(other), Err(Error::Unavailable)));
        assert!(matches!(
            keys.store_new(Id::random().unwrap(), &key),
            Err(Error::Unavailable)
        ));
    }
}
