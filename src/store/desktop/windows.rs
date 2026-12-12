use super::*;
use std::fs::OpenOptions;
use std::io::{ErrorKind, Read, Write};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    },
    Storage::FileSystem::{FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT},
};
use zeroize::Zeroize;

const MAX_BLOB: u64 = 4096;
struct Dpapi(PathBuf);

/// The caller owns the ACL and lifetime of an existing app-private, local,
/// non-roaming directory. Pass the same canonical origin used for Store.
pub fn windows_dpapi(app: &str, origin: &str, directory: &Path) -> Result<impl KeyStore + use<>> {
    if !directory.is_absolute() {
        return Err(Error::InvalidFormat);
    }
    let meta = directory
        .symlink_metadata()
        .map_err(|_| Error::Unavailable)?;
    if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(Error::Unavailable);
    }
    Scoped::new(app, origin, Dpapi(directory.to_owned()))
}

fn blob(data: &[u8]) -> Result<CRYPT_INTEGER_BLOB> {
    Ok(CRYPT_INTEGER_BLOB {
        cbData: data.len().try_into().map_err(|_| Error::InvalidFormat)?,
        pbData: data.as_ptr().cast_mut(),
    })
}

enum Operation {
    Protect,
    Unprotect,
}

fn dpapi(operation: Operation, address: &Key, data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let input = blob(data)?;
    let entropy = blob(address)?;
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: the input buffers remain live and read-only throughout the call.
    // Use current-user scope and suppress interactive prompts in both directions.
    let success = unsafe {
        match operation {
            Operation::Protect => CryptProtectData(
                &input,
                null(),
                &entropy,
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            ),
            Operation::Unprotect => CryptUnprotectData(
                &input,
                null_mut(),
                &entropy,
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            ),
        }
    };
    if success == 0 || output.pbData.is_null() {
        return Err(Error::Unavailable);
    }
    // SAFETY: on success DPAPI returns an owned LocalAlloc buffer of cbData
    // bytes. Wipe it before freeing, including on an unexpected output length.
    unsafe {
        let bytes = std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize);
        let result = if bytes.is_empty() || bytes.len() as u64 > MAX_BLOB {
            Err(Error::InvalidFormat)
        } else {
            Ok(Zeroizing::new(bytes.to_vec()))
        };
        bytes.zeroize();
        LocalFree(output.pbData.cast());
        result
    }
}

impl Dpapi {
    fn path(&self, address: &Key) -> PathBuf {
        // Hex preserves distinct addresses on case-insensitive volumes.
        use std::fmt::Write;
        let mut name = String::with_capacity(64);
        for byte in address {
            write!(name, "{byte:02x}").expect("string write");
        }
        self.0.join(name).with_extension("dpapi")
    }
}

impl ProtectedRecords for Dpapi {
    fn insert(&self, address: &Key, record: &[u8]) -> Result<()> {
        let sealed = dpapi(Operation::Protect, address, record)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .share_mode(0)
            .open(self.path(address))
            .map_err(|e| match e.kind() {
                ErrorKind::AlreadyExists => Error::Conflict,
                _ => Error::Unavailable,
            })?;
        file.write_all(&sealed)
            .and_then(|_| file.sync_all())
            .map_err(|_| Error::Unavailable)
    }

    fn read(&self, address: &Key) -> Result<Zeroizing<Vec<u8>>> {
        let file = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(self.path(address))
            .map_err(|_| Error::Unavailable)?;
        let meta = file.metadata().map_err(|_| Error::Unavailable)?;
        if !meta.is_file()
            || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || !(1..=MAX_BLOB).contains(&meta.len())
        {
            return Err(Error::InvalidFormat);
        }
        let mut sealed = Vec::with_capacity(meta.len() as usize);
        file.take(MAX_BLOB + 1)
            .read_to_end(&mut sealed)
            .map_err(|_| Error::Unavailable)?;
        if sealed.len() as u64 != meta.len() {
            return Err(Error::InvalidFormat);
        }
        dpapi(Operation::Unprotect, address, &sealed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn current_user_dpapi() {
        let id = Id::random().unwrap();
        let root = std::env::temp_dir().join(crate::wire::encode(&id.0));
        fs::create_dir(&root).unwrap();
        let open = || windows_dpapi("org.example.test", "https://identity.example", &root).unwrap();
        let key = SecretKey::generate().unwrap();
        let mut keys = open();
        assert!(keys.load(id).is_err());
        keys.store_new(id, &key).unwrap();
        assert!(matches!(
            keys.store_new(id, &SecretKey::generate().unwrap()),
            Err(Error::Conflict)
        ));
        assert!(open().load(id).unwrap().expose() == key.expose());
        let scope = Scoped::new(
            "org.example.test",
            "https://identity.example",
            Dpapi(root.clone()),
        )
        .unwrap();
        let path = scope.records.path(&scope.address(id));
        let mut encrypted = fs::read(&path).unwrap();
        assert!(!encrypted.windows(32).any(|b| b == key.expose()));
        assert!(dpapi(Operation::Unprotect, &[0; 32], &encrypted).is_err());
        let middle = encrypted.len() / 2;
        encrypted[middle] ^= 1;
        fs::write(&path, encrypted).unwrap();
        assert!(keys.load(id).is_err());
        fs::write(&path, [0; MAX_BLOB as usize + 1]).unwrap();
        assert!(matches!(keys.load(id), Err(Error::InvalidFormat)));
        fs::remove_file(path).unwrap();
        let saved = crate::tests::desktop_roundtrip(open);
        fs::remove_file(scope.records.path(&scope.address(saved))).unwrap();
        fs::remove_dir(&root).unwrap();
    }
}
