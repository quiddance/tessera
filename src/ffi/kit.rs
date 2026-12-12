use super::*;
use std::{
    fs::File,
    io::{Read, Seek, Write},
    path::Path,
};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::open;

const LIMIT: u64 = 1024;

// Keep both handles through readback. Never truncate, replace or unlink a
// destination, including on a short write or an ambiguous flush.
pub(super) fn kit_file(file: &str, write: Option<&str>) -> Result<Zeroizing<String>> {
    if write.is_some() {
        operation::stage(Stage::SaveKit);
        operation::reconcile();
    } else {
        operation::stage(Stage::ReadKit);
    }
    let path = Path::new(file);
    if !path.is_absolute()
        || path.file_name().is_none()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(Storage);
    }
    if write.is_some_and(|s| s.is_empty() || s.len() as u64 > LIMIT) {
        return Err(Invalid);
    }
    let (mut f, _parents) = open(path, write.is_some())?;
    let metadata = f.metadata().map_err(|_| Storage)?;
    if !metadata.is_file() || metadata.len() > LIMIT {
        return Err(Storage);
    }
    if let Some(s) = write {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.mode() & 0o077 != 0 || metadata.nlink() != 1 {
                return Err(Storage);
            }
        }
        f.write_all(s.as_bytes())
            .and_then(|_| f.sync_all())
            .and_then(|_| f.rewind())
            .map_err(|_| Storage)?;
        #[cfg(unix)]
        _parents.sync_all().map_err(|_| Storage)?;
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(LIMIT as usize + 1));
    f.take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Storage)?;
    if bytes.len() as u64 > LIMIT || write.is_some_and(|s| s.as_bytes() != bytes.as_slice()) {
        return Err(Storage);
    }
    Ok(Zeroizing::new(
        std::str::from_utf8(&bytes).map_err(|_| Invalid)?.to_owned(),
    ))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn open(path: &Path, create: bool) -> Result<(File, File)> {
    use rustix::fs::{Mode, OFlags, openat};
    #[cfg(target_os = "linux")]
    use std::path::Component;
    #[cfg(target_os = "linux")]
    let mut dir = File::open("/").map_err(|_| Storage)?;
    let safe = OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY;
    // Android grants traversal, but not directory reads, on system ancestors.
    // Open the trusted, app-private parent directly. The selected leaf remains relative.
    #[cfg(target_os = "android")]
    let dir = {
        use std::os::unix::fs::OpenOptionsExt;
        let parent = path
            .parent()
            .ok_or(Storage)?
            .canonicalize()
            .map_err(|_| Storage)?;
        File::options()
            .read(true)
            .custom_flags((safe | OFlags::DIRECTORY).bits() as i32)
            .open(parent)
            .map_err(|_| Storage)?
    };
    #[cfg(target_os = "linux")]
    for c in path.parent().ok_or(Storage)?.components() {
        if let Component::Normal(name) = c {
            dir = openat(
                &dir,
                name,
                safe | OFlags::DIRECTORY | OFlags::RDONLY,
                Mode::empty(),
            )
            .map_err(|_| Storage)?
            .into();
        }
    }
    let flags = if create {
        OFlags::CREATE | OFlags::EXCL | OFlags::RDWR
    } else {
        OFlags::RDONLY
    };
    let file = openat(
        &dir,
        path.file_name().ok_or(Storage)?,
        safe | flags,
        Mode::RUSR | Mode::WUSR,
    )
    .map_err(|_| Storage)?;
    Ok((file.into(), dir))
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn open(path: &Path, create: bool) -> Result<(File, File)> {
    use std::os::unix::fs::OpenOptionsExt;
    // Darwin sys/fcntl.h. Resolve aliases such as /var before enforcing a
    // no-symlink open on the resolved path. Never resolve the selected leaf.
    const O_NOFOLLOW_ANY: i32 = 0x20000000;
    const O_NONBLOCK: i32 = 0x4;
    let parent = path
        .parent()
        .ok_or(Storage)?
        .canonicalize()
        .map_err(|_| Storage)?;
    let dir = File::open(&parent).map_err(|_| Storage)?;
    let path = parent.join(path.file_name().ok_or(Storage)?);
    let file = File::options()
        .read(true)
        .write(create)
        .create_new(create)
        .custom_flags(O_NOFOLLOW_ANY | O_NONBLOCK)
        .mode(0o600)
        .open(path)
        .map_err(|_| Storage)?;
    Ok((file, dir))
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn recovery_export_is_private_exclusive_and_bounded() {
        let dir = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(encode(&random().unwrap()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("Tést kit.恢复");
        let name = path.to_str().unwrap();
        let fixture: serde_json::Value =
            serde_json::from_slice(include_bytes!("../../tests/fixtures/v1.json")).unwrap();
        let value = fixture["kit"].as_str().unwrap();
        assert!(kit_file("relative", Some(value)).is_err());
        assert!(kit_file(dir.to_str().unwrap(), None).is_err());
        assert!(kit_file(name, None).is_err());
        assert_eq!(kit_file(name, Some(&"x".repeat(1025))).err(), Some(Invalid));
        assert!(!path.exists());
        assert!(kit_file(name, Some(value)).unwrap().as_str() == value);
        assert_eq!(kit_file(name, Some("replacement")).err(), Some(Storage));
        assert!(Kit::parse("https://identity.example", &kit_file(name, None).unwrap()).is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, symlink};
            assert_eq!(fs::metadata(&path).unwrap().mode() & 0o077, 0);
            let link = dir.join("link");
            symlink(&path, &link).unwrap();
            assert!(kit_file(link.to_str().unwrap(), None).is_err());
            assert!(kit_file(link.to_str().unwrap(), Some(value)).is_err());
            fs::remove_file(link).unwrap();
        }
        #[cfg(windows)]
        {
            assert!(kit_file(&format!("{name}:stream"), Some(value)).is_err());
            assert!(kit_file(r"\\server\share\kit", None).is_err());
        }
        fs::write(&path, [0; 1025]).unwrap();
        assert_eq!(kit_file(name, None).err(), Some(Storage));
        fs::write(&path, [255]).unwrap();
        assert_eq!(kit_file(name, None).err(), Some(Invalid));
        fs::remove_file(&path).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
