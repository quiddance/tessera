use super::*;
use std::mem::size_of_val;
use std::{
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Component, Prefix},
    ptr::null_mut,
};
use windows_sys::Win32::{
    Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE},
    Security::{
        ACL_REVISION, AddAccessAllowedAce, GetTokenInformation, InitializeAcl,
        InitializeSecurityDescriptor, SE_DACL_PROTECTED, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR,
        SetSecurityDescriptorControl, SetSecurityDescriptorDacl, TOKEN_QUERY, TOKEN_USER,
        TokenUser,
    },
    Storage::FileSystem::{
        CREATE_NEW, CreateFileW, FILE_ALL_ACCESS, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_WRITE_THROUGH,
        FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK, GetDriveTypeW, GetFileType,
        GetVolumeInformationByHandleW,
    },
    System::{
        SystemServices::{FILE_PERSISTENT_ACLS, SECURITY_DESCRIPTOR_REVISION},
        Threading::{GetCurrentProcess, OpenProcessToken},
        WindowsProgramming::{DRIVE_FIXED, DRIVE_REMOVABLE},
    },
};

fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain([0]).collect()
}

fn private_file(path: &Path) -> Result<File> {
    let mut raw = null_mut();
    // SAFETY: valid process pseudo-handle and writable output. The returned
    // token is owned by this function and closed when the guard drops.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) } == 0 {
        return Err(Storage);
    }
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    // Aligned storage for TOKEN_USER + SID and one access-allowed ACE.
    // Fail closed if the OS requires more space.
    let mut user = [0usize; 64];
    let mut acl = [0u32; 64];
    let mut size = 0;
    let mut desc = SECURITY_DESCRIPTOR::default();
    let sd = (&mut desc as *mut SECURITY_DESCRIPTOR).cast();
    let dacl = acl.as_mut_ptr().cast();
    // SAFETY: buffers and the SID inside user remain valid until CreateFileW
    // returns. Check each initialization before consuming the next structure.
    unsafe {
        if GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            user.as_mut_ptr().cast(),
            size_of_val(&user) as u32,
            &mut size,
        ) == 0
        {
            return Err(Storage);
        }
        let sid = (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        if InitializeAcl(dacl, size_of_val(&acl) as u32, ACL_REVISION) == 0
            || AddAccessAllowedAce(dacl, ACL_REVISION, FILE_ALL_ACCESS, sid) == 0
            || InitializeSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION) == 0
            || SetSecurityDescriptorDacl(sd, 1, dacl, 0) == 0
            || SetSecurityDescriptorControl(sd, SE_DACL_PROTECTED, SE_DACL_PROTECTED) == 0
        {
            return Err(Storage);
        }
        let attrs = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let handle = CreateFileW(
            wide(path).as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            &attrs,
            CREATE_NEW,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH,
            null_mut(),
        );
        if handle == INVALID_HANDLE_VALUE {
            return Err(Storage);
        }
        Ok(File::from_raw_handle(handle))
    }
}

fn persistent_acls(file: &File) -> bool {
    let mut flags = 0;
    // SAFETY: live directory handle, writable flags and omitted optional outputs.
    let ok = unsafe {
        GetVolumeInformationByHandleW(
            file.as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            &mut flags,
            null_mut(),
            0,
        )
    };
    ok != 0 && flags & FILE_PERSISTENT_ACLS != 0
}

pub(super) fn open(path: &Path, create: bool) -> Result<(File, Vec<File>)> {
    let Some(Component::Prefix(prefix)) = path.components().next() else {
        return Err(Storage);
    };
    if !matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)) {
        return Err(Storage);
    }
    for component in path.components() {
        if let Component::Normal(name) = component {
            let name = name.to_str().ok_or(Storage)?;
            if name.ends_with([' ', '.']) || name.contains([':', '/', '\\', '\0']) {
                return Err(Storage);
            }
        }
    }
    let mut parents: Vec<_> = path.ancestors().skip(1).collect();
    parents.reverse();
    // SAFETY: the drive root is NUL terminated and live throughout the call.
    let drive = unsafe { GetDriveTypeW(wide(parents.first().ok_or(Storage)?).as_ptr()) };
    if !matches!(drive, DRIVE_FIXED | DRIVE_REMOVABLE) {
        return Err(Storage);
    }
    // Hold each ancestor without delete sharing so it cannot be renamed out
    // from under the operation. Reject junctions and other reparse points.
    let mut guards = Vec::new();
    for dir in parents {
        let guard = File::options()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(dir)
            .map_err(|_| Storage)?;
        let meta = guard.metadata().map_err(|_| Storage)?;
        if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(Storage);
        }
        guards.push(guard);
    }
    let file = if create {
        if !persistent_acls(guards.last().ok_or(Storage)?) {
            return Err(Storage);
        }
        private_file(path)?
    } else {
        File::options()
            .read(true)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .map_err(|_| Storage)?
    };
    // SAFETY: file owns the handle throughout this check.
    if unsafe { GetFileType(file.as_raw_handle()) } != FILE_TYPE_DISK
        || file.metadata().map_err(|_| Storage)?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT
            != 0
    {
        return Err(Storage);
    }
    Ok((file, guards))
}
