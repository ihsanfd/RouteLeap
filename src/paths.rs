// SPDX-License-Identifier: AGPL-3.0-only
//! Shared by the installer and the packet component. No UI dependency.
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::FromRawHandle;
use std::path::{Component, Path, PathBuf, Prefix};
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE, GetDriveTypeW, OPEN_EXISTING,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::UI::Shell::SHGetKnownFolderPath;
use windows_sys::core::GUID;

pub fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(Some(0)).collect()
}
pub fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
pub fn hr(value: i32) -> io::Result<()> {
    if value < 0 {
        Err(io::Error::from_raw_os_error(value))
    } else {
        Ok(())
    }
}

pub fn folder(id: &GUID) -> io::Result<PathBuf> {
    folder_for(id, null_mut())
}

pub(crate) fn folder_for(id: &GUID, token: windows_sys::Win32::Foundation::HANDLE) -> io::Result<PathBuf> {
    let mut ptr = null_mut();
    unsafe {
        hr(SHGetKnownFolderPath(id, 0, token, &mut ptr))?;
        if ptr.is_null() {
            return Err(invalid("Missing known folder"));
        }
        let mut len = 0;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        let path = PathBuf::from(OsString::from_wide(std::slice::from_raw_parts(ptr, len)));
        CoTaskMemFree(ptr.cast());
        Ok(path)
    }
}

// Keep every ancestor open without delete sharing while using its pathname. Reject
// reparse points rather than following a redirect into an unrelated installation.
pub fn lock_dir(path: &Path) -> io::Result<File> {
    let name = wide(path.as_os_str());
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { File::from_raw_handle(handle) };
    let metadata = file.metadata()?;
    if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(invalid(
            "Installation path contains a reparse point or non-directory",
        ));
    }
    Ok(file)
}

pub fn lock_tree(path: &Path) -> io::Result<Vec<File>> {
    let mut parts = path.components();
    let prefix = match parts.next() {
        Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)) => p,
        _ => return Err(invalid("Installation path must be a local drive path")),
    };
    if !matches!(parts.next(), Some(Component::RootDir)) {
        return Err(invalid("Path is not absolute"));
    }
    let mut current = PathBuf::from(prefix.as_os_str());
    current.push("\\");
    if unsafe { GetDriveTypeW(wide(current.as_os_str()).as_ptr()) } != 3 {
        return Err(invalid("Installation path is not on a fixed local drive"));
    }
    let mut locks = vec![lock_dir(&current)?];
    for part in parts {
        match part {
            Component::Normal(name) => current.push(name),
            _ => return Err(invalid("Unsafe path component")),
        }
        locks.push(lock_dir(&current)?);
    }
    Ok(locks)
}
