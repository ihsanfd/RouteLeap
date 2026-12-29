// SPDX-License-Identifier: AGPL-3.0-only
//! Account-bound receipts for verified update downloads.
use crate::paths::{invalid, lock_tree};
use ring::digest::{Context, SHA256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read},
    os::windows::{fs::{MetadataExt, OpenOptionsExt}, io::AsRawHandle},
    path::Path,
    ptr,
};
#[cfg(any(not(routeleap_setup), test))]
use std::io::Write;
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::Cryptography::{CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData},
    Storage::FileSystem::{DELETE, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
        FileDispositionInfo, FILE_DISPOSITION_INFO, SetFileInformationByHandle},
};

const RECEIPT: &str = "verified.receipt";
const LIMIT: u64 = 128 * 1024 * 1024;

fn transform(bytes: &[u8], protect: bool) -> io::Result<Vec<u8>> {
    let input = CRYPT_INTEGER_BLOB { cbData: bytes.len() as u32, pbData: bytes.as_ptr().cast_mut() };
    let mut output = CRYPT_INTEGER_BLOB::default();
    let ok = unsafe {
        if protect {
            CryptProtectData(&input, ptr::null(), ptr::null(), ptr::null(), ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut output)
        } else {
            CryptUnprotectData(&input, ptr::null_mut(), ptr::null(), ptr::null(), ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut output)
        }
    };
    if ok == 0 { return Err(io::Error::last_os_error()); }
    let result = if output.cbData == 0 { Vec::new() } else {
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }.to_vec()
    };
    if !output.pbData.is_null() { unsafe { LocalFree(output.pbData.cast()); } }
    Ok(result)
}

fn directory_name(name: &str) -> bool {
    name.strip_prefix("RouteLeap-").is_some_and(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

fn setup_name(name: &str) -> bool {
    name.strip_prefix("RouteLeap-").and_then(|s| s.strip_suffix("-Setup.exe"))
        .is_some_and(|v| !v.is_empty() && v.len() <= 96 && v.bytes().all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'b' | b'e' | b't' | b'a')))
}

#[cfg(any(routeleap_setup, test))]
pub(crate) fn download_id(path: &Path) -> Option<u128> {
    if !setup_name(path.file_name()?.to_str()?) { return None; }
    let dir = path.parent()?;
    if !dir.parent()?.file_name()?.eq_ignore_ascii_case(std::ffi::OsStr::new("Temp")) { return None; }
    let name = dir.file_name()?.to_str()?;
    if !directory_name(name) { return None; }
    u128::from_str_radix(name.strip_prefix("RouteLeap-")?, 16).ok()
}

#[cfg(any(not(routeleap_setup), test))]
fn receipt_data(dir: &str, name: &str, hash: &[u8; 32]) -> Vec<u8> {
    let mut data = format!("RouteLeap verified update v1\n{dir}\n{name}\n").into_bytes();
    data.extend_from_slice(hash);
    data
}

// The receipt is not permission to execute. Both launch and removal must
// compare the pinned file to this signed-manifest digest independently.
#[cfg(any(not(routeleap_setup), test))]
pub(crate) fn record(dir: &Path, name: &str, hash: &[u8; 32]) -> io::Result<()> {
    let component = dir.file_name().and_then(|s| s.to_str()).ok_or_else(|| invalid("Invalid update directory"))?;
    if !directory_name(component) || !setup_name(name) { return Err(invalid("Invalid update receipt")); }
    let protected = transform(&receipt_data(component, name, hash), true)?;
    let mut file = OpenOptions::new().write(true).access_mode(DELETE | windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_WRITE)
        .create_new(true).share_mode(0).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(dir.join(RECEIPT))?;
    let result = file.write_all(&protected).and_then(|_| file.sync_all());
    if result.is_err() { let _ = remove(&file); }
    result
}

fn open_file(path: &Path, limit: u64) -> io::Result<File> {
    let file = OpenOptions::new().read(true).access_mode(DELETE | windows_sys::Win32::Foundation::GENERIC_READ)
        .share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || meta.len() > limit {
        return Err(invalid("Unsafe update residue"));
    }
    Ok(file)
}

pub(crate) fn remove(file: &File) -> io::Result<()> {
    let info = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    if unsafe { SetFileInformationByHandle(file.as_raw_handle(), FileDispositionInfo, (&info as *const FILE_DISPOSITION_INFO).cast(), size_of::<FILE_DISPOSITION_INFO>() as u32) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn visit_directory(dir: &Path, dir_name: &str, delete: bool) -> io::Result<bool> {
    let entry_meta = fs::symlink_metadata(dir)?;
    if !entry_meta.is_dir() || entry_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 { return Ok(true); }
    let directory = OpenOptions::new().access_mode(DELETE | FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).open(dir)?;
    let meta = directory.metadata()?;
    if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 { return Ok(true); }
    if !delete { return Ok(false); }

    // A matching directory alone never authorizes deletion.
    let mut receipt = match open_file(&dir.join(RECEIPT), 4096) {
        Ok(f) => f,
        Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::InvalidData) => return Ok(false),
        Err(e) => return Err(e),
    };
    let mut encrypted = Vec::new();
    receipt.read_to_end(&mut encrypted)?;
    let Ok(data) = transform(&encrypted, false) else { return Ok(false) };
    let prefix = format!("RouteLeap verified update v1\n{dir_name}\n");
    let Some(rest) = data.strip_prefix(prefix.as_bytes()) else { return Ok(false) };
    let Some(split) = rest.iter().position(|b| *b == b'\n') else { return Ok(false) };
    let Ok(name) = std::str::from_utf8(&rest[..split]) else { return Ok(false) };
    if !setup_name(name) || rest.len() != split + 1 + 32 { return Ok(false); }
    match open_file(&dir.join(name), LIMIT) {
        Ok(mut setup) => {
            let mut digest = Context::new(&SHA256);
            let mut buf = [0; 32768];
            loop {
                let n = setup.read(&mut buf)?;
                if n == 0 { break; }
                digest.update(&buf[..n]);
            }
            if digest.finish().as_ref() != &rest[split + 1..] { return Err(invalid("Update residue changed")); }
            remove(&setup)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    remove(&receipt)?;
    drop(receipt);
    // Disposition succeeds only for an empty directory; never recurse.
    Ok(remove(&directory).is_ok())
}

#[cfg(any(routeleap_setup, test))]
fn visit(base: &Path, delete: bool) -> io::Result<bool> {
    let _base = lock_tree(base)?;
    let temp = base.join("Temp");
    let _temp = match crate::paths::lock_dir(&temp) {
        Ok(lock) => lock,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(true),
        Err(e) => return Err(e),
    };
    let mut clear = true;
    for entry in fs::read_dir(&temp)? {
        let entry = entry?;
        let component = entry.file_name();
        let Some(dir_name) = component.to_str().filter(|s| directory_name(s)) else { continue };
        clear &= visit_directory(&entry.path(), dir_name, delete)?;
    }
    Ok(clear)
}

#[cfg(any(routeleap_setup, test))]
pub(crate) fn cleanup(base: &Path) -> io::Result<()> { visit(base, true).map(|_| ()) }

#[cfg(any(not(routeleap_setup), test))]
pub(crate) fn cleanup_download(base: &Path, id: u128) -> io::Result<()> {
    let temp = base.join("Temp");
    let _locks = lock_tree(&temp)?;
    let component = format!("RouteLeap-{id:032x}");
    match visit_directory(&temp.join(&component), &component, true) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

#[cfg(not(routeleap_setup))]
pub(crate) fn after_setup(server: u32, id: u128) {
    use std::os::windows::io::{FromRawHandle, OwnedHandle};
    use windows_sys::Win32::{
        Foundation::WAIT_OBJECT_0, Storage::FileSystem::SYNCHRONIZE,
        System::Threading::{OpenProcess, WaitForSingleObject}, UI::Shell::FOLDERID_LocalAppData,
    };

    // Pin the pipe server before acknowledging it. The new, unelevated panel
    // owns cleanup even after the downloading panel has been replaced.
    let raw = unsafe { OpenProcess(SYNCHRONIZE, 0, server) };
    let parent = (!raw.is_null()).then(|| unsafe { OwnedHandle::from_raw_handle(raw) });
    let _ = std::thread::Builder::new().name("update-cleanup".into()).spawn(move || {
        if let Some(parent) = parent
            && unsafe { WaitForSingleObject(parent.as_raw_handle(), 60_000) } != WAIT_OBJECT_0 {
            return;
        }
        let Ok(base) = crate::paths::folder(&FOLDERID_LocalAppData) else { return };
        // A different elevation account may deny SYNCHRONIZE. Only retry
        // sharing conflicts while the image is still mapped. Never retry
        // invalid ownership or changed bytes.
        let _ = release_download(&base, id, std::thread::sleep);
    });
}

#[cfg(any(not(routeleap_setup), test))]
fn release_download(base: &Path, id: u128, mut wait: impl FnMut(std::time::Duration)) -> io::Result<()> {
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION, ERROR_USER_MAPPED_FILE,
    };
    for ms in [100, 250, 500, 1000, 2000, 4000, 8000, 15000] {
        match cleanup_download(base, id) {
            Err(e) if matches!(e.raw_os_error().map(|e| e as u32),
                Some(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION | ERROR_USER_MAPPED_FILE)) =>
                wait(std::time::Duration::from_millis(ms)),
            result => return result,
        }
    }
    cleanup_download(base, id)
}

#[cfg(routeleap_setup)]
pub(crate) fn clear(base: &Path) -> io::Result<bool> { visit(base, false) }
