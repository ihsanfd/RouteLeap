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
        let dir = entry.path();
        let entry_meta = fs::symlink_metadata(&dir)?;
        if !entry_meta.is_dir() || entry_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 { continue; }
        let directory = OpenOptions::new().access_mode(DELETE | FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).open(&dir)?;
        let meta = directory.metadata()?;
        if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 { continue; }
        // A legacy folder, damaged receipt or unrecognized file is never
        // authorization to delete, nor evidence that the folder is gone.
        clear = false;
        if !delete { continue; }
        let mut receipt = match open_file(&dir.join(RECEIPT), 4096) {
            Ok(f) => f,
            Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::InvalidData) => continue,
            Err(e) => return Err(e),
        };
        let mut encrypted = Vec::new();
        receipt.read_to_end(&mut encrypted)?;
        let data = match transform(&encrypted, false) { Ok(data) => data, Err(_) => continue };
        let prefix = format!("RouteLeap verified update v1\n{dir_name}\n");
        let Some(rest) = data.strip_prefix(prefix.as_bytes()) else { continue };
        let Some(split) = rest.iter().position(|b| *b == b'\n') else { continue };
        let Ok(name) = std::str::from_utf8(&rest[..split]) else { continue };
        if !setup_name(name) || rest.len() != split + 1 + 32 { continue; }
        let expected = &rest[split + 1..];
        let mut setup = match open_file(&dir.join(name), LIMIT) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                remove(&receipt)?;
                drop(receipt);
                let _ = remove(&directory);
                continue;
            }
            Err(e) => return Err(e),
        };
        let mut digest = Context::new(&SHA256);
        let mut buf = [0; 32768];
        loop { let n = setup.read(&mut buf)?; if n == 0 { break; } digest.update(&buf[..n]); }
        if digest.finish().as_ref() != expected { return Err(invalid("Update residue changed")); }
        remove(&setup)?;
        drop(setup);
        remove(&receipt)?;
        drop(receipt);
        // Disposition succeeds only for an empty directory; never recurse.
        let _ = remove(&directory);
    }
    Ok(clear)
}

pub(crate) fn cleanup(base: &Path) -> io::Result<()> { visit(base, true).map(|_| ()) }

#[cfg(routeleap_setup)]
pub(crate) fn clear(base: &Path) -> io::Result<bool> { visit(base, false) }
