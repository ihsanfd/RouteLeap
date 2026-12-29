// SPDX-License-Identifier: AGPL-3.0-only
//! One native HKLM entry shared by Settings and Programs and Features. The
//! registration is a receipt, not a source of executable paths or arguments.
use super::image;
use crate::paths::{invalid, wide};
use std::{ffi::{OsStr, OsString}, io, path::Path, ptr::{null, null_mut}};
use windows_sys::{
    Win32::{Foundation::ERROR_FILE_NOT_FOUND, System::Registry::*},
    core::w,
};

const KEY: *const u16 = w!("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\RouteLeap");
const OWNER: *const u16 = w!("RouteLeap.Setup.v1");
const VERSION: *const u16 = w!("DisplayVersion");

pub(crate) struct Record {
    pub digest: [u8; 32],
    pub version: String,
}

fn foreign() -> io::Error { invalid("Unrecognized Windows maintenance registration") }

fn check(status: u32) -> io::Result<()> {
    if status == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(status as i32)) }
}

struct Key(HKEY);
impl Drop for Key {
    fn drop(&mut self) { unsafe { RegCloseKey(self.0); } }
}

fn values(dir: &Path, record: &Record) -> io::Result<[(*const u16, Vec<u16>); 6]> {
    let path = image(dir, &record.digest);
    let mut command = OsString::from("\"");
    command.push(&path);
    command.push("\" --maintenance");
    let command = wide(&command);
    if command.len() > 260 { return Err(io::ErrorKind::InvalidInput.into()); }
    let install = dir.parent().ok_or_else(foreign)?.join("RouteLeap");
    Ok([
        (w!("DisplayName"), wide(OsStr::new("RouteLeap"))),
        (w!("Publisher"), wide(OsStr::new("RouteLeap"))),
        (VERSION, wide(OsStr::new(&record.version))),
        (w!("InstallLocation"), wide(install.as_os_str())),
        (w!("DisplayIcon"), wide(path.as_os_str())),
        (w!("UninstallString"), command),
    ])
}

fn bytes(units: &[u16]) -> &[u8] {
    // Windows registry string values are native UTF-16, including the NUL.
    unsafe { std::slice::from_raw_parts(units.as_ptr().cast(), size_of_val(units)) }
}

fn version(raw: &[u8]) -> io::Result<String> {
    let (units, remainder) = raw.as_chunks::<2>();
    let Some((last, text)) = units.split_last() else { return Err(foreign()); };
    if !remainder.is_empty() || *last != [0, 0] || text.len() > 64 {
        return Err(foreign());
    }
    let text: String = char::decode_utf16(text.iter().copied().map(u16::from_le_bytes))
        .collect::<Result<_, _>>().map_err(|_| foreign())?;
    semver::Version::parse(&text).map_err(|_| foreign())?;
    Ok(text)
}

impl Key {
    fn query<'a>(&self, name: *const u16, kind: u32, buf: &'a mut [u8]) -> io::Result<&'a [u8]> {
        let mut actual = 0;
        let mut len = buf.len() as u32;
        let result = unsafe {
            RegQueryValueExW(self.0, name, null(), &mut actual, buf.as_mut_ptr(), &mut len)
        };
        if result == ERROR_FILE_NOT_FOUND || actual != kind { return Err(foreign()); }
        check(result)?;
        Ok(&buf[..len as usize])
    }

    fn owned(&self, dir: &Path) -> io::Result<Record> {
        let mut buf = [0u8; 520];
        let digest = self.query(OWNER, REG_BINARY, &mut buf)?.try_into().map_err(|_| foreign())?;
        let version = version(self.query(VERSION, REG_SZ, &mut buf)?)?;
        let record = Record { digest, version };
        let expected = values(dir, &record)?;
        let mut children = 0;
        let mut count = 0;
        check(unsafe {
            RegQueryInfoKeyW(self.0, null_mut(), null_mut(), null(), &mut children,
                null_mut(), null_mut(), &mut count, null_mut(), null_mut(), null_mut(), null_mut())
        })?;
        if children != 0 || count as usize != expected.len() + 1 { return Err(foreign()); }
        for (name, text) in expected {
            if self.query(name, REG_SZ, &mut buf)? != bytes(&text) { return Err(foreign()); }
        }
        Ok(record)
    }
}

pub(crate) fn read(dir: &Path) -> io::Result<Option<Record>> {
    let mut key = null_mut();
    let status = unsafe {
        RegOpenKeyExW(HKEY_LOCAL_MACHINE, KEY, REG_OPTION_OPEN_LINK,
            KEY_READ | KEY_WOW64_64KEY, &mut key)
    };
    if status == ERROR_FILE_NOT_FOUND { return Ok(None); }
    check(status)?;
    Key(key).owned(dir).map(Some)
}

#[cfg(routeleap_setup)]
pub(crate) use transaction::Change;

#[cfg(routeleap_setup)]
mod transaction {
    use super::*;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::{
        Foundation::INVALID_HANDLE_VALUE,
        Storage::FileSystem::{CommitTransaction, CreateTransaction},
    };

    // Prepare the complete change before touching the payload. A failed or
    // interrupted payload transaction leaves the old registration intact.
    pub(crate) struct Change {
        transaction: OwnedHandle,
        pub previous: Option<Record>,
    }

    impl Change {
        pub fn prepare(dir: &Path, next: Option<&Record>) -> io::Result<Self> {
            let raw = unsafe { CreateTransaction(null_mut(), null_mut(), 0, 0, 0, 0, null()) };
            if raw == INVALID_HANDLE_VALUE { return Err(io::Error::last_os_error()); }
            let transaction = unsafe { OwnedHandle::from_raw_handle(raw) };
            let mut key = null_mut();
            let access = KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY;
            let status = unsafe {
                RegOpenKeyTransactedW(HKEY_LOCAL_MACHINE, KEY, REG_OPTION_OPEN_LINK, access,
                    &mut key, raw, null())
            };
            let (key, previous) = if status == ERROR_FILE_NOT_FOUND {
                if next.is_none() { return Ok(Self { transaction, previous: None }); }
                let mut disposition = 0;
                check(unsafe {
                    RegCreateKeyTransactedW(HKEY_LOCAL_MACHINE, KEY, 0, null(), REG_OPTION_NON_VOLATILE,
                        access, null(), &mut key, &mut disposition, raw, null())
                })?;
                let key = Key(key);
                if disposition != REG_CREATED_NEW_KEY { return Err(foreign()); }
                (key, None)
            } else {
                check(status)?;
                let key = Key(key);
                let previous = key.owned(dir)?;
                (key, Some(previous))
            };
            if let Some(record) = next {
                check(unsafe {
                    RegSetValueExW(key.0, OWNER, 0, REG_BINARY, record.digest.as_ptr(), 32)
                })?;
                for (name, text) in values(dir, record)? {
                    let data = bytes(&text);
                    check(unsafe {
                        RegSetValueExW(key.0, name, 0, REG_SZ, data.as_ptr(), data.len() as u32)
                    })?;
                }
                key.owned(dir)?;
            } else {
                drop(key);
                check(unsafe {
                    RegDeleteKeyTransactedW(HKEY_LOCAL_MACHINE, KEY, KEY_WOW64_64KEY, 0, raw, null())
                })?;
            }
            Ok(Self { transaction, previous })
        }

        pub fn commit(self) -> io::Result<Option<Record>> {
            if unsafe { CommitTransaction(self.transaction.as_raw_handle()) } == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(self.previous)
        }
    }
}
