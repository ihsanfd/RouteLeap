// SPDX-License-Identifier: AGPL-3.0-only
//! Registry notifications are invalidations only. Only DnsClient's local and
//! effective views can certify the policy. No registry keys are created.
use std::{
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr::null_mut,
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS,
        WAIT_TIMEOUT,
    },
    System::{
        Registry::{
            HKEY, HKEY_LOCAL_MACHINE, KEY_NOTIFY, REG_NOTIFY_CHANGE_LAST_SET,
            REG_NOTIFY_CHANGE_NAME, RegCloseKey, RegNotifyChangeKeyValue, RegOpenKeyExW,
        },
        Threading::{CreateEventW, SetEvent, WaitForSingleObject},
    },
};

pub(super) struct Signal(OwnedHandle);
impl Signal {
    pub(super) fn new(name: &str) -> io::Result<Self> {
        let security = super::super::service::Security::private()?;
        let wide: Vec<_> = name.encode_utf16().chain(Some(0)).collect();
        let ptr = if name.is_empty() {
            std::ptr::null()
        } else {
            wide.as_ptr()
        };
        let raw = unsafe {
            windows_sys::Win32::Foundation::SetLastError(0);
            CreateEventW(security.attributes(), 1, 0, ptr)
        };
        let error = io::Error::last_os_error();
        if raw.is_null() {
            return Err(error);
        }
        let event = Self(unsafe { OwnedHandle::from_raw_handle(raw) });
        if error.raw_os_error() == Some(ERROR_ALREADY_EXISTS as i32) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        Ok(event)
    }

    pub(super) fn raised(&self) -> io::Result<bool> {
        match unsafe { WaitForSingleObject(self.0.as_raw_handle(), 0) } {
            0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            _ => Err(io::Error::last_os_error()),
        }
    }

    pub(super) fn set(&self) -> io::Result<()> {
        if unsafe { SetEvent(self.0.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

const LOCAL: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
const POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";

struct Key(HKEY);
impl Drop for Key {
    fn drop(&mut self) {
        unsafe {
            RegCloseKey(self.0);
        }
    }
}

fn open(path: &str) -> io::Result<Option<Key>> {
    let name: Vec<_> = path.encode_utf16().chain(Some(0)).collect();
    let mut raw = null_mut();
    match unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, name.as_ptr(), 0, KEY_NOTIFY, &mut raw) } {
        ERROR_SUCCESS => Ok(Some(Key(raw))),
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(None),
        error => Err(io::Error::from_raw_os_error(error as i32)),
    }
}

struct Subscription {
    _key: Key,
    event: Signal,
    exact: bool,
}
impl Subscription {
    fn subscribe(target: &str) -> io::Result<Self> {
        let mut path = target;
        // Policy keys may not exist on unmanaged machines. Watch the nearest
        // existing ancestor for creation, never all HKLM writes. Recheck after
        // registration to close the open/subscribe race.
        loop {
            let Some(key) = open(path)? else {
                path = path.rsplit_once('\\').ok_or(io::ErrorKind::NotFound)?.0;
                continue;
            };
            let exact = path == target;
            let event = Signal::new("")?;
            let flags = if exact {
                REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET
            } else {
                REG_NOTIFY_CHANGE_NAME
            };
            let status =
                unsafe { RegNotifyChangeKeyValue(key.0, 1, flags, event.0.as_raw_handle(), 1) };
            if status != ERROR_SUCCESS {
                return Err(io::Error::from_raw_os_error(status as i32));
            }
            if !exact && open(target)?.is_some() {
                // Treat an unstable tree as an invalidation, not a busy loop.
                event.set()?;
            }
            return Ok(Self {
                _key: key,
                event,
                exact,
            });
        }
    }

    fn changed(&mut self, target: &str) -> io::Result<bool> {
        if !self.event.raised()? {
            return Ok(false);
        }
        let was_present = self.exact;
        *self = Self::subscribe(target)?;
        Ok(was_present || self.exact)
    }
}

pub(super) struct Watch(Subscription, Subscription);
impl Watch {
    pub(super) fn start() -> io::Result<Self> {
        Ok(Self(
            Subscription::subscribe(LOCAL)?,
            Subscription::subscribe(POLICY)?,
        ))
    }

    pub(super) fn changed(&mut self) -> io::Result<bool> {
        Ok(self.0.changed(LOCAL)? | self.1.changed(POLICY)?)
    }
}
