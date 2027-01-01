// SPDX-License-Identifier: AGPL-3.0-only
//! The inbox is only a wakeup. An authorized Run invocation issues a short-lived
//! ticket; the receiving panel must claim it in the same interactive logon.
use super::{profiles, wide};
use std::{io, mem::size_of, os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle}, ptr::{null, null_mut}};
use windows_sys::Win32::{
    Foundation::{ERROR_SUCCESS, INVALID_HANDLE_VALUE},
    System::{
        Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS},
        Registry::*, RemoteDesktop::*, Threading::{GetCurrentProcess, GetCurrentProcessId},
    },
    UI::WindowsAndMessaging::{GetShellWindow, GetWindowThreadProcessId},
};

#[derive(Clone, Copy, PartialEq, Eq)]
struct Session {
    authentication: (u32, i32),
    session: u32,
    started: i64,
}

#[derive(Clone, Copy)]
pub(super) struct Logon {
    id: Session,
    claimed: i64,
}

// Shell and panel logon tokens, installation and HKCU ownership are verified
// by daily::status. Never carry a stamp between distinct sign-ins or users.
fn current() -> Option<(Session, i64)> {
    unsafe {
        let authentication = crate::recovery::logon(GetCurrentProcess()).ok()?;
        let mut bytes = 0;
        let mut buffer = null_mut();
        if WTSQuerySessionInformationW(null_mut(), WTS_CURRENT_SESSION, WTSSessionInfo,
            &mut buffer, &mut bytes) == 0 || buffer.is_null() { return None; }
        let result = if bytes as usize >= size_of::<WTSINFOW>() {
            let info = &*buffer.cast::<WTSINFOW>();
            if info.State == WTSActive
                && info.SessionId != 0
                && info.LogonTime > 0
                && info.CurrentTime >= info.LogonTime
            {
                Some((
                    Session {
                        authentication,
                        session: info.SessionId,
                        started: info.LogonTime,
                    },
                    info.CurrentTime - info.LogonTime,
                ))
            } else {
                None
            }
        } else {
            None
        };
        WTSFreeMemory(buffer.cast());
        result
    }
}

fn shell_started_us() -> bool {
    unsafe {
        let mut shell = 0;
        if GetWindowThreadProcessId(GetShellWindow(), &mut shell) == 0 || shell == 0 { return false; }
        let raw = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if raw == INVALID_HANDLE_VALUE { return false; }
        let processes = OwnedHandle::from_raw_handle(raw);
        let mut entry = PROCESSENTRY32W { dwSize: size_of::<PROCESSENTRY32W>() as _, ..Default::default() };
        let mut ok = Process32FirstW(processes.as_raw_handle(), &mut entry);
        while ok != 0 {
            if entry.th32ProcessID == GetCurrentProcessId() { return entry.th32ParentProcessID == shell; }
            ok = Process32NextW(processes.as_raw_handle(), &mut entry);
        }
        false
    }
}

fn in_startup_window(age: i64) -> bool { (0..180 * 10_000_000).contains(&age) }

struct Key(HKEY);
impl Drop for Key {
    fn drop(&mut self) { unsafe { RegCloseKey(self.0); } }
}

impl Session {
    fn key(&self) -> Vec<u16> {
        let (low, high) = self.authentication;
        wide(&format!("Volatile Environment\\RouteLeap-{:x}-{high:x}-{low:x}-{:x}", self.session, self.started))
    }

    // Volatile user keys have no Run value or launch command. The disposition
    // is an atomic test-and-set, including across panel crashes and upgrades.
    fn mark(&self, phase: &str) -> io::Result<bool> {
        let mut key = self.key();
        if !phase.is_empty() {
            key.pop();
            key.extend(wide(phase));
        }
        let mut handle = null_mut();
        let mut disposition = 0;
        let error = unsafe { RegCreateKeyExW(HKEY_CURRENT_USER, key.as_ptr(), 0, null(), REG_OPTION_VOLATILE,
            KEY_READ, null(), &mut handle, &mut disposition) };
        if error != ERROR_SUCCESS { return Err(io::Error::from_raw_os_error(error as _)); }
        let _key = Key(handle);
        Ok(disposition == REG_CREATED_NEW_KEY)
    }
}

impl Logon {
    // This supplements the monotonic controller deadline. A suspended
    // process must not spend a ticket after a long sleep or clock rollback.
    fn valid(self, id: Session, age: i64) -> bool {
        id == self.id
            && (0..super::discord::WAIT.as_secs() as i64 * 10_000_000)
                .contains(&(age - self.claimed))
    }

    pub(super) fn is_current(self) -> bool {
        current().is_some_and(|(id, age)| self.valid(id, age))
    }

    pub(super) fn spend(
        self,
        target: profiles::Target,
        timely: impl Fn() -> bool,
        ready: impl FnOnce() -> bool,
    ) -> bool {
        crate::daily::startup(None).unwrap_or(false)
            && profiles::PanelPreferences::load().discord_startup
            && profiles::target_ready(target).is_ok()
            && profiles::saved().is_ok_and(|intent| intent.permits(target))
            && Self::request(
                || self.is_current() && timely(),
                || self.id.mark("\\Requested").unwrap_or(false),
                ready,
            )
    }

    // WTS starts at claim, before scheduling. Recheck both clocks after the
    // irreversible registry operation and the final worker/installation checks.
    fn request(
        current: impl Fn() -> bool,
        mark: impl FnOnce() -> bool,
        ready: impl FnOnce() -> bool,
    ) -> bool {
        current() && mark() && ready() && current()
    }
}

pub(super) fn issue() -> bool {
    if !profiles::PanelPreferences::load().discord_startup { return false; }
    let Some((logon, age)) = current() else { return false };
    in_startup_window(age) && shell_started_us() && logon.mark("").unwrap_or(false)
}

pub(super) fn take() -> Option<Logon> {
    let (logon, age) = current()?;
    if !in_startup_window(age) { return None; }
    let mut key = null_mut();
    if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, logon.key().as_ptr(), 0, KEY_READ, &mut key) } != ERROR_SUCCESS {
        return None;
    }
    let _key = Key(key);
    logon.mark("\\Claimed").ok()?.then_some(Logon {
        id: logon,
        claimed: age,
    })
}
