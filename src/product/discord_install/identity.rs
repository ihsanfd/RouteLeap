// SPDX-License-Identifier: AGPL-3.0-only
use std::{fs::File, io, os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle}, ptr::null_mut};
use windows_sys::Win32::{
    Foundation::{GENERIC_ALL, GENERIC_WRITE, LocalFree},
    Security::{*, Authorization::{GetSecurityInfo, SE_FILE_OBJECT}},
    Storage::FileSystem::{DELETE, FILE_APPEND_DATA, FILE_DELETE_CHILD, FILE_WRITE_ATTRIBUTES,
        FILE_WRITE_DATA, FILE_WRITE_EA, WRITE_DAC, WRITE_OWNER},
    System::Threading::{GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION},
    UI::WindowsAndMessaging::{GetShellWindow, GetWindowThreadProcessId},
};

// A standard token alone does not rule out a different user's Run-as session.
pub(super) fn interactive() -> io::Result<()> {
    if !routeleap::automatic::standard_user() { return Err(io::ErrorKind::PermissionDenied.into()); }
    let window = unsafe { GetShellWindow() };
    let mut pid = 0;
    if window.is_null() || unsafe { GetWindowThreadProcessId(window, &mut pid) } == 0 || pid == 0 {
        return Err(io::ErrorKind::NotConnected.into());
    }
    let shell = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if shell.is_null() { return Err(io::Error::last_os_error()); }
    let shell = unsafe { OwnedHandle::from_raw_handle(shell) };
    if crate::recovery::logon(shell.as_raw_handle())? != crate::recovery::logon(unsafe { GetCurrentProcess() })? {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

const MODIFY: u32 = GENERIC_WRITE | GENERIC_ALL | DELETE | WRITE_DAC | WRITE_OWNER | FILE_WRITE_DATA
    | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_DELETE_CHILD | FILE_WRITE_ATTRIBUTES;

// Reject redirected/shared installations. Inspect the pinned object and only
// accept effective write grants to this account, administrators and SYSTEM.
pub(super) fn private(file: &File) -> bool {
    unsafe {
        let mut raw = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) == 0 { return false; }
        let token = OwnedHandle::from_raw_handle(raw);
        let mut user = [0usize; 64];
        let mut n = 0;
        if GetTokenInformation(token.as_raw_handle(), TokenUser, user.as_mut_ptr().cast(),
            size_of_val(&user) as _, &mut n) == 0 { return false; }
        let sid = (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        let trusted = |id: PSID| !id.is_null() && (EqualSid(sid, id) != 0 || IsWellKnownSid(id, WinLocalSystemSid) != 0
            || IsWellKnownSid(id, WinBuiltinAdministratorsSid) != 0);
        let (mut owner, mut acl, mut descriptor) = (null_mut(), null_mut(), null_mut());
        if GetSecurityInfo(file.as_raw_handle(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner, null_mut(), &mut acl, null_mut(), &mut descriptor) != 0 { return false; }
        let valid = trusted(owner) && !acl.is_null() && IsValidAcl(acl) != 0
            && (0..u32::from((*acl).AceCount)).all(|i| {
                let mut raw = null_mut();
                if GetAce(acl, i, &mut raw) == 0 { return false; }
                let header = &*raw.cast::<ACE_HEADER>();
                if u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0 || header.AceType == 1 { return true; }
                if header.AceType != 0 { return false; }
                let ace = &*raw.cast::<ACCESS_ALLOWED_ACE>();
                ace.Mask & MODIFY == 0 || trusted((&raw const ace.SidStart).cast_mut().cast())
            });
        LocalFree(descriptor);
        valid
    }
}
