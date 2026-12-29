// SPDX-License-Identifier: AGPL-3.0-only
use std::{io, os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle}};
use windows_sys::Win32::{
    Foundation::{ERROR_NO_MORE_FILES, INVALID_HANDLE_VALUE},
    System::{
        Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS},
        RemoteDesktop::ProcessIdToSessionId,
        Threading::{GetCurrentProcessId, OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION},
    },
    UI::Shell::FOLDERID_LocalAppData,
};

fn candidate(image: &[u16]) -> bool {
    let end = image.iter().position(|&c| c == 0).unwrap_or(image.len());
    let image = &image[..end];
    ["discord.exe", "update.exe"].iter().any(|name| {
        image.len() == name.len() && image.iter().zip(name.bytes()).all(|(&c, b)| {
            c <= 0x7f && (c as u8).eq_ignore_ascii_case(&b)
        })
    })
}

pub(super) fn image(pid: u32) -> io::Result<std::path::PathBuf> {
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if raw.is_null() { return Err(io::Error::last_os_error()); }
    let process = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut name = [0u16; 1024];
    let mut length = name.len() as u32;
    if unsafe { QueryFullProcessImageNameW(process.as_raw_handle(), 0, name.as_mut_ptr(), &mut length) } == 0 {
        return Err(io::Error::last_os_error());
    }
    use std::os::windows::ffi::OsStringExt;
    let path = &name[..length as usize];
    if !path.rsplit(|&c| c == b'\\' as u16).next().is_some_and(candidate) {
        return Ok(std::path::PathBuf::new());
    }
    if crate::recovery::logon(process.as_raw_handle())?
        != crate::recovery::logon(unsafe { windows_sys::Win32::System::Threading::GetCurrentProcess() })? {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(std::path::PathBuf::from(std::ffi::OsString::from_wide(path)))
}

pub(super) fn matches_installation(path: &std::path::Path, root: &std::path::Path, is_update: bool) -> bool {
    if is_update {
        return path.as_os_str().eq_ignore_ascii_case(root.join("Update.exe").as_os_str());
    }
    let Some(parent) = path.parent() else { return false; };
    let Some(name) = parent.file_name().and_then(|v| v.to_str()) else { return false; };
    path.file_name().is_some_and(|v| v.eq_ignore_ascii_case("Discord.exe"))
        && parent.parent().is_some_and(|v| v.as_os_str().eq_ignore_ascii_case(root.as_os_str()))
        && super::app_version(name).is_ok_and(|v| v.is_some())
}

pub(crate) fn running() -> io::Result<bool> {
    let root = crate::paths::folder(&FOLDERID_LocalAppData)?.join("Discord");
    unsafe {
        let mut session = 0;
        if ProcessIdToSessionId(GetCurrentProcessId(), &mut session) == 0 {
            return Err(io::Error::last_os_error());
        }
        let raw = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if raw == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let snapshot = OwnedHandle::from_raw_handle(raw);
        let mut row = PROCESSENTRY32W { dwSize: size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
        let mut more = Process32FirstW(snapshot.as_raw_handle(), &mut row);
        while more != 0 {
            if candidate(&row.szExeFile) {
                let mut other_session = 0;
                if ProcessIdToSessionId(row.th32ProcessID, &mut other_session) == 0 {
                    return Err(io::Error::last_os_error());
                }
                if other_session == session {
                    let end = row.szExeFile.iter().position(|&c| c == 0).unwrap_or(row.szExeFile.len());
                    let is_update = row.szExeFile[..end].iter().zip(b"update.exe").all(|(&c, &b)| c <= 0x7f && (c as u8).eq_ignore_ascii_case(&b))
                        && end == b"update.exe".len();
                    if matches_installation(&image(row.th32ProcessID)?, &root, is_update) {
                        return Ok(true);
                    }
                }
            }
            more = Process32NextW(snapshot.as_raw_handle(), &mut row);
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_NO_MORE_FILES as i32) {
            return Err(error);
        }
    }
    Ok(false)
}
