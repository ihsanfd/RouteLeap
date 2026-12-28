// SPDX-License-Identifier: AGPL-3.0-only

use std::io;

// The Run key's command line is limited to 260 characters, including its terminator.
const MAX_COMMAND_UNITS: usize = 260;

fn command_for_mode(exe: &[u16], automatic: bool) -> io::Result<Vec<u16>> {
    // Only drive-letter absolute paths are accepted, not UNC or device paths.
    if exe.len() < 4
        || !((u16::from(b'A')..=u16::from(b'Z')).contains(&exe[0])
            || (u16::from(b'a')..=u16::from(b'z')).contains(&exe[0]))
        || exe[1] != b':' as u16
        || (exe[2] != b'\\' as u16 && exe[2] != b'/' as u16)
        || exe.iter().any(|&c| c == 0 || c == b'"' as u16)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "executable path is not an absolute local path",
        ));
    }
    let suffix: &[u8] = if automatic {
        b"\" auto-login\0"
    } else {
        b"\" login\0"
    };
    if exe.len() + 1 + suffix.len() > MAX_COMMAND_UNITS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "startup command is too long",
        ));
    }
    let mut command = Vec::with_capacity(exe.len() + 1 + suffix.len());
    command.push(b'"' as u16);
    command.extend_from_slice(exe);
    command.extend(suffix.iter().copied().map(u16::from));
    Ok(command)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Status {
    Off,
    Automatic,
    Legacy,
}

fn owned_value(value_type: u32, value: &[u8], expected: &[u16]) -> bool {
    // REG_SZ only, with exactly one terminating NUL and the exact expected command.
    value_type == 1
        && value.len() == expected.len() * 2
        && value.as_chunks::<2>().0.iter().zip(expected)
            .all(|(bytes, unit)| u16::from_le_bytes(*bytes) == *unit)
}

// Explorer writes a REG_BINARY DWORD state + FILETIME. Only known enabled
// states are affirmative. Never delete, reset or work around a Windows veto.
fn approved(kind: u32, bytes: &[u8]) -> bool {
    kind == 3 && bytes.len() == 12 && matches!(&bytes[..4], [2 | 6, 0, 0, 0])
}

fn requested(action: &str, current: Status, allowed: bool) -> Status {
    match action {
        "off" => Status::Off,
        _ if !allowed => Status::Off,
        "on" => Status::Automatic,
        // Setup cannot initialize the user's DPAPI store. Use login so a
        // profile without a saved Connect is not mistaken for an old opt-in.
        "install" if current == Status::Off => Status::Legacy,
        _ => current,
    }
}

// A standard token in an interactive session can still be a different
// user's "Run as" token. Do not treat that user's HKCU as the shell's.
#[cfg(all(windows, not(routeleap_setup)))]
fn interactive_panel(exe: &std::path::Path) -> io::Result<()> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::{
        Foundation::HANDLE,
        Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_STATISTICS, TokenStatistics},
        System::Threading::{GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION},
        UI::WindowsAndMessaging::{GetShellWindow, GetWindowThreadProcessId},
    };

    fn logon(process: HANDLE) -> io::Result<(u32, i32)> {
        let mut token = std::ptr::null_mut();
        if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = unsafe { OwnedHandle::from_raw_handle(token) };
        let mut stats = TOKEN_STATISTICS::default();
        let mut length = 0;
        if unsafe {
            GetTokenInformation(token.as_raw_handle(), TokenStatistics, (&raw mut stats).cast(),
                size_of::<TOKEN_STATISTICS>() as u32, &mut length)
        } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((stats.AuthenticationId.LowPart, stats.AuthenticationId.HighPart))
    }

    if !routeleap::automatic::standard_user()
        || !std::env::current_exe()?.as_os_str().eq_ignore_ascii_case(exe.as_os_str())
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let window = unsafe { GetShellWindow() };
    let mut pid = 0;
    if window.is_null() || unsafe { GetWindowThreadProcessId(window, &mut pid) } == 0 || pid == 0 {
        return Err(io::ErrorKind::NotConnected.into());
    }
    let shell = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if shell.is_null() {
        return Err(io::Error::last_os_error());
    }
    let shell = unsafe { OwnedHandle::from_raw_handle(shell) };
    if logon(shell.as_raw_handle())? != logon(unsafe { GetCurrentProcess() })? {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn automatic(action: &str, exe: &std::path::Path) -> io::Result<Status> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        HKEY, KEY_QUERY_VALUE, KEY_READ, KEY_SET_VALUE, KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ,
        RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenCurrentUser, RegOpenKeyExW,
        RegQueryValueExW, RegSetValueExW,
    };

    if !matches!(action, "on" | "install" | "off" | "status") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid startup action",
        ));
    }
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::{
        Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT, UI::Shell::FOLDERID_ProgramFiles,
    };
    #[cfg(not(routeleap_setup))]
    interactive_panel(exe)?;
    let dir = crate::paths::folder(&FOLDERID_ProgramFiles)?.join("RouteLeap");
    if !exe.as_os_str().eq_ignore_ascii_case(dir.join("RouteLeap.exe").as_os_str()) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    // Setup queries before install and removes the value after uninstall.
    let _dirs = if cfg!(routeleap_setup) && matches!(action, "status" | "off") {
        None
    } else {
        let guards = crate::paths::lock_tree(&dir)?;
        let meta = std::fs::symlink_metadata(exe)?;
        if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Some(guards)
    };
    let enable = matches!(action, "on" | "install");
    let wide = exe.as_os_str().encode_wide().collect::<Vec<_>>();
    let legacy = command_for_mode(&wide, false)?;
    // A long legacy path may be valid even when the longer auto-login
    // command would not fit. It must remain possible to inspect and remove it.
    let auto = command_for_mode(&wide, true);
    let command = match &auto {
        Ok(value) if action == "on" => value,
        Err(_) if action == "on" => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "automatic startup command is too long",
            ));
        }
        _ => &legacy,
    };
    struct Key(HKEY);
    impl Drop for Key {
        fn drop(&mut self) {
            unsafe { RegCloseKey(self.0); }
        }
    }
    // HKEY_CURRENT_USER is cached per process and may identify the UAC
    // administrator rather than the impersonated interactive user.
    let mut root = std::ptr::null_mut();
    let rights = KEY_READ | if action == "status" { 0 } else { KEY_WRITE };
    let result = unsafe { RegOpenCurrentUser(rights, &mut root) };
    if result != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    let root = Key(root);
    let key_path = windows_sys::w!("Software\\Microsoft\\Windows\\CurrentVersion\\Run");
    let name = windows_sys::w!("RouteLeap");
    let allowed = || -> io::Result<bool> {
        let approval = windows_sys::w!("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run");
        let mut raw = std::ptr::null_mut();
        match unsafe { RegOpenKeyExW(root.0, approval, 0, KEY_QUERY_VALUE, &mut raw) } {
            ERROR_FILE_NOT_FOUND => return Ok(true),
            ERROR_SUCCESS => {}
            error => return Err(io::Error::from_raw_os_error(error as i32)),
        }
        let key = Key(raw);
        let mut data = [0; 12];
        let mut size = data.len() as u32;
        let mut kind = 0;
        match unsafe {
            RegQueryValueExW(key.0, name, std::ptr::null_mut(), &mut kind, data.as_mut_ptr(), &mut size)
        } {
            ERROR_FILE_NOT_FOUND => Ok(true),
            ERROR_SUCCESS => Ok(approved(kind, &data[..size as usize])),
            windows_sys::Win32::Foundation::ERROR_MORE_DATA => Ok(false),
            error => Err(io::Error::from_raw_os_error(error as i32)),
        }
    };
    if action != "off" && !allowed()? {
        return Ok(Status::Off);
    }
    let mut raw: HKEY = std::ptr::null_mut();
    let access = KEY_QUERY_VALUE | if action == "status" { 0 } else { KEY_SET_VALUE };
    let result = unsafe {
        if enable {
            RegCreateKeyExW(
                root.0,
                key_path,
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                access,
                std::ptr::null(),
                &mut raw,
                std::ptr::null_mut(),
            )
        } else {
            RegOpenKeyExW(root.0, key_path, 0, access, &mut raw)
        }
    };
    if result == ERROR_FILE_NOT_FOUND && !enable {
        return Ok(Status::Off);
    }
    if result != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    let key = Key(raw);
    let read = || -> io::Result<Status> {
        let mut kind = 0;
        let mut bytes = [0u8; MAX_COMMAND_UNITS * 2];
        let mut size = bytes.len() as u32;
        // One bounded query; no size/read gap. Never interpret data as a C string.
        let result = unsafe {
            RegQueryValueExW(
                key.0,
                name,
                std::ptr::null_mut(),
                &mut kind,
                bytes.as_mut_ptr(),
                &mut size,
            )
        };
        match result {
            ERROR_FILE_NOT_FOUND => Ok(Status::Off),
            ERROR_SUCCESS
                if auto
                    .as_ref()
                    .is_ok_and(|command| owned_value(kind, &bytes[..size as usize], command)) =>
            {
                Ok(Status::Automatic)
            }
            ERROR_SUCCESS if owned_value(kind, &bytes[..size as usize], &legacy) => {
                Ok(Status::Legacy)
            }
            ERROR_SUCCESS | windows_sys::Win32::Foundation::ERROR_MORE_DATA => Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "startup value is foreign or malformed",
            )),
            error => Err(io::Error::from_raw_os_error(error as i32)),
        }
    };
    let exists = read()?;
    let desired = requested(action, exists, true);
    if desired == exists {
        return Ok(exists);
    }
    let result = if enable {
        if !allowed()? {
            return Ok(Status::Off);
        }
        if read()? != exists {
            return Err(io::Error::other("startup entry changed during update"));
        }
        unsafe {
            RegSetValueExW(
                key.0,
                name,
                0,
                REG_SZ,
                command.as_ptr().cast(),
                (command.len() * 2) as u32,
            )
        }
    } else {
        unsafe { RegDeleteValueW(key.0, name) }
    };
    if result != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    let enabled = read()?;
    if enabled != desired {
        return Err(io::Error::other("startup entry changed during update"));
    }
    Ok(requested(action, enabled, !enable || allowed()?))
}
