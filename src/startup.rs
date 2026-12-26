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

#[cfg(windows)]
pub(crate) fn automatic(action: &str, exe: &std::path::Path) -> io::Result<Status> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        HKEY, KEY_QUERY_VALUE, KEY_READ, KEY_SET_VALUE, KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ,
        RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenCurrentUser, RegOpenKeyExW,
        RegQueryValueExW, RegSetValueExW,
    };

    if !matches!(action, "on" | "off" | "status") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid startup action",
        ));
    }
    let wide = exe.as_os_str().encode_wide().collect::<Vec<_>>();
    let legacy = command_for_mode(&wide, false)?;
    // A long legacy path may be valid even when the longer auto-login
    // command would not fit. It must remain possible to inspect and remove it.
    let auto = command_for_mode(&wide, true);
    let command = match &auto {
        Ok(value) => value,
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
    let mut raw: HKEY = std::ptr::null_mut();
    let access = KEY_QUERY_VALUE | if action == "status" { 0 } else { KEY_SET_VALUE };
    let result = unsafe {
        if action == "on" {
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
    if result == ERROR_FILE_NOT_FOUND && action != "on" {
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
    let desired = Status::Automatic;
    let result = match (action, exists) {
        ("on", Status::Off) => unsafe {
            RegSetValueExW(
                key.0,
                name,
                0,
                REG_SZ,
                command.as_ptr().cast(),
                (command.len() * 2) as u32,
            )
        },
        ("off", Status::Automatic | Status::Legacy) => unsafe { RegDeleteValueW(key.0, name) },
        ("on", status) if status != desired => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "a different owned startup mode is already configured",
            ));
        }
        _ => return Ok(exists),
    };
    if result != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    let enabled = read()?;
    if enabled != if action == "on" { desired } else { Status::Off } {
        return Err(io::Error::other("startup entry changed during update"));
    }
    Ok(enabled)
}
