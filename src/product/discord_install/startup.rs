// SPDX-License-Identifier: AGPL-3.0-only
use std::{io, path::Path};
use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS},
    System::Registry::{HKEY, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
        REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_SZ, RegCloseKey, RegEnumValueW, RegOpenCurrentUser, RegOpenKeyExW, RegQueryValueExW},
    UI::Shell::{FOLDERID_CommonStartup, FOLDERID_Startup},
};
use super::Availability;

struct Key(HKEY);
impl Drop for Key {
    fn drop(&mut self) { unsafe { RegCloseKey(self.0); } }
}

fn mentions_discord(text: &[u16]) -> bool {
    let needle = b"discord";
    text.windows(needle.len()).any(|part| part.iter().zip(needle).all(|(&a, &b)| {
        a <= 0x7f && (a as u8).eq_ignore_ascii_case(&b)
    }))
}

// Expand locally only for classification. Never run this command or pass its
// arguments through to the approved launcher.
fn command_status(units: &[u16], expand: bool) -> Result<Option<Availability>, ()> {
    let Some((&0, value)) = units.split_last() else { return Err(()) };
    if value.contains(&0) { return Err(()); }
    if mentions_discord(value) { return Ok(Some(Availability::Conflict)); }
    if expand {
        use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW;
        let n = unsafe { ExpandEnvironmentStringsW(units.as_ptr(), std::ptr::null_mut(), 0) };
        if !(1..=32768).contains(&n) { return Err(()); }
        let mut buffer = vec![0u16; n as usize];
        if unsafe { ExpandEnvironmentStringsW(units.as_ptr(), buffer.as_mut_ptr(), n) } != n
            || buffer.contains(&(b'%' as u16)) { return Err(()); }
        return command_status(&buffer, false);
    }
    let text = String::from_utf16(value).map_err(|_| ())?.to_ascii_lowercase();
    Ok(["cmd.exe", "powershell", "pwsh", "wscript", "cscript", "rundll32", ".bat", ".cmd", ".ps1"]
        .iter().any(|needle| text.contains(needle)).then_some(Availability::Unknown))
}

fn inspect_key(root: HKEY, path: &str, view: u32, approval: bool, policy: bool) -> Result<Option<Availability>, ()> {
    let name: Vec<u16> = path.encode_utf16().chain(Some(0)).collect();
    let mut raw = std::ptr::null_mut();
    match unsafe { RegOpenKeyExW(root, name.as_ptr(), 0, KEY_QUERY_VALUE | view, &mut raw) } {
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => return Ok(None),
        ERROR_SUCCESS => {},
        _ => return Err(()),
    }
    let key = Key(raw);
    let mut index = 0;
    let mut name = vec![0u16; 16384];
    let mut data = vec![0u16; 32768];
    loop {
        let mut name_len = name.len() as u32;
        let mut data_len = (data.len() * 2) as u32;
        let mut kind = 0;
        let status = unsafe { RegEnumValueW(key.0, index, name.as_mut_ptr(), &mut name_len,
            std::ptr::null_mut(), &mut kind, data.as_mut_ptr().cast(), &mut data_len) };
        if status == ERROR_NO_MORE_ITEMS { return Ok(None); }
        if status != ERROR_SUCCESS { return Err(()); }
        let named = mentions_discord(&name[..name_len as usize]);
        if approval {
            if named {
                if kind != REG_BINARY || data_len != 12 { return Err(()); }
                if !matches!(&data[..2], [2 | 6, 0]) { return Ok(Some(Availability::Veto)); }
            }
        } else if policy {
            // Policy Run entries can execute arbitrary launchers; do not infer
            // their effects from a value name or execute their contents.
            return Ok(Some(Availability::Unknown));
        } else {
            if !matches!(kind, REG_SZ | REG_EXPAND_SZ) || data_len % 2 != 0 { return Err(()); }
            if named { return Ok(Some(Availability::Conflict)); }
            if let Some(result) = command_status(&data[..data_len as usize / 2], kind == REG_EXPAND_SZ)? {
                return Ok(Some(result));
            }
        }
        index += 1;
    }
}

fn policy_settings(root: HKEY, view: u32) -> Result<(), Availability> {
    let path: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer".encode_utf16().chain(Some(0)).collect();
    let mut raw = std::ptr::null_mut();
    match unsafe { RegOpenKeyExW(root, path.as_ptr(), 0, KEY_QUERY_VALUE | view, &mut raw) } {
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => return Ok(()),
        ERROR_SUCCESS => {},
        _ => return Err(Availability::Unknown),
    }
    let key = Key(raw);
    for name in ["DisableStartupApps", "DisableLocalMachineRun", "DisableCurrentUserRun",
        "DisableLocalMachineRunOnce", "DisableCurrentUserRunOnce"] {
        let name: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        let mut kind = 0;
        let mut data = [0u8; 4];
        let mut size = 4;
        let result = unsafe { RegQueryValueExW(key.0, name.as_ptr(), std::ptr::null_mut(), &mut kind, data.as_mut_ptr(), &mut size) };
        if result == ERROR_FILE_NOT_FOUND { continue; }
        if result != ERROR_SUCCESS || kind != REG_DWORD || size != 4 { return Err(Availability::Unknown); }
        if u32::from_le_bytes(data) != 0 { return Err(Availability::Veto); }
    }
    Ok(())
}

fn folder(path: &Path) -> io::Result<Option<Availability>> {
    let _directories = crate::paths::lock_tree(path)?;
    for item in std::fs::read_dir(path)? {
        let item = item?;
        let name = item.file_name();
        let name = name.to_string_lossy();
        if name.to_ascii_lowercase().contains("discord") { return Ok(Some(Availability::Conflict)); }
        if name.to_ascii_lowercase().ends_with(".lnk") {
            let (target, arguments) = super::shortcut::target(&item.path())?;
            if mentions_discord(&target) || mentions_discord(&arguments) {
                return Ok(Some(Availability::Conflict));
            }
            // Scripts and command interpreters can launch another program without
            // naming it in the shortcut. Their effects are not inspectable here.
            let target = String::from_utf16(&target).map_err(|_| io::ErrorKind::InvalidData)?.to_ascii_lowercase();
            if !target.ends_with(".exe") || ["\\cmd.exe", "\\powershell.exe", "\\pwsh.exe", "\\wscript.exe", "\\cscript.exe", "\\rundll32.exe"].iter().any(|name| target.ends_with(name)) {
                return Ok(Some(Availability::Unknown));
            }
        } else if !name.eq_ignore_ascii_case("desktop.ini") {
            return Ok(Some(Availability::Unknown));
        }
    }
    Ok(None)
}

pub(super) fn inspect() -> Result<(), Availability> {
    let mut current = std::ptr::null_mut();
    if unsafe { RegOpenCurrentUser(KEY_QUERY_VALUE, &mut current) } != ERROR_SUCCESS {
        return Err(Availability::Unknown);
    }
    let current = Key(current);
    const RUN: &[&str] = &[
        "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
        "Software\\Microsoft\\Windows\\CurrentVersion\\RunServices",
        "Software\\Microsoft\\Windows\\CurrentVersion\\RunServicesOnce",
    ];
    const APPROVAL: &[&str] = &[
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run",
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run32",
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\StartupFolder",
    ];
    for root in [current.0, HKEY_LOCAL_MACHINE] {
        for view in [KEY_WOW64_32KEY, KEY_WOW64_64KEY] {
            policy_settings(root, view)?;
            // Veto has priority over a matching existing startup command.
            for path in APPROVAL {
                if let Some(result) = inspect_key(root, path, view, true, false).map_err(|_| Availability::Unknown)? {
                    return Err(result);
                }
            }
        }
    }
    for root in [current.0, HKEY_LOCAL_MACHINE] {
        for view in [KEY_WOW64_32KEY, KEY_WOW64_64KEY] {
            for path in RUN {
                if let Some(result) = inspect_key(root, path, view, false, false).map_err(|_| Availability::Unknown)? {
                    return Err(result);
                }
            }
            if let Some(result) = inspect_key(root, "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run", view, false, true).map_err(|_| Availability::Unknown)? {
                return Err(result);
            }
        }
    }
    for id in [&FOLDERID_Startup, &FOLDERID_CommonStartup] {
        let path = crate::paths::folder(id).map_err(|_| Availability::Unknown)?;
        if let Some(result) = folder(&path).map_err(|_| Availability::Unknown)? { return Err(result); }
    }
    Ok(())
}
