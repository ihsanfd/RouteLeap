// SPDX-License-Identifier: AGPL-3.0-only
//! The installed launcher never accepts a path, an operation or an erase flag.
//! The verified maintenance image owns elevation, confirmation and removal.
#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
use routeleap::paths;
#[cfg(windows)]
mod maintenance;

#[cfg(windows)]
fn launch() -> std::io::Result<()> {
    use windows_sys::Win32::UI::Shell::FOLDERID_ProgramFiles;
    let dir = paths::folder(&FOLDERID_ProgramFiles)?.join("RouteLeap");
    let exe = dir.join("Uninstall.exe");
    if std::env::args_os().nth(1).is_some()
        || !std::env::current_exe()?.as_os_str().eq_ignore_ascii_case(exe.as_os_str())
    {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    let _dirs = paths::lock_tree(&dir)?;
    maintenance::validate_acl(&dir)?;
    maintenance::validate_acl(&exe)?;
    maintenance::open()
}

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    use windows_sys::Win32::{
        Globalization::GetUserDefaultUILanguage,
        UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW},
    };
    use windows_sys::w;
    if let Err(error) = launch() {
        if error.kind() == std::io::ErrorKind::Interrupted {
            return std::process::ExitCode::SUCCESS;
        }
        let text = if unsafe { GetUserDefaultUILanguage() } & 0x3ff == 0x1f {
            w!("Kaldırıcı açılamadı. Uninstall.exe dosyasını normal kullanıcı olarak açın. Sorun sürerse doğrulanmış çevrimdışı kurucudan Kaldır’ı seçin.")
        } else {
            w!("Could not open maintenance. Run Uninstall.exe as a standard user. If this persists, open the verified offline installer and select Uninstall.")
        };
        unsafe { MessageBoxW(std::ptr::null_mut(), text, w!("RouteLeap"), MB_OK | MB_ICONERROR); }
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    std::process::ExitCode::FAILURE
}
