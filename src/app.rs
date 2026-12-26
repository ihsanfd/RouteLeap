// SPDX-License-Identifier: AGPL-3.0-only
#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
use routeleap::paths;
#[cfg(all(windows, routeleap_setup))]
mod installation;
#[cfg(all(windows, not(routeleap_setup)))]
use routeleap::{automatic, client_hello, tunnel};
#[cfg(windows)]
mod brand;
#[cfg(windows)]
mod first_launch;
#[cfg(all(windows, routeleap_setup))]
mod local_dns;
#[cfg(all(windows, not(routeleap_setup)))]
mod daily;
#[cfg(all(windows, not(routeleap_setup)))]
mod doh;
#[cfg(all(windows, not(routeleap_setup)))]
mod host;
#[cfg(all(windows, not(routeleap_setup)))]
mod product;
#[cfg(all(windows, not(routeleap_setup)))]
mod update;
#[cfg(windows)]
mod startup;

#[cfg(all(windows, routeleap_setup))]
fn main() -> std::io::Result<()> {
    installation::run(&std::env::args().skip(1).collect::<Vec<_>>())
}

#[cfg(all(windows, not(routeleap_setup)))]
fn main() -> std::io::Result<()> {
    if !automatic::standard_user() {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    use std::os::windows::fs::OpenOptionsExt;
    let _running = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ)
        .open(std::env::current_exe()?)?;
    let mut args = std::env::args_os().skip(1);
    let arg = args.next();
    if args.next().is_some() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    match arg.as_deref().map(|s| s.to_str().unwrap_or_default()) {
        None | Some("panel") => product::run(product::Launch::Panel),
        Some("first-connection") => product::run(product::Launch::Connect),
        Some("auto-login") if daily::startup(None)? => product::run(product::Launch::Login),
        Some(value) if value.starts_with("--first-launch=") => product::run(product::Launch::Panel),
        _ => Err(std::io::ErrorKind::InvalidInput.into()),
    }
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    std::process::ExitCode::FAILURE
}
