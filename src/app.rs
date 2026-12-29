// SPDX-License-Identifier: AGPL-3.0-only
#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
use routeleap::paths;
#[cfg(all(windows, routeleap_setup))]
mod installation;
#[cfg(windows)]
mod maintenance;
#[cfg(windows)]
mod update_residue;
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
mod recovery;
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
    let mut args = std::env::args_os().skip(1);
    let arg = args.next();
    if args.next().is_some() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    let argument = arg.as_deref().map(|s| s.to_str().unwrap_or_default());
    if let Some(value) = argument.filter(|s| s.starts_with("watch-panel=")) {
        return recovery::watch(value);
    }
    let _running = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ)
        .open(std::env::current_exe()?)?;
    let launch = match argument {
        None | Some("panel") => product::Launch::Panel,
        Some("first-connection") => product::Launch::Connect,
        Some(value @ ("auto-login" | "login" | "recover-panel")) => {
            match daily::status() {
                Ok(mode) if startup_allowed(value, mode) => product::Launch::startup(value),
                Ok(_) => return Ok(()),
                // Show an error rather than silently abandoning the session.
                // Only the controller may authorize a delayed login.
                Err(_) => product::Launch::Resume,
            }
        }
        Some(value) if value.starts_with("--first-launch=") => product::Launch::Panel,
        _ => return Err(std::io::ErrorKind::InvalidInput.into()),
    };
    let result = product::run(launch);
    let _ = recovery::register(false);
    result
}

#[cfg(all(windows, not(routeleap_setup)))]
fn startup_allowed(argument: &str, mode: startup::Status) -> bool {
    matches!((argument, mode),
        ("auto-login" | "recover-panel", startup::Status::Automatic)
        | ("login" | "recover-panel", startup::Status::Legacy))
}


#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    std::process::ExitCode::FAILURE
}
