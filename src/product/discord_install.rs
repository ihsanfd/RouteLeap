// SPDX-License-Identifier: AGPL-3.0-only
mod identity;
mod process;
mod shortcut;
mod startup;

use std::{fs::{self, File, OpenOptions}, io, os::windows::fs::{MetadataExt, OpenOptionsExt}, path::{Path, PathBuf}, process::Command};
use std::os::windows::ffi::OsStringExt;
use windows_sys::Win32::{Storage::FileSystem::{FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ}, UI::Shell::FOLDERID_LocalAppData};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Availability { Absent, Unverified, Conflict, Unknown, Veto, Running, Ready }

pub(super) use process::running;

// A window event is only a hint. Match the pinned current executable, not an
// unrelated process that happens to use Discord's filename.
pub(super) fn is_discord_process(pid: u32) -> bool {
    let mut current_session = 0;
    let mut target_session = 0;
    unsafe {
        if windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId(
            windows_sys::Win32::System::Threading::GetCurrentProcessId(), &mut current_session) == 0
            || windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId(pid, &mut target_session) == 0
            || current_session != target_session {
            return false;
        }
    }
    let Ok(path) = process::image(pid) else { return false; };
    let Some(name) = path.file_name() else { return false };
    let update = name.eq_ignore_ascii_case("Update.exe");
    if !update && !name.eq_ignore_ascii_case("Discord.exe") { return false; }
    crate::paths::folder(&FOLDERID_LocalAppData).is_ok_and(|local|
        process::matches_installation(&path, &local.join("Discord"), update))
}

struct Installation {
    root: PathBuf,
    app: PathBuf,
    _directories: Vec<File>,
    _update: File,
    _image: File,
}

fn file(path: &Path) -> io::Result<File> {
    let f = OpenOptions::new().read(true).share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
    let m = f.metadata()?;
    if !m.is_file() || m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(f)
}

fn app_version(name: &str) -> io::Result<Option<semver::Version>> {
    let Some(version) = name.strip_prefix("app-") else { return Ok(None); };
    let version = semver::Version::parse(version).map_err(|_| io::ErrorKind::InvalidData)?;
    if !version.pre.is_empty() || !version.build.is_empty() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Some(version))
}

fn unique_app(root: &Path) -> io::Result<PathBuf> {
    let mut selected = None;
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { return Err(io::ErrorKind::InvalidData.into()); };
        if app_version(name)?.is_none() { continue; }
        if selected.replace(entry.path()).is_some() { return Err(io::ErrorKind::InvalidData.into()); }
    }
    selected.ok_or_else(|| io::ErrorKind::NotFound.into())
}

fn private_dir(path: &Path) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, READ_CONTROL};
    OpenOptions::new().access_mode(READ_CONTROL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path).is_ok_and(|dir| identity::private(&dir))
}

fn minimized(root: &Path) -> Result<bool, Availability> {
    use windows_sys::Win32::UI::Shell::FOLDERID_Programs;
    let programs = crate::paths::folder(&FOLDERID_Programs).map_err(|_| Availability::Unknown)?;
    let mut found = None;
    for relative in [r"Discord Inc\Discord.lnk", r"Discord\Discord.lnk", "Discord.lnk"] {
        let link = programs.join(relative);
        if !link.try_exists().map_err(|_| Availability::Unknown)? { continue; }
        let _locked = crate::paths::lock_tree(link.parent().unwrap()).map_err(|_| Availability::Unknown)?;
        let (target, args) = shortcut::target(&link).map_err(|_| Availability::Unknown)?;
        let target = std::ffi::OsString::from_wide(&target);
        if !target.eq_ignore_ascii_case(root.join("Update.exe").as_os_str()) { return Err(Availability::Unverified); }
        let args = String::from_utf16(&args).map_err(|_| Availability::Unknown)?;
        let value = launch_mode(&args).ok_or(Availability::Unknown)?;
        if found.replace(value).is_some_and(|previous| previous != value) { return Err(Availability::Unknown); }
    }
    Ok(found.unwrap_or(false))
}

fn launch_mode(args: &str) -> Option<bool> {
    let mut args = args.split_ascii_whitespace();
    if args.next()? != "--processStart" || !matches!(args.next()?, "Discord.exe" | "\"Discord.exe\"") { return None; }
    match (args.next(), args.next(), args.next()) {
        (None, None, None) => Some(false),
        (Some("--process-start-args"), Some("--start-minimized" | "\"--start-minimized\""), None) => Some(true),
        _ => None,
    }
}

fn installation() -> Result<Installation, Availability> {
    let local = crate::paths::folder(&FOLDERID_LocalAppData).map_err(|_| Availability::Unknown)?;
    let root = local.join("Discord");
    let mut dirs = match crate::paths::lock_tree(&root) {
        Ok(dirs) => dirs,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(Availability::Absent),
        Err(_) => return Err(Availability::Unverified),
    };
    if ["DiscordPTB", "DiscordCanary"].iter().any(|dir|
        local.join(dir).join("Update.exe").try_exists().unwrap_or(true)) {
        return Err(Availability::Unverified);
    }
    let app = unique_app(&root).map_err(|_| Availability::Unverified)?;
    dirs.push(crate::paths::lock_dir(&app).map_err(|_| Availability::Unverified)?);
    let update_path = root.join("Update.exe");
    let image_path = app.join("Discord.exe");
    let update = file(&update_path).map_err(|_| Availability::Unverified)?;
    let image = file(&image_path).map_err(|_| Availability::Unverified)?;
    if !private_dir(&root) || !private_dir(&app) || !identity::private(&update) || !identity::private(&image)
        || !super::discord_signer::signed_discord(&update, &update_path)
        || !super::discord_signer::signed_discord(&image, &image_path)
        || unique_app(&root).ok().as_deref() != Some(app.as_path()) {
        return Err(Availability::Unverified);
    }
    Ok(Installation { root, app, _directories: dirs, _update: update, _image: image })
}

pub(super) fn inspect() -> Availability {
    if identity::interactive().is_err() { return Availability::Unknown; }
    let pinned = match installation() { Ok(i) => i, Err(result) => return result };
    if let Err(result) = minimized(&pinned.root) { return result; }
    if let Err(result) = startup::inspect() { return result; }
    match running() { Ok(true) => Availability::Running, Ok(false) => Availability::Ready, Err(_) => Availability::Unknown }
}

fn gate<T>(preflight: Result<T, Availability>, permit: impl FnOnce() -> bool) -> Result<T, Availability> {
    let installation = preflight?;
    if !permit() { return Err(Availability::Veto); }
    Ok(installation)
}

pub(super) fn launch(permit: impl FnOnce() -> bool) -> Result<(), Availability> {
    let preflight = (|| {
        identity::interactive().map_err(|_| Availability::Unknown)?;
        let installation = installation()?;
        let mut command = Command::new(installation.root.join("Update.exe"));
        command.current_dir(&installation.root).args(["--processStart", "Discord.exe"]);
        if minimized(&installation.root)? { command.args(["--process-start-args", "--start-minimized"]); }
        startup::inspect()?;
        if unique_app(&installation.root).ok().as_deref() != Some(installation.app.as_path()) {
            return Err(Availability::Unverified);
        }
        match running() { Ok(false) => {}, Ok(true) => return Err(Availability::Running), Err(_) => return Err(Availability::Unknown) }
        Ok((installation, command))
    })();
    let (_pins, mut command) = gate(preflight, permit)?;
    command.spawn().map(|_| ()).map_err(|_| Availability::Unverified)
}
