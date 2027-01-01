// SPDX-License-Identifier: AGPL-3.0-only
mod identity;
mod process;
mod shortcut;
mod startup;

use std::{fs::{self, File, OpenOptions}, io, os::windows::fs::{MetadataExt, OpenOptionsExt}, path::{Path, PathBuf}, process::Command};
use std::os::windows::ffi::OsStringExt;
use windows_sys::Win32::{
    Foundation::{HANDLE, INVALID_HANDLE_VALUE, WAIT_TIMEOUT},
    Storage::FileSystem::{FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_NOTIFY_CHANGE_DIR_NAME,
        FILE_SHARE_READ, FindFirstChangeNotificationW, FindCloseChangeNotification},
    System::Threading::WaitForSingleObject,
    UI::Shell::FOLDERID_LocalAppData,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Availability { Absent, Unverified, Conflict, Unknown, Veto, Running, Ready }

use process::running;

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

// Pinning the files prevents replacement, but Update.exe also chooses between
// sibling app-* directories. Reject a changed selection during the UI handoff.
struct Versions(usize);

impl Versions {
    fn watch(root: &Path) -> Result<Self, Availability> {
        use std::os::windows::ffi::OsStrExt;
        let path: Vec<u16> = root.as_os_str().encode_wide().chain(Some(0)).collect();
        let handle = unsafe { FindFirstChangeNotificationW(path.as_ptr(), 0, FILE_NOTIFY_CHANGE_DIR_NAME) };
        if handle == INVALID_HANDLE_VALUE { return Err(Availability::Unknown); }
        Ok(Self(handle as usize))
    }

    fn unchanged(&self) -> bool {
        unsafe { WaitForSingleObject(self.0 as HANDLE, 0) == WAIT_TIMEOUT }
    }
}

impl Drop for Versions {
    fn drop(&mut self) { unsafe { FindCloseChangeNotification(self.0 as HANDLE); } }
}

pub(super) struct Registration {
    pub(super) ids: (routeleap::routing::Digest, routeleap::routing::Digest),
    versions: Versions,
}

impl Registration {
    pub(super) fn unchanged(&self) -> bool {
        self.versions.unchanged()
    }
}

pub(super) struct Prepared {
    pins: Installation,
    pub(super) registration: Registration,
    minimized: bool,
}

// Run only on the checker thread. A program already open at admission may
// close before signature verification ends; it still vetoes this login.
pub(super) fn prepare() -> Result<Prepared, Availability> {
    let opened = running();
    identity::interactive().map_err(|_| Availability::Unknown)?;
    let installation = installation()?;
    let minimized = minimized(&installation.root)?;
    startup::inspect()?;
    let versions = Versions::watch(&installation.root)?;
    if unique_app(&installation.root).ok().as_deref() != Some(installation.app.as_path()) {
        return Err(Availability::Unverified);
    }
    if opened.map_err(|_| Availability::Unknown)? || running().map_err(|_| Availability::Unknown)? {
        return Err(Availability::Running);
    }
    // Use the same canonical file identities as ManualApp and ExactException.
    // The signed, pinned installation is the only source of both paths.
    let app = routeleap::routing::app_identity(&installation.app.join("Discord.exe"))
        .map_err(|_| Availability::Unverified)?
        .1;
    let updater = routeleap::routing::app_identity(&installation.root.join("Update.exe"))
        .map_err(|_| Availability::Unverified)?
        .1;
    Ok(Prepared {
        pins: installation,
        registration: Registration {
            ids: (app, updater),
            versions,
        },
        minimized,
    })
}

fn gate<T>(preflight: Result<T, Availability>, permit: impl FnOnce(&T) -> bool) -> Result<T, Availability> {
    let installation = preflight?;
    if !permit(&installation) { return Err(Availability::Veto); }
    Ok(installation)
}

pub(super) fn still_closed() -> Result<(), Availability> {
    if running().map_err(|_| Availability::Unknown)? {
        Err(Availability::Running)
    } else {
        Ok(())
    }
}

pub(super) fn launch(preflight: Result<Prepared, Availability>,
    permit: impl FnOnce(&Prepared) -> bool) -> Result<(), Availability> {
    let verified = gate(preflight, permit)?;
    let mut command = Command::new(verified.pins.root.join("Update.exe"));
    command.current_dir(&verified.pins.root).args(["--processStart", "Discord.exe"]);
    if verified.minimized { command.args(["--process-start-args", "--start-minimized"]); }
    command.spawn().map(|_| ()).map_err(|_| Availability::Unverified)
}
