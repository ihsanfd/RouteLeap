// SPDX-License-Identifier: AGPL-3.0-only
//! Elevated setup coordinator; user-profile operations run as the interactive shell user.
mod cache;
mod files;
mod ui;

use files::{Counts, Probe, Shortcut, State};
use routeleap::support::{self, Step};

use crate::paths::{folder, hr, invalid, wide};
use std::ffi::{OsStr, OsString};
use std::io;
use std::mem::size_of;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use windows_sys::Win32::Security::{
    DuplicateTokenEx, GetTokenInformation, ImpersonateLoggedOnUser, RevertToSelf,
    SecurityImpersonation, TOKEN_DUPLICATE, TOKEN_QUERY,
    TokenElevation, TokenPrimary, TokenSessionId,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows_sys::Win32::System::Threading::{
    CREATE_UNICODE_ENVIRONMENT, CreateProcessWithTokenW, GetCurrentProcess, OpenProcess,
    OpenProcessToken, PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, STARTUPINFOW,
    TerminateProcess, WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::{
    FOLDERID_Desktop, FOLDERID_LocalAppData, FOLDERID_ProgramFiles, SHGetKnownFolderPath,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetShellWindow, GetWindowThreadProcessId, MB_ICONERROR, MB_ICONINFORMATION, MB_OK, MessageBoxW,
};
use windows_sys::core::GUID;

fn message(text: &str, flags: u32) -> i32 {
    let text = wide(OsStr::new(text));
    unsafe { MessageBoxW(null_mut(), text.as_ptr(), windows_sys::w!("RouteLeap"), flags) }
}

fn turkish() -> bool {
    use windows_sys::Win32::Globalization::GetUserDefaultUILanguage;
    (unsafe { GetUserDefaultUILanguage() } & 0x3ff) == 0x1f
}

fn tr<'a>(tr: &'a str, en: &'a str) -> &'a str {
    if turkish() { tr } else { en }
}

fn token_elevated(token: &OwnedHandle) -> io::Result<bool> {
    let mut value = 0u32;
    let mut returned = 0;
    if unsafe {
        GetTokenInformation(token.as_raw_handle(), TokenElevation, (&raw mut value).cast(),
            size_of::<u32>() as u32, &mut returned)
    } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(value != 0)
}

fn token_session(token: &OwnedHandle) -> io::Result<u32> {
    let mut session = 0u32;
    let mut returned = 0;
    if unsafe {
        GetTokenInformation(token.as_raw_handle(), TokenSessionId, (&raw mut session).cast(),
            size_of::<u32>() as u32, &mut returned)
    } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(session)
}

fn logon(token: &OwnedHandle) -> io::Result<(u32, i32)> {
    use windows_sys::Win32::Security::{TOKEN_STATISTICS, TokenStatistics};
    let mut stats = TOKEN_STATISTICS::default();
    let mut size = 0;
    if unsafe {
        GetTokenInformation(token.as_raw_handle(), TokenStatistics, (&raw mut stats).cast(),
            size_of::<TOKEN_STATISTICS>() as u32, &mut size)
    } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((stats.AuthenticationId.LowPart, stats.AuthenticationId.HighPart))
}

// The window class, PID and installed path alone cannot distinguish a second
// logon or a Run As user. The SCM code also holds and rechecks the process.
fn verify_panel_user(process: &OwnedHandle) -> io::Result<()> {
    let mut token = null_mut();
    if unsafe { OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let shell = ShellUser::current()?;
    if token_elevated(&token)? || token_session(&token)? != token_session(&shell.token)?
        || logon(&token)? != logon(&shell.token)?
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

fn elevated() -> io::Result<bool> {
    let mut token = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    token_elevated(&unsafe { OwnedHandle::from_raw_handle(token) })
}

struct ShellUser {
    token: OwnedHandle,
    desktop: Option<PathBuf>,
    local: PathBuf,
}

struct Impersonation;
impl Drop for Impersonation {
    fn drop(&mut self) {
        // Continuing under an unexpected identity would be unsafe.
        if unsafe { RevertToSelf() } == 0 { std::process::abort(); }
    }
}

impl ShellUser {
    fn current() -> io::Result<Self> {
        let window = unsafe { GetShellWindow() };
        let mut pid = 0;
        if window.is_null() || unsafe { GetWindowThreadProcessId(window, &mut pid) } == 0 || pid == 0 {
            return Err(io::Error::other("Etkin kullanıcı kabuğu bulunamadı"));
        }
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if process.is_null() { return Err(io::Error::last_os_error()); }
        let process = unsafe { OwnedHandle::from_raw_handle(process) };
        let mut raw = null_mut();
        if unsafe { OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY | TOKEN_DUPLICATE, &mut raw) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let shell = unsafe { OwnedHandle::from_raw_handle(raw) };
        if token_elevated(&shell)? {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "Kullanıcı kabuğu yükseltilmiş"));
        }
        let mut current = null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut current) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let current = unsafe { OwnedHandle::from_raw_handle(current) };
        let session = token_session(&shell)?;
        if session == 0 || session != token_session(&current)? {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "Kullanıcı kabuğu farklı bir oturumda"));
        }
        let mut raw = null_mut();
        // Request only the rights the DACL grants on the already verified,
        // unelevated shell token. A query/duplicate-only subset can create an
        // environment but fails CreateProcessWithTokenW on standard desktops.
        const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
        if unsafe { DuplicateTokenEx(shell.as_raw_handle(), MAXIMUM_ALLOWED,
            null(), SecurityImpersonation, TokenPrimary, &mut raw) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = unsafe { OwnedHandle::from_raw_handle(raw) };
        // A redirected or unavailable desktop must not block offline recovery.
        let desktop = Self::known_folder(&token, &FOLDERID_Desktop).ok();
        let local = Self::known_folder(&token, &FOLDERID_LocalAppData)?;
        Ok(Self { token, desktop, local })
    }

    fn known_folder(token: &OwnedHandle, id: &GUID) -> io::Result<PathBuf> {
        let mut ptr = null_mut();
        unsafe {
            // Resolve the token's path without asking the shell to contact a
            // redirected desktop. File operations independently lock local paths.
            use windows_sys::Win32::UI::Shell::KF_FLAG_DONT_VERIFY;
            hr(SHGetKnownFolderPath(id, KF_FLAG_DONT_VERIFY as u32, token.as_raw_handle(), &mut ptr))?;
            if ptr.is_null() { return Err(invalid("Missing known folder")); }
            let mut len = 0;
            while *ptr.add(len) != 0 { len += 1; }
            let path = PathBuf::from(OsString::from_wide(std::slice::from_raw_parts(ptr, len)));
            CoTaskMemFree(ptr.cast());
            Ok(path)
        }
    }

    fn with_user<T>(&self, operation: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        if unsafe { ImpersonateLoggedOnUser(self.token.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let _guard = Impersonation;
        operation()
    }

    fn launch_panel(&self, panel: &Path) -> io::Result<()> {
        self.launch(panel, None).map(drop)
    }

    fn launch(&self, panel: &Path, argument: Option<&str>) -> io::Result<OwnedHandle> {
        let mut environment = null_mut();
        if unsafe { CreateEnvironmentBlock(&mut environment, self.token.as_raw_handle(), 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        struct Environment(*mut std::ffi::c_void);
        impl Drop for Environment {
            fn drop(&mut self) { unsafe { DestroyEnvironmentBlock(self.0); } }
        }
        let environment = Environment(environment);
        let executable = wide(panel.as_os_str());
        let mut command = OsString::from("\"");
        command.push(panel.as_os_str());
        command.push("\"");
        if let Some(argument) = argument {
            command.push(" ");
            command.push(argument);
        }
        let mut command = wide(&command);
        let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
        startup.cb = size_of::<STARTUPINFOW>() as u32;
        startup.lpDesktop = windows_sys::w!("winsta0\\default") as *mut u16;
        let mut process: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { CreateProcessWithTokenW(self.token.as_raw_handle(), 0, executable.as_ptr(),
            command.as_mut_ptr(), CREATE_UNICODE_ENVIRONMENT, environment.0, null(), &startup, &mut process) } == 0 {
            return Err(io::Error::last_os_error());
        }
        unsafe {
            drop(OwnedHandle::from_raw_handle(process.hThread));
            Ok(OwnedHandle::from_raw_handle(process.hProcess))
        }
    }
}

struct Candidate {
    process: OwnedHandle,
    server: crate::first_launch::Server,
}
static CANDIDATE: std::sync::Mutex<Option<Candidate>> = std::sync::Mutex::new(None);
static VERIFIED_LAUNCH: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn verify_first_launch(resume: bool) -> io::Result<()> {
    let mut slot = CANDIDATE.lock().map_err(|_| io::Error::other("First-launch lock poisoned"))?;
    if slot.is_some() {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    let before = crate::local_dns::snapshot()?;
    let user = ShellUser::current()?;
    let server = crate::first_launch::Server::create(resume)?;
    let process = user.launch(&panel_path()?, Some(&server.argument()))?;
    *slot = Some(Candidate { process, server });
    let candidate = slot.as_mut().unwrap();
    candidate.server.accept(&candidate.process)?;
    if before != crate::local_dns::snapshot()? {
        return Err(io::Error::other("DNS configuration changed during first launch"));
    }
    Ok(())
}

fn stop_candidate(process: &OwnedHandle) -> io::Result<()> {
    use windows_sys::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};
    let raw = process.as_raw_handle();
    if unsafe { TerminateProcess(raw, 1) } == 0 {
        let error = io::Error::last_os_error();
        if unsafe { WaitForSingleObject(raw, 0) } != WAIT_OBJECT_0 {
            return Err(error);
        }
    }
    match unsafe { WaitForSingleObject(raw, 5000) } {
        WAIT_OBJECT_0 => Ok(()),
        WAIT_TIMEOUT => Err(io::ErrorKind::TimedOut.into()),
        _ => Err(io::Error::last_os_error()),
    }
}

fn finish_first_launch(committed: bool) -> io::Result<()> {
    let candidate = CANDIDATE.lock().map_err(|_| io::Error::other("First-launch lock poisoned"))?.take();
    let Some(mut candidate) = candidate else { return Ok(()) };
    if committed {
        if let Err(error) = candidate.server.commit() {
            stop_candidate(&candidate.process)?;
            return Err(error);
        }
        VERIFIED_LAUNCH.store(true, std::sync::atomic::Ordering::Release);
    } else {
        stop_candidate(&candidate.process)?;
    }
    Ok(())
}

fn panel_path() -> io::Result<PathBuf> {
    Ok(folder(&FOLDERID_ProgramFiles)?.join("RouteLeap").join("RouteLeap.exe"))
}

fn startup(panel: &Path, action: &str) -> io::Result<bool> {
    use crate::startup::Status;
    match crate::startup::automatic(action, panel) {
        Ok(Status::Off) if action == "install" => Err(io::ErrorKind::PermissionDenied.into()),
        Ok(status) => Ok(status != Status::Off),
        // An unrelated Run value is neither our startup setting nor a reason
        // to prevent an upgrade/uninstall. Never replace it when enabling.
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists && action != "install" => Ok(false),
        Err(e) => Err(e),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action { Install, Repair, Update, Recover, Remove, Restore }

#[derive(Clone, Copy)]
struct View {
    probe: Probe,
    desktop: Option<Shortcut>,
    startup: Option<bool>,
    data: Option<bool>,
    registered: bool,
    logon: (u32, i32),
}

impl View {
    fn read(user: &ShellUser, registered: bool) -> io::Result<Self> {
        use crate::paths::{lock_tree, lock_dir};
        // Inaccessible files or SCM must disable file mutations, not access
        // to the separate, locally authenticated orphan-policy recovery.
        let probe = files::probe().unwrap_or(Probe {
            state: State::Untrusted,
            service: false,
            shortcut: Shortcut::Changed,
            present: 0,
            expected: 0,
            backups: 0,
            current: false,
            version: None,
        });
        let panel = panel_path()?;
        let receipt = crate::maintenance::registration::read(&crate::maintenance::directory()?);
        user.with_user(|| {
            let desktop = user.desktop.as_ref()
                .and_then(|dir| files::desktop_status(dir, &user.local).ok());
            let data = (|| -> io::Result<bool> {
                let _locks = lock_tree(&user.local)?;
                let dir = user.local.join("RouteLeap");
                let _dir = match lock_dir(&dir) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
                    result => result?,
                };
                Ok(std::fs::read_dir(dir)?.next().transpose()?.is_some())
            })().ok();
            Ok(Self {
                probe, desktop, data, registered: registered || !matches!(receipt, Ok(None)),
                startup: startup(&panel, "status").ok(),
                logon: logon(&user.token)?,
            })
        })
    }

    fn primary(self) -> Option<Action> {
        match self.probe.state {
            State::Absent if self.probe.shortcut == Shortcut::Changed => None,
            State::Absent => Some(Action::Install),
            State::Partial | State::ServiceMissing => Some(Action::Repair),
            State::Trusted if self.probe.current => Some(Action::Repair),
            State::Trusted => Some(Action::Update),
            State::Interrupted => Some(Action::Recover),
            State::Modified | State::Untrusted | State::ServiceConflict => None,
        }
    }

    fn removable(self) -> bool {
        matches!(
            self.probe.state,
            State::Trusted | State::Partial | State::ServiceMissing | State::Absent
        ) && (self.probe.state != State::Absent
            || self.registered
            || self.probe.backups != 0
            || self.data != Some(false)
            || self.desktop != Some(Shortcut::Missing)
            || self.startup != Some(false))
    }
}

#[derive(Clone, Copy)]
struct Request {
    action: Action,
    erase: bool,
    desktop: bool,
    startup: bool,
}

impl Request {
    fn new(action: Action) -> Self {
        Self { action, erase: false, desktop: false, startup: false }
    }
}

#[derive(Default)]
struct Report {
    counts: Counts,
    cleanup: cache::Cleanup,
    machine_done: bool,
    data_done: bool,
    user_clear: bool,
    updates_clear: bool,
    registration_clear: bool,
    stopped: bool,
    restored: bool,
    phase: &'static str,
    progress: files::Progress,
}

impl Report {
    fn install_result(&mut self, result: io::Result<()>, committed: bool) -> io::Result<()> {
        self.machine_done = result.is_ok();
        if !self.machine_done && committed {
            self.phase = tr(
                "Yeni sürüm kuruldu. Son kontrol için işlemi kurtarın",
                "New version installed. Recover the transaction to finish verification",
            );
        }
        result
    }

    fn fully_removed(&self) -> bool {
        let c = &self.counts;
        self.machine_done && self.data_done && self.registration_clear
            && self.user_clear && self.updates_clear && c.network == files::Network::Clear
            && matches!(self.cleanup, cache::Cleanup::Done)
            && c.retained_backups == 0 && c.retained_shortcuts == 0 && !c.desktop_unverified
            && c.retained_profiles == 0 && c.retained_data == 0
    }
}

fn remove_user(user: &ShellUser, panel: &Path, erase: bool, report: &mut Report) -> io::Result<()> {
    user.with_user(|| {
        report.phase = tr("Oturum açma kaydı", "Sign-in entry");
        if startup(panel, "off")? { return Err(io::ErrorKind::ResourceBusy.into()); }
        let desktop = user.desktop.as_deref();
        report.phase = tr("Bu hesabın verileri", "Data for this account");
        files::remove_account_files(erase, desktop, &user.local, &mut report.counts)?;
        report.phase = tr("Güncelleme dosyaları", "Update files");
        crate::update_residue::cleanup(&user.local)?;
        report.updates_clear = crate::update_residue::clear(&user.local)?;
        report.phase = tr("Hesap ve başlangıç kaydı son kontrolü", "Account and sign-in verification");
        if startup(panel, "status")? { return Err(io::ErrorKind::ResourceBusy.into()); }
        report.user_clear = files::verify_user(&user.local, erase)?;
        report.data_done = true;
        report.phase = tr("Masaüstü kısayolu", "Desktop shortcut");
        files::verify_desktop_removal(desktop, &user.local, &mut report.counts).inspect_err(|_| {
            if report.counts.desktop_unverified {
                report.phase = tr("Masaüstüne yerel erişim sağlandığında yeniden deneyin",
                    "Retry when the Desktop is accessible locally");
            }
        })
    })
}

fn fence_panel(panel: &Path) -> io::Result<Vec<std::fs::File>> {
    use std::{fs::OpenOptions, os::windows::fs::OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
    let dir = panel.parent().unwrap();
    let mut locks = match crate::paths::lock_tree(dir) {
        Ok(locks) => locks,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return crate::paths::lock_tree(dir.parent().unwrap());
        }
        Err(e) => return Err(e),
    };
    crate::maintenance::validate_acl(dir)?;
    let mut pin = match crate::maintenance::pin(panel) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(locks),
        Err(e) => return Err(e),
    };
    crate::maintenance::validate_acl(panel)?;
    if !files::panel_known(&crate::maintenance::digest(&mut pin)?) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    files::close_panel(dir, false)?;
    drop(pin);
    // Exclusive write access also excludes surviving mapped instances.
    // No executable is started and no file is written.
    locks.push(
        OpenOptions::new()
            .write(true)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(panel)?,
    );
    Ok(locks)
}

fn restore(user: &ShellUser, panel: &Path, report: &mut Report) -> io::Result<()> {
    report.phase = tr("Paneli güvenle kapatma", "Closing the verified panel");
    let idle = fence_panel(panel);
    let stop = user.with_user(|| routeleap::tunnel::profiles::want_stopped_at(&user.local));
    report.stopped = stop.is_ok();
    report.phase = tr("Geçici kuralları temizleme", "Removing temporary rules");
    // A corrupt user store must not leave independently removable DNS rules.
    routeleap::automatic::restore_offline()?;
    report.restored = true;
    report.phase = tr("Durdurma kararını kaydetme", "Saving the Stop decision");
    stop?;
    report.phase = tr(
        "Panelin kapandığı doğrulanamadı. Değişmiş dosyalar korundu",
        "Panel shutdown unverified. Modified files were preserved",
    );
    idle.map(drop)
}

fn perform(request: Request, view: Option<View>, maintenance: bool, report: &mut Report) -> io::Result<()> {
    report.progress.step = Step::Lock;
    report.phase = tr("Bakım kimliği ve işlem kilidi", "Maintenance identity and setup lock");
    let _lock = cache::exclusive(maintenance)?;
    report.progress.step = Step::Inventory;
    report.phase = tr("Kurulum envanteri ve hizmet", "Installation inventory and service");
    if request.action == Action::Restore {
        if view.is_none() || request.erase {
            return Err(io::ErrorKind::InvalidInput.into());
        }
    } else if let Some(before) = view {
        if before.probe != files::probe()? { return Err(io::ErrorKind::ResourceBusy.into()); }
        let allowed = match request.action {
            Action::Remove => before.removable(),
            action => before.primary() == Some(action),
        };
        if !allowed { return Err(io::ErrorKind::InvalidData.into()); }
    }
    if request.action == Action::Recover {
        report.progress.step = Step::Rollback;
        return files::recover_only();
    }
    report.progress.step = Step::Account;
    report.phase = tr("Etkin Windows hesabı", "Interactive Windows account");
    let user = if view.is_some() || request.action == Action::Remove {
        let user = ShellUser::current()?;
        if let Some(before) = view && before.logon != logon(&user.token)? {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Some(user)
    } else { None };
    let panel = panel_path()?;
    if request.action == Action::Restore {
        report.progress.step = Step::Restore;
        return restore(user.as_ref().unwrap(), &panel, report);
    }
    let install = request.action != Action::Remove;
    report.phase = tr("Kurulum ve bakım", "Installation and maintenance");
    if install {
        let result = files::install(&mut report.progress);
        report.install_result(result, files::installation_committed())?;
    } else {
        report.progress.step = Step::Remove;
        if files::probe()?.state == State::Interrupted {
            report.phase = tr(
                "Önce çevrimdışı kurucuda İşlemi kurtar’ı seçin",
                "Select Recover transaction in the offline installer first",
            );
            return Err(io::Error::other("Recovery required"));
        }
        let pending = cache::Removal::prepare()?;
        report.phase = tr(
            "Uygulama dosyaları, hizmet ve Başlat kısayolu",
            "Application files, service and Start shortcut",
        );
        files::remove(request.erase, &mut report.counts)?;
        report.phase = tr("Hizmet ve kurulum dosyalarının son kontrolü", "Service and installation verification");
        files::verify_machine(&report.counts)?;
        report.machine_done = true;
        // An interrupted removal remains resumable from Windows.
        remove_user(user.as_ref().unwrap(), &panel, request.erase, report)?;
        report.phase = tr(
            "Windows kaydı ve eski bakım aracı",
            "Windows registration and old maintenance tool",
        );
        report.cleanup = pending.commit()?;
        report.phase = tr("Windows kaldırma kaydının son kontrolü", "Uninstall registration verification");
        if crate::maintenance::registration::read(&crate::maintenance::directory()?)?.is_some() {
            return Err(io::ErrorKind::ResourceBusy.into());
        }
        report.registration_clear = true;
    }
    report.progress.step = Step::Preferences;
    if install && let (Some(before), Some(user)) = (view, user) {
        user.with_user(|| {
            if matches!(before.desktop, Some(Shortcut::Owned | Shortcut::Missing))
                && request.desktop != (before.desktop == Some(Shortcut::Owned))
            {
                report.phase = tr("Masaüstü kısayolu", "Desktop shortcut");
                let desktop = user.desktop.as_deref().ok_or(io::ErrorKind::NotFound)?;
                files::desktop_shortcut(request.desktop, desktop, &user.local)?;
            }
            if before.startup.is_some_and(|enabled| enabled != request.startup) {
                report.phase = tr("Windows ile başlatma", "Start with Windows");
                startup(&panel, if request.startup { "install" } else { "off" })?;
            }
            Ok(())
        })?;
    }
    Ok(())
}

fn execute(request: Request, view: Option<View>, maintenance: bool) -> io::Result<Report> {
    let mut report = Report::default();
    let result = perform(request, view, maintenance, &mut report);
    if (result.is_err() || view.is_none() || request.action != Action::Remove)
        && let cache::Cleanup::Pending(last) = report.cleanup
    {
        report.cleanup = last.defer();
    }
    if let Err(error) = result {
        let summary = ui::failure(&error, request.action, &report);
        // Wrapping the display text discards raw OS 1223. Keep its meaning.
        let kind = if ui::cancelled(&error) && report.progress.original.is_none() {
            io::ErrorKind::Interrupted
        } else { error.kind() };
        return Err(io::Error::new(kind, summary));
    }
    if view.is_none() && report.counts.desktop_unverified {
        message(&ui::removed(&report), MB_OK | MB_ICONINFORMATION);
    } else if view.is_none() && (matches!(report.cleanup, cache::Cleanup::Retained) || files::inactive_repair()) {
        let note = if files::inactive_repair() {
            tr("Dosyalar onarıldı. Hizmet durdurulmuş durumda bırakıldı.",
                "Files repaired. The service was left stopped.")
        } else { tr("İşlem tamamlandı.", "Operation completed.") };
        message(&format!("{note}{}", ui::cleanup(&report)), MB_OK | MB_ICONINFORMATION);
    }
    Ok(report)
}

fn interactive(maintenance: bool) -> io::Result<()> {
    if maintenance { cache::verify_entry()?; }
    let user = ShellUser::current()?;
    let view = View::read(&user, maintenance)?;
    let Some((request, mut report)) = ui::show(view, maintenance)? else { return Ok(()) };
    match request.action {
        Action::Remove => {
            if let cache::Cleanup::Pending(last) = report.cleanup {
                let complete = if last.other_files { cache::Cleanup::Retained } else { cache::Cleanup::Done };
                let success = ui::removed(&Report { cleanup: complete, ..report });
                let warning = ui::removed(&Report { cleanup: cache::Cleanup::Retained, ..report });
                if last.finish(&success, &warning).is_ok() { return Ok(()); }
                report.cleanup = last.defer();
            }
            message(&ui::removed(&report), MB_OK | MB_ICONINFORMATION);
        }
        Action::Restore => {
            message(tr("Durdurma kararı kaydedildi. RouteLeap’in geçici kuralları temizlendi. İnternet erişimi sınanmadı.",
                "Stop was saved. RouteLeap temporary rules are clear. Internet access was not tested."), MB_OK | MB_ICONINFORMATION);
        }
        _ => {
            let launch = !files::inactive_repair() && !VERIFIED_LAUNCH.load(std::sync::atomic::Ordering::Acquire);
            if ui::finished(launch, &report)? { user.launch_panel(&panel_path()?)?; }
        }
    }
    Ok(())
}

pub fn run(args: &[String]) -> io::Result<()> {
    let result = (|| {
        if !elevated()? { return Err(io::ErrorKind::PermissionDenied.into()); }
        // Explorer can start Setup inside the very directory being removed.
        std::env::set_current_dir(folder(&windows_sys::Win32::UI::Shell::FOLDERID_System)?)?;
        match args {
            [] => interactive(false),
            [operation] if operation == "--maintenance" => interactive(true),
            [operation] if operation == "--setup-install" => {
                execute(Request::new(Action::Install), None, false).map(drop)
            }
            [operation] if operation == "--setup-update" => {
                let user = ShellUser::current()?;
                execute(Request::new(Action::Update), None, false)?;
                if !files::inactive_repair() && !VERIFIED_LAUNCH.load(std::sync::atomic::Ordering::Acquire) {
                    user.launch_panel(&panel_path()?)?;
                }
                Ok(())
            }
            [operation] if operation == "--setup-uninstall-keep" => {
                execute(Request::new(Action::Remove), None, false).map(drop)
            }
            _ => Err(io::ErrorKind::InvalidInput.into()),
        }
    })();
    if let Err(error) = &result {
        let summary = if let Some(summary) = error.get_ref().and_then(|e| e.downcast_ref::<ui::Failure>()) {
            summary.to_string()
        } else {
            let reason = ui::reason(error);
            if ui::cancelled(error) { reason.to_owned() } else {
                format!("{reason}\n{}", support::setup_info(Step::Setup, error.kind(), error.raw_os_error(), turkish()))
            }
        };
        if ui::show_failure(&summary).is_err() {
            let icon = if files::recovery_completed() || ui::cancelled(error) { MB_ICONINFORMATION } else { MB_ICONERROR };
            message(&summary, MB_OK | icon);
        }
    }
    result
}
