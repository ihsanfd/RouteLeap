// SPDX-License-Identifier: AGPL-3.0-only
//! Elevated setup coordinator; user-profile operations run as the interactive shell user.
mod files;
mod ui;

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
    unsafe { MessageBoxW(null_mut(), text.as_ptr(), windows_sys::w!("RouteLeap Kurulumu"), flags) }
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

fn elevated() -> io::Result<bool> {
    let mut token = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    token_elevated(&unsafe { OwnedHandle::from_raw_handle(token) })
}

struct ShellUser {
    token: OwnedHandle,
    desktop: PathBuf,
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
        let desktop = Self::known_folder(&token, &FOLDERID_Desktop)?;
        let local = Self::known_folder(&token, &FOLDERID_LocalAppData)?;
        Ok(Self { token, desktop, local })
    }

    fn known_folder(token: &OwnedHandle, id: &GUID) -> io::Result<PathBuf> {
        let mut ptr = null_mut();
        unsafe {
            hr(SHGetKnownFolderPath(id, 0, token.as_raw_handle(), &mut ptr))?;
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

fn verify_first_launch() -> io::Result<()> {
    let mut slot = CANDIDATE.lock().map_err(|_| io::Error::other("First-launch lock poisoned"))?;
    if slot.is_some() {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    let before = crate::local_dns::snapshot()?;
    let user = ShellUser::current()?;
    let server = crate::first_launch::Server::create()?;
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

fn remove_user(user: &ShellUser, panel: &Path, erase: bool) -> io::Result<bool> {
    user.with_user(|| {
        startup(panel, "off")?;
        let removed = files::remove_user_data(erase, &user.local)?;
        files::desktop_shortcut(false, &user.desktop, &user.local)?;
        Ok(removed)
    })
}

fn interactive() -> io::Result<()> {
    let panel = panel_path()?;
    let installed = panel.try_exists()?;
    let user = ShellUser::current()?;
    let (autostart, desktop) = user.with_user(|| {
        let autostart = startup(&panel, "status")?;
        let desktop = user.local.join("RouteLeap.desktop.sha256").try_exists()?
            && user.desktop.join("RouteLeap.lnk").try_exists()?;
        Ok((autostart, desktop))
    })?;
    match ui::show(installed, desktop, autostart)? {
        ui::Choice::Cancel => Ok(()),
        ui::Choice::Install { desktop: selected_desktop, startup: selected_startup } => {
            user.with_user(|| {
                if selected_desktop != desktop {
                    files::desktop_shortcut(selected_desktop, &user.desktop, &user.local)?;
                }
                if selected_startup != autostart {
                    startup(&panel, if selected_startup { "install" } else { "off" })?;
                }
                Ok(())
            })?;
            if ui::finished()? && !VERIFIED_LAUNCH.load(std::sync::atomic::Ordering::Acquire) {
                user.launch_panel(&panel)?;
            }
            Ok(())
        }
        ui::Choice::Remove { erase } => {
            let removed = remove_user(&user, &panel, erase)?;
            let summary = match (erase, removed) {
                (false, _) => "RouteLeap kaldırıldı. Profiller, kurallar ve yedekler korundu.",
                (true, true) => "RouteLeap, yerel profiller, kurallar ve kurulum yedekleri silindi.",
                (true, false) => "RouteLeap verileri silindi. Tanınmayan dosyalar korundu.",
            };
            message(summary, MB_OK | MB_ICONINFORMATION);
            Ok(())
        }
    }
}

pub fn run(args: &[String]) -> io::Result<()> {
    let result = (|| {
        if !elevated()? {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "Yönetici onayı gerekiyor"));
        }
        match args {
            [] => interactive(),
            [operation] if operation == "--setup-install" => files::install(),
            [operation] if operation == "--setup-update" => {
                let user = ShellUser::current()?;
                let panel = panel_path()?;
                files::install()?;
                if !VERIFIED_LAUNCH.load(std::sync::atomic::Ordering::Acquire) {
                    user.launch_panel(&panel)?;
                }
                Ok(())
            }
            [operation] if operation == "--setup-uninstall-keep" => {
                let user = ShellUser::current()?;
                let panel = panel_path()?;
                files::remove(false)?;
                remove_user(&user, &panel, false).map(drop)
            }
            _ => Err(io::Error::new(io::ErrorKind::InvalidInput, "Geçersiz kurulum seçeneği")),
        }
    })();
    if let Err(error) = &result && error.kind() != io::ErrorKind::Interrupted {
        let reason = match error.kind() {
            io::ErrorKind::PermissionDenied => "İzin verilmedi / Permission denied",
            io::ErrorKind::ResourceBusy => "RouteLeap zamanında kapanmadı. Açık iletişim kutularını kapatıp yeniden deneyin. / RouteLeap did not close in time. Close any open dialogs and retry.",
            io::ErrorKind::TimedOut => "İşlem zaman aşımına uğradı / Operation timed out",
            io::ErrorKind::InvalidData => "Doğrulama başarısız / Verification failed",
            _ => "İşlem tamamlanamadı / Operation failed",
        };
        let installed = match files::recovered_version() {
            Some(version) => format!("Kurtarılan doğrulanmış sürüm / Verified recovered version: {version}"),
            None => String::new(),
        };
        message(&format!("{reason}\n{installed}"), MB_OK | MB_ICONERROR);
    }
    result
}
