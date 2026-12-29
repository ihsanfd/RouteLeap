// SPDX-License-Identifier: AGPL-3.0-only
//! A standard-user panel owns one sleeping child. Closing the private pipe
//! without disarming it is only a hint: verify the original process actually
//! died abnormally and re-check the user's startup policy before relaunch.
//! The replacement cannot arm another child. No service token or shell is used.
use crate::{automatic, daily, paths};
use std::{
    ffi::{OsStr, OsString},
    io::{self, Read, Write},
    os::windows::{
        ffi::OsStringExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    ptr::null_mut,
    sync::Mutex,
};
use windows_sys::Win32::{
    Foundation::{FILETIME, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT},
    Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_STATISTICS, TokenStatistics},
    Storage::FileSystem::SYNCHRONIZE,
    System::{Pipes::GetNamedPipeServerProcessId, Threading::*},
    UI::{
        Shell::FOLDERID_ProgramFiles,
        WindowsAndMessaging::{GetSystemMetrics, SM_SHUTTINGDOWN},
    },
};

const DENIED: io::ErrorKind = io::ErrorKind::PermissionDenied;
const RECOVER: &str = "recover-panel";
static WATCHER: Mutex<Option<Child>> = Mutex::new(None);

fn installed() -> io::Result<PathBuf> {
    let exe = paths::folder(&FOLDERID_ProgramFiles)?.join("RouteLeap").join("RouteLeap.exe");
    if !std::env::current_exe()?.as_os_str().eq_ignore_ascii_case(exe.as_os_str())
        || !automatic::standard_user()
    {
        return Err(DENIED.into());
    }
    Ok(exe)
}

fn created(process: HANDLE) -> io::Result<u64> {
    let [mut birth, mut exit, mut kernel, mut user] = [FILETIME::default(); 4];
    if unsafe { GetProcessTimes(process, &mut birth, &mut exit, &mut kernel, &mut user) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((u64::from(birth.dwHighDateTime) << 32) | u64::from(birth.dwLowDateTime))
}

pub(crate) fn logon(process: HANDLE) -> io::Result<(u32, i32)> {
    let mut raw = null_mut();
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut raw) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut stats = TOKEN_STATISTICS::default();
    let mut returned = 0;
    let size = size_of_val(&stats) as u32;
    if unsafe {
        GetTokenInformation(token.as_raw_handle(), TokenStatistics, (&raw mut stats).cast(), size, &mut returned)
    } == 0 || returned != size {
        return Err(DENIED.into());
    }
    Ok((stats.AuthenticationId.LowPart, stats.AuthenticationId.HighPart))
}

fn parent(pipe: HANDLE, exe: &Path, born: u64) -> io::Result<OwnedHandle> {
    // Obtain identity from the kernel, not a PID supplied on a command line.
    let mut pid = 0;
    if unsafe { GetNamedPipeServerProcessId(pipe, &mut pid) } == 0 || pid <= 4 {
        return Err(DENIED.into());
    }
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    let process = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut path = [0u16; 1024];
    let mut len = path.len() as u32;
    if unsafe { QueryFullProcessImageNameW(raw, 0, path.as_mut_ptr(), &mut len) } == 0
        || !OsString::from_wide(&path[..len as usize]).eq_ignore_ascii_case(exe.as_os_str())
        || born == 0 || created(raw)? != born
        || logon(raw)? != logon(unsafe { GetCurrentProcess() })?
        || unsafe { WaitForSingleObject(raw, 0) } != WAIT_TIMEOUT
    {
        return Err(DENIED.into());
    }
    Ok(process)
}

fn panel(exe: &Path, argument: &str, stdin: Stdio) -> io::Result<Child> {
    Command::new(exe)
        .arg(argument)
        .current_dir(exe.parent().ok_or(DENIED)?)
        .stdin(stdin)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
}

fn may_arm(enabled: bool, argument: Option<&OsStr>) -> bool {
    enabled && argument != Some(OsStr::new(RECOVER))
}

pub(crate) fn register(enabled: bool) -> io::Result<()> {
    configure(enabled, || true)
}

pub(crate) fn arm_late(cancelled: &std::sync::atomic::AtomicBool) -> io::Result<()> {
    configure(true, || !cancelled.load(std::sync::atomic::Ordering::Acquire))
}

fn configure(enabled: bool, current: impl FnOnce() -> bool) -> io::Result<()> {
    let mut watcher = WATCHER.lock().map_err(|_| io::Error::other("Panel recovery lock poisoned"))?;
    // Serialize delayed enrollment with Stop. A cancelled generation must
    // neither spawn a child nor disarm the next generation's watcher.
    if !current() { return Ok(()); }
    if !may_arm(enabled, std::env::args_os().nth(1).as_deref()) {
        if let Some(mut child) = watcher.take() {
            // Signal before dropping stdin, including during update, logoff
            // and normal Quit. Only this panel's retained child can be reaped.
            if let Some(mut pipe) = child.stdin.take() {
                let _ = pipe.write_all(&[0]);
            }
            if unsafe { WaitForSingleObject(child.as_raw_handle(), 2000) } == WAIT_TIMEOUT {
                child.kill()?;
            }
            child.wait()?;
        }
        return Ok(());
    }
    if let Some(child) = watcher.as_mut() {
        return match child.try_wait()? {
            None => Ok(()),
            Some(_) => Err(io::ErrorKind::BrokenPipe.into()),
        };
    }
    let exe = installed()?;
    let born = created(unsafe { GetCurrentProcess() })?;
    *watcher = Some(panel(&exe, &format!("watch-panel={born}"), Stdio::piped())?);
    Ok(())
}

fn recover_after_exit(
    mut pipe: impl Read,
    exit_code: impl FnOnce() -> io::Result<u32>,
    allowed: impl FnOnce() -> io::Result<bool>,
) -> io::Result<bool> {
    match pipe.read(&mut [0]) {
        Ok(0) => {}
        Ok(_) => return Ok(false),
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {}
        Err(e) => return Err(e),
    }
    Ok(exit_code()? != 0 && allowed()?)
}

pub(crate) fn watch(argument: &str) -> io::Result<()> {
    let born = argument.strip_prefix("watch-panel=").and_then(|s| s.parse().ok()).ok_or(DENIED)?;
    let exe = installed()?;
    let input = io::stdin();
    let parent = parent(input.as_raw_handle(), &exe, born)?;
    let exit_code = || {
        let raw = parent.as_raw_handle();
        let mut code = 0;
        if unsafe { WaitForSingleObject(raw, 5000) } != WAIT_OBJECT_0
            || unsafe { GetExitCodeProcess(raw, &mut code) } == 0
        {
            return Err(DENIED.into());
        }
        Ok(code)
    };
    let allowed = || Ok(daily::startup(None)? && unsafe { GetSystemMetrics(SM_SHUTTINGDOWN) } == 0);
    if recover_after_exit(input.lock(), exit_code, allowed)? {
        // The replacement checks startup again and reads current durable
        // intent. Do not carry a cached Connect command or profile here.
        drop(panel(&exe, RECOVER, Stdio::null())?);
    }
    Ok(())
}
