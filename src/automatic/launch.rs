// SPDX-License-Identifier: AGPL-3.0-only
//! Bind both local session channels to the worker admitted by SCM.
use super::{approval::{self, Pins}, divert::Installation, owner, service};
use crate::paths::wide;
use std::{
    ffi::{OsStr, OsString},
    fs::{File, OpenOptions},
    io,
    os::windows::{
        ffi::OsStringExt,
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    ptr::{null, null_mut},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING, INVALID_HANDLE_VALUE, WAIT_TIMEOUT},
    Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom},
    Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION, SYNCHRONIZE,
    },
    System::{
        Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId,
            GetNamedPipeServerProcessId, PIPE_NOWAIT, PIPE_REJECT_REMOTE_CLIENTS, PIPE_WAIT,
            SetNamedPipeHandleState,
        },
        Threading::{
            GetProcessId, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
            QueryFullProcessImageNameW, WaitForSingleObject,
        },
    },
};

const IMAGE: Option<&str> = option_env!("ROUTELEAP_PACKET_SHA256");
const SIGNER: Option<&str> = option_env!("ROUTELEAP_PACKET_SIGNER");
const DENIED: io::ErrorKind = io::ErrorKind::PermissionDenied;

pub(super) fn pins() -> io::Result<Pins> {
    Pins::parse(IMAGE, SIGNER)
}

pub(super) fn live_pin() -> io::Result<[u8; 32]> {
    if !cfg!(feature = "dev-live") {
        return Err(DENIED.into());
    }
    approval::digest(option_env!("ROUTELEAP_DEV_PACKET_SHA256"))
}

pub(super) fn prepare(live: bool, temporary: bool) -> io::Result<Installation> {
    owner::standard_panel().ok_or(DENIED)?;
    let install = if live {
        Installation::for_panel(true, temporary, &live_pin()?, None)?
    } else {
        let pins = pins()?;
        Installation::for_panel(false, temporary, &pins.image, Some(&pins.signer))?
    };
    Ok(install)
}

#[cfg(feature = "desktop")]
pub(super) fn repair_dns() -> io::Result<()> {
    owner::standard_panel().ok_or(DENIED)?;
    let _locks = Installation::for_recovery(Some(&live_pin()?))?;
    service::repair()
}

pub(super) fn name(id: u128, lane: &str) -> String {
    format!(r"\\.\pipe\RouteLeap.{id:032x}.{lane}")
}

fn server(path: &str) -> io::Result<File> {
    let acl = service::Security::private()?;
    let raw = unsafe {
        CreateNamedPipeW(
            wide(OsStr::new(path)).as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            4096,
            4096,
            0,
            acl.attributes(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_handle(raw) })
}

pub(super) fn accept(
    pipe: &File,
    child: &OwnedHandle,
    deadline: Instant,
    mode: u32,
) -> io::Result<()> {
    let raw = pipe.as_raw_handle();
    let handle = child.as_raw_handle();
    let pid = unsafe { GetProcessId(handle) };
    loop {
        if pid == 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { WaitForSingleObject(handle, 0) } != WAIT_TIMEOUT {
            let mut code = 0;
            if unsafe {
                windows_sys::Win32::System::Threading::GetExitCodeProcess(handle, &mut code)
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            return Err(io::Error::other(format!(
                "worker exited before pipe handshake: {code:#x}"
            )));
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "worker pipe handshake timed out",
            ));
        }
        if unsafe { ConnectNamedPipe(raw, null_mut()) } == 0 {
            let error = io::Error::last_os_error();
            match error.raw_os_error().map(|n| n as u32) {
                Some(ERROR_PIPE_CONNECTED) => break,
                Some(ERROR_PIPE_LISTENING) => std::thread::sleep(Duration::from_millis(10)),
                _ => return Err(error),
            }
        }
        // In nonblocking mode the first success can just mean listening.
    }
    let mut peer = 0;
    if unsafe { GetNamedPipeClientProcessId(raw, &mut peer) } == 0
        || peer != pid
        || unsafe { SetNamedPipeHandleState(raw, &mode, null(), null()) } == 0
    {
        return Err(DENIED.into());
    }
    Ok(())
}

pub(super) fn start(
    install: &Installation,
) -> io::Result<(OwnedHandle, File, File, u128)> {
    let mut random = [0u8; 16];
    if unsafe {
        BCryptGenRandom(
            null_mut(),
            random.as_mut_ptr(),
            16,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    } != 0
    {
        return Err(DENIED.into());
    }
    let id = u128::from_le_bytes(random);
    let commands = server(&name(id, "commands"))?;
    let replies = server(&name(id, "replies"))?;
    let process = service::connect(id)?;
    let mut path = [0u16; 1024];
    let mut len = path.len() as u32;
    if unsafe {
        QueryFullProcessImageNameW(process.as_raw_handle(), 0, path.as_mut_ptr(), &mut len)
    } == 0
        || !OsString::from_wide(&path[..len as usize]).eq_ignore_ascii_case(install.exe.as_os_str())
    {
        return Err(DENIED.into());
    }
    let deadline = Instant::now() + Duration::from_secs(4);
    accept(&commands, &process, deadline, PIPE_WAIT)?;
    accept(&replies, &process, deadline, PIPE_WAIT)?;
    Ok((process, commands, replies, id))
}

// Never let an unelevated server impersonate an elevated pipe client. The
// client opens only local names generated from the canonical numeric ID.
fn client(path: &str, read: bool) -> io::Result<(File, u32)> {
    let file = OpenOptions::new()
        .read(read)
        .write(!read)
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(path)?;
    let mut pid = 0;
    if unsafe { GetNamedPipeServerProcessId(file.as_raw_handle(), &mut pid) } == 0 || pid == 0 {
        return Err(DENIED.into());
    }
    Ok((file, pid))
}

pub(super) fn connect(id: u128, panel: &Path, expected: u32) -> io::Result<(OwnedHandle, File, File)> {
    let (commands, pid) = client(&name(id, "commands"), true)?;
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    let process = unsafe { OwnedHandle::from_raw_handle(raw) };
    let (replies, other) = client(&name(id, "replies"), false)?;
    let mut image = [0u16; 1024];
    let mut len = image.len() as u32;
    if pid != expected || other != pid
        || unsafe { QueryFullProcessImageNameW(raw, 0, image.as_mut_ptr(), &mut len) } == 0
        || !OsString::from_wide(&image[..len as usize]).eq_ignore_ascii_case(panel.as_os_str())
        || unsafe { WaitForSingleObject(raw, 0) } != WAIT_TIMEOUT
    {
        return Err(DENIED.into());
    }
    owner::bind_panel(raw).ok_or(DENIED)?;
    Ok((process, commands, replies))
}
