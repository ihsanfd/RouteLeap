// SPDX-License-Identifier: AGPL-3.0-only
//! Authenticated, bounded setup-to-panel commit handoff. No file is evidence.
#[cfg(routeleap_setup)]
use std::{
    ffi::OsStr,
    os::windows::io::{FromRawHandle, OwnedHandle},
};
use std::{
    fs::File,
    io::{self, Read, Write},
    os::windows::io::AsRawHandle,
    ptr::null_mut,
    time::{Duration, Instant},
};
#[cfg(not(routeleap_setup))]
use std::{fs::OpenOptions, os::windows::fs::OpenOptionsExt};
#[cfg(routeleap_setup)]
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
#[cfg(not(routeleap_setup))]
use windows_sys::Win32::Storage::FileSystem::SECURITY_IDENTIFICATION;
use windows_sys::Win32::System::{Pipes::*, Threading::GetCurrentProcessId};
#[cfg(routeleap_setup)]
use windows_sys::Win32::{
    Foundation::{ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING, LocalFree, WAIT_TIMEOUT},
    Security::{
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
        SECURITY_ATTRIBUTES,
    },
    Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX},
    System::Threading::{GetProcessId, WaitForSingleObject},
};

const TIMEOUT: Duration = Duration::from_secs(30);
const VERSION: &str = env!("CARGO_PKG_VERSION");
fn name(nonce: u128) -> String {
    format!(r"\\.\pipe\RouteLeap.FirstLaunch.{nonce:032x}")
}
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "First-launch identity or protocol mismatch",
    )
}
fn frame(nonce: u128) -> Vec<u8> {
    format!("{nonce:032x}:{VERSION}\n").into_bytes()
}
#[cfg(any(routeleap_setup, test))]
fn validate_frame(bytes: &[u8], nonce: u128) -> io::Result<()> {
    if bytes == frame(nonce) {
        Ok(())
    } else {
        Err(invalid())
    }
}

fn receive(pipe: &mut File, deadline: Instant, max: usize) -> io::Result<Vec<u8>> {
    let mut result = Vec::new();
    loop {
        let mut available = 0;
        if unsafe {
            PeekNamedPipe(
                pipe.as_raw_handle(),
                null_mut(),
                0,
                null_mut(),
                &mut available,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if available > 0 {
            if result.len() + available as usize > max {
                return Err(invalid());
            }
            let mut bytes = vec![0; available as usize];
            let n = pipe.read(&mut bytes)?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            result.extend_from_slice(&bytes[..n]);
            if result.last() == Some(&b'\n') {
                return Ok(result);
            }
        }
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

pub(crate) const WANTED: usize = 1;
pub(crate) const IDLE: usize = 2;

#[cfg(any(routeleap_setup, test))]
pub(crate) fn continue_panel(reply: usize, in_app: bool) -> bool {
    // Older panels return zero for the replacement command. Only a staged
    // in-app upgrade of a running, verified panel can use that legacy case.
    match reply {
        WANTED => true,
        IDLE => false,
        0 => in_app,
        _ => false,
    }
}

#[cfg(routeleap_setup)]
pub(crate) fn download_id() -> Option<u128> {
    if std::env::args_os().nth(1)? != "--setup-update" { return None; }
    crate::update_residue::download_id(&std::env::current_exe().ok()?)
}

// No path, profile or startup setting is passed between processes. A download
// ID only narrows the search; the account receipt and digest still authorize it.
#[derive(Debug, PartialEq, Eq)]
struct Commit {
    resume: bool,
    download: Option<u128>,
}

impl Commit {
    #[cfg(any(routeleap_setup, test))]
    fn encode(&self) -> String {
        let verb = if self.resume { "resume" } else { "commit" };
        match self.download {
            Some(id) => format!("{verb}:{id:032x}\n"),
            None => format!("{verb}\n"),
        }
    }

    #[cfg(any(not(routeleap_setup), test))]
    fn parse(bytes: &[u8]) -> io::Result<Self> {
        let line = std::str::from_utf8(bytes).ok().and_then(|s| s.strip_suffix('\n')).ok_or_else(invalid)?;
        let (verb, download) = match line.split_once(':') {
            None => (line, None),
            Some((verb, id)) if id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()) =>
                (verb, Some(u128::from_str_radix(id, 16).map_err(|_| invalid())?)),
            _ => return Err(invalid()),
        };
        let resume = match verb { "resume" => true, "commit" => false, _ => return Err(invalid()) };
        Ok(Self { resume, download })
    }
}

#[cfg(routeleap_setup)]
pub(crate) struct Server {
    pipe: File,
    nonce: u128,
    resume: bool,
}
#[cfg(routeleap_setup)]
impl Server {
    pub(crate) fn create(resume: bool) -> io::Result<Self> {
        use ring::rand::{SecureRandom, SystemRandom};
        let mut random = [0; 16];
        SystemRandom::new()
            .fill(&mut random)
            .map_err(|_| io::Error::other("Randomness unavailable"))?;
        let nonce = u128::from_le_bytes(random);
        if nonce == 0 {
            return Err(invalid());
        }
        let mut sd = null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                windows_sys::w!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)"),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let attrs = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let path = crate::paths::wide(OsStr::new(&name(nonce)));
        let raw = unsafe {
            CreateNamedPipeW(
                path.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                512,
                512,
                0,
                &attrs,
            )
        };
        unsafe {
            LocalFree(sd);
        }
        if raw == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            pipe: unsafe { File::from_raw_handle(raw) },
            nonce,
            resume,
        })
    }
    pub(crate) fn argument(&self) -> String {
        format!("--first-launch={:032x}:{}", self.nonce, unsafe {
            GetCurrentProcessId()
        })
    }
    pub(crate) fn accept(&mut self, child: &OwnedHandle) -> io::Result<()> {
        let deadline = Instant::now() + TIMEOUT;
        loop {
            if unsafe { WaitForSingleObject(child.as_raw_handle(), 0) } != WAIT_TIMEOUT {
                return Err(io::Error::other("Candidate exited before readiness"));
            }
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            if unsafe { ConnectNamedPipe(self.pipe.as_raw_handle(), null_mut()) } == 0 {
                match io::Error::last_os_error().raw_os_error().map(|v| v as u32) {
                    Some(ERROR_PIPE_CONNECTED) => break,
                    Some(ERROR_PIPE_LISTENING) => std::thread::sleep(Duration::from_millis(10)),
                    _ => return Err(io::Error::last_os_error()),
                }
            }
        }
        let mut pid = 0;
        if unsafe { GetNamedPipeClientProcessId(self.pipe.as_raw_handle(), &mut pid) } == 0
            || pid != unsafe { GetProcessId(child.as_raw_handle()) }
        {
            return Err(invalid());
        }
        validate_frame(&receive(&mut self.pipe, deadline, 256)?, self.nonce)
    }
    pub(crate) fn commit(&mut self) -> io::Result<()> {
        let commit = Commit { resume: self.resume, download: download_id() };
        self.pipe.write_all(commit.encode().as_bytes())?;
        validate_frame(
            &receive(&mut self.pipe, Instant::now() + Duration::from_secs(5), 256)?,
            self.nonce,
        )
    }
}

#[cfg(not(routeleap_setup))]
fn trusted_setup(pid: u32) -> io::Result<()> {
    use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    let current = unsafe { GetCurrentProcessId() };
    let (mut parent_session, mut current_session) = (0, 0);
    if unsafe { ProcessIdToSessionId(pid, &mut parent_session) } == 0
        || unsafe { ProcessIdToSessionId(current, &mut current_session) } == 0
        || parent_session == 0
        || parent_session != current_session
    {
        return Err(invalid());
    }
    // CreateProcessWithTokenW may use the Secondary Logon broker. Its parent
    // PID is not an authentication factor. The pipe server PID comes from the
    // kernel; Setup separately pins the client to its retained child handle.
    Ok(())
}

#[cfg(not(routeleap_setup))]
pub(crate) fn panel_ready() -> io::Result<bool> {
    let arg = std::env::args().nth(1).ok_or_else(invalid)?;
    let value = arg.strip_prefix("--first-launch=").ok_or_else(invalid)?;
    let (nonce, parent) = value.split_once(':').ok_or_else(invalid)?;
    if nonce.len() != 32 {
        return Err(invalid());
    }
    let nonce = u128::from_str_radix(nonce, 16).map_err(|_| invalid())?;
    let parent: u32 = parent.parse().map_err(|_| invalid())?;
    if nonce == 0 || parent <= 4 {
        return Err(invalid());
    }
    let deadline = Instant::now() + TIMEOUT;
    let mut pipe = loop {
        match OpenOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(name(nonce))
        {
            Ok(pipe) => break pipe,
            Err(e)
                if Instant::now() < deadline
                    && matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::WouldBlock
                    ) =>
            {
                std::thread::sleep(Duration::from_millis(10))
            }
            Err(e) => return Err(e),
        }
    };
    let mut server = 0;
    if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut server) } == 0
        || server != parent
    {
        return Err(invalid());
    }
    trusted_setup(server)?;
    routeleap::tunnel::profiles::readiness()?;
    routeleap::routing::readiness()?;
    routeleap::automatic::service_health()?;
    pipe.write_all(&frame(nonce))?;
    let commit = Commit::parse(&receive(&mut pipe, deadline, 40)?)?;
    if let Some(id) = commit.download {
        crate::update_residue::after_setup(server, id);
    }
    pipe.write_all(&frame(nonce))?;
    Ok(commit.resume)
}
