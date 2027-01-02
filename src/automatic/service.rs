// SPDX-License-Identifier: AGPL-3.0-only
//! SCM owns the only privileged entry point. A session reuses this image in a
//! disposable worker and guardian so no packet state, DLL or lease survives it.
use super::{WORKER_VERSION, owner, watchdog};
use crate::paths::{folder, wide};
use std::{
    ffi::{OsStr, OsString, c_void},
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::windows::{
        ffi::OsStringExt,
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
        process::CommandExt,
    },
    process::{Child, Command, Stdio},
    ptr::{null, null_mut},
    sync::OnceLock,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        DuplicateHandle, ERROR_ACCESS_DENIED, ERROR_INVALID_DATA, ERROR_NO_DATA, ERROR_PIPE_BUSY,
        ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING, ERROR_REVISION_MISMATCH,
        ERROR_PROCESS_ABORTED, ERROR_SERVICE_NEVER_STARTED, ERROR_SERVICE_NOT_ACTIVE, HANDLE,
        INVALID_HANDLE_VALUE, LocalFree, WAIT_TIMEOUT,
    },
    Security::{
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
        SECURITY_ATTRIBUTES,
    },
    Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION, SYNCHRONIZE,
    },
    System::{
        LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories},
        Pipes::*,
        Services::*,
        Threading::*,
    },
    UI::Shell::FOLDERID_ProgramFiles,
};

const NAME: *const u16 = windows_sys::w!("RouteLeapService");
const PIPE: &str = r"\\.\pipe\RouteLeap.Service";
const DENIED: io::ErrorKind = io::ErrorKind::PermissionDenied;
const HEADER: usize = 24;
const REPLY: usize = 16;
const PROTOCOL_VERSION: u32 = WORKER_VERSION;
const RESUME: *const u16 = windows_sys::w!(r"Global\RouteLeap.Packet.Resume");
const MAX_WAIT: Duration = Duration::from_secs(17);

pub(super) struct Security(SECURITY_ATTRIBUTES);
impl Security {
    fn from(sddl: *const u16) -> io::Result<Self> {
        let mut attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            ..Default::default()
        };
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl,
                SDDL_REVISION_1,
                &mut attributes.lpSecurityDescriptor,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(attributes))
    }
    pub(super) fn private() -> io::Result<Self> {
        Self::from(windows_sys::w!(
            "D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)"
        ))
    }
    #[cfg(feature = "dev-live")]
    pub(super) fn marker() -> io::Result<Self> {
        Self::from(windows_sys::w!(
            "D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x100000;;;IU)"
        ))
    }
    pub(super) fn attributes(&self) -> *const SECURITY_ATTRIBUTES {
        &self.0
    }
}
impl Drop for Security {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0.lpSecurityDescriptor);
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Request {
    Connect(u128),
    Repair,
    Health,
}
impl Request {
    fn encode(self) -> [u8; HEADER] {
        let mut bytes = [0; HEADER];
        bytes[..4].copy_from_slice(&PROTOCOL_VERSION.to_le_bytes());
        match self {
            Self::Connect(id) => {
                bytes[4] = 1;
                bytes[8..].copy_from_slice(&id.to_le_bytes());
            }
            Self::Repair => bytes[4] = 2,
            Self::Health => bytes[4] = 3,
        }
        bytes
    }
    fn decode(bytes: &[u8]) -> Result<Self, u32> {
        if bytes.len() != HEADER || bytes[5..8] != [0; 3] {
            return Err(ERROR_INVALID_DATA);
        }
        if bytes[..4] != PROTOCOL_VERSION.to_le_bytes() {
            return Err(ERROR_REVISION_MISMATCH);
        }
        match (
            bytes[4],
            u128::from_le_bytes(bytes[8..].try_into().unwrap()),
        ) {
            (1, id) if id != 0 => Ok(Self::Connect(id)),
            (2, 0) => Ok(Self::Repair),
            (3, 0) => Ok(Self::Health),
            _ => Err(ERROR_INVALID_DATA),
        }
    }
}

pub(super) fn restrict_loader() -> io::Result<()> {
    if unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

struct Service(SC_HANDLE);
impl Drop for Service {
    fn drop(&mut self) {
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}
fn ready_pid(start: u32, status: &SERVICE_STATUS_PROCESS) -> io::Result<u32> {
    // An auto-start service may not have run yet at login, or SCM may have
    // queued a restart after losing the process. Never start it from here.
    if start != SERVICE_DISABLED {
        match status.dwCurrentState {
            SERVICE_RUNNING if status.dwProcessId != 0 => return Ok(status.dwProcessId),
            SERVICE_START_PENDING => return Err(io::ErrorKind::WouldBlock.into()),
            SERVICE_STOPPED
                if start == SERVICE_AUTO_START
                    && matches!(
                        status.dwWin32ExitCode,
                        ERROR_SERVICE_NEVER_STARTED | ERROR_PROCESS_ABORTED
                    ) =>
            {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            _ => {}
        }
    }
    Err(io::Error::from_raw_os_error(ERROR_SERVICE_NOT_ACTIVE as i32))
}

pub(super) fn service_pid() -> io::Result<u32> {
    unsafe {
        let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return Err(io::Error::last_os_error());
        }
        let manager = Service(scm);
        let raw = OpenServiceW(manager.0, NAME, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let service = Service(raw);
        let mut config = [0u64; 1024]; // QueryServiceConfigW's aligned 8 KiB maximum.
        let raw = config.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
        let mut size = 0;
        let mut status = SERVICE_STATUS_PROCESS::default();
        if QueryServiceConfigW(service.0, raw, size_of_val(&config) as u32, &mut size) == 0
            || QueryServiceStatusEx(
                service.0,
                SC_STATUS_PROCESS_INFO,
                (&raw mut status).cast(),
                size_of_val(&status) as u32,
                &mut size,
            ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        ready_pid((*raw).dwStartType, &status)
    }
}

// A single fixed-length message; no path, shell arguments or credentials.
fn request(command: Request) -> io::Result<usize> {
    let pid = service_pid()?;
    let mut pipe = OpenOptions::new()
        .access_mode(0x0012_019b)
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(PIPE)
        .map_err(|err| {
            if err.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) {
                io::Error::from(io::ErrorKind::AlreadyExists)
            } else {
                err
            }
        })?;
    let mut server = 0;
    if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut server) } == 0
        || server != pid
    {
        return Err(DENIED.into());
    }
    pipe.write_all(&command.encode())?;
    let mut reply = [0u8; REPLY];
    let deadline = Instant::now() + MAX_WAIT;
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
        if available == REPLY as u32 {
            break;
        }
        if available != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    pipe.read_exact(&mut reply)?;
    pipe.write_all(&[1])?;
    if reply[..4] != PROTOCOL_VERSION.to_le_bytes() {
        return Err(io::Error::from_raw_os_error(ERROR_REVISION_MISMATCH as i32));
    }
    let error = i32::from_le_bytes(reply[4..8].try_into().unwrap());
    if error != 0 {
        return Err(io::Error::from_raw_os_error(error));
    }
    let handle = u64::from_le_bytes(reply[8..].try_into().unwrap()) as usize;
    if matches!(command, Request::Connect(_)) != (handle != 0) || handle == usize::MAX {
        return Err(DENIED.into());
    }
    Ok(handle)
}

pub(super) fn connect(id: u128) -> io::Result<OwnedHandle> {
    // The authenticated SCM server duplicated a wait/query-only handle into
    // this process; never grant the panel termination or token access.
    let handle = request(Request::Connect(id))?;
    Ok(unsafe { OwnedHandle::from_raw_handle(handle as HANDLE) })
}
#[cfg(feature = "desktop")]
pub(super) fn repair() -> io::Result<()> {
    request(Request::Repair).map(drop)
}

#[cfg(feature = "desktop")]
pub(super) fn health() -> io::Result<()> {
    request(Request::Health).map(drop)
}

struct Events {
    stop: OwnedHandle,
    resume: OwnedHandle,
}
static EVENTS: OnceLock<Events> = OnceLock::new();
fn event(manual: bool) -> io::Result<OwnedHandle> {
    let raw = unsafe { CreateEventW(null(), manual.into(), 0, null()) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}
unsafe extern "system" fn control(code: u32, kind: u32, _: *mut c_void, _: *mut c_void) -> u32 {
    let Some(events) = EVENTS.get() else { return 1 };
    let target = match code {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_PRESHUTDOWN | SERVICE_CONTROL_SHUTDOWN => {
            &events.stop
        }
        SERVICE_CONTROL_POWEREVENT if matches!(kind, 7 | 18) => &events.resume,
        SERVICE_CONTROL_POWEREVENT | SERVICE_CONTROL_INTERROGATE => return 0,
        _ => return 120,
    };
    unsafe {
        SetEvent(target.as_raw_handle());
    }
    0
}
fn status(handle: SERVICE_STATUS_HANDLE, state: u32, error: u32) -> io::Result<()> {
    let pending = matches!(state, SERVICE_START_PENDING | SERVICE_STOP_PENDING);
    let value = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP
                | SERVICE_ACCEPT_PRESHUTDOWN
                | SERVICE_ACCEPT_SHUTDOWN
                | SERVICE_ACCEPT_POWEREVENT
        } else {
            0
        },
        dwWin32ExitCode: error,
        dwCheckPoint: u32::from(pending),
        dwWaitHint: if pending { 45000 } else { 0 },
        ..Default::default()
    };
    if unsafe { SetServiceStatus(handle, &value) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
unsafe extern "system" fn main(_: u32, _: *mut *mut u16) {
    let handle = unsafe { RegisterServiceCtrlHandlerExW(NAME, Some(control), null()) };
    if handle.is_null() {
        return;
    }
    let result = run(handle);
    let error = result
        .err()
        .map_or(0, |e| e.raw_os_error().unwrap_or(31) as u32);
    let _ = status(handle, SERVICE_STOPPED, error);
}
pub(super) fn dispatch() -> io::Result<()> {
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: NAME.cast_mut(),
            lpServiceProc: Some(main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(super) fn cleanup() -> io::Result<()> {
    #[cfg(feature = "dev-live")]
    {
        let _guard = super::exclusive()?;
        super::nrpt::repair()?;
    }
    Ok(())
}

#[cfg(feature = "desktop")]
pub(super) fn verify_removal(install_dir: &std::path::Path) -> io::Result<bool> {
    // Keep admission excluded through both DNS repair and driver inspection.
    let _guard = super::exclusive().map_err(|error| {
        io::Error::new(error.kind(), format!("Packet worker is active or cannot be excluded: {error}"))
    })?;
    #[cfg(feature = "dev-live")]
    super::nrpt::repair().map_err(|error| {
        io::Error::new(error.kind(), format!("DNS rollback could not be verified: {error}"))
    })?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match super::driver_evidence::removal(install_dir) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(100));
            }
            result => return super::driver_evidence::removal_result(result),
        }
    }
}
fn gate() -> io::Result<File> {
    // FILE_CREATE_PIPE_INSTANCE (0x4) is intentionally absent for IU.
    let acl = Security::from(windows_sys::w!(
        "D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;IU)"
    ))?;
    let raw = unsafe {
        CreateNamedPipeW(
            wide(OsStr::new(PIPE)).as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            REPLY as u32,
            HEADER as u32,
            0,
            acl.attributes(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_handle(raw) })
}
fn client(pipe: HANDLE) -> io::Result<OwnedHandle> {
    let (mut pid, mut session) = (0, 0);
    if unsafe { GetNamedPipeClientProcessId(pipe, &mut pid) } == 0
        || pid <= 4
        || unsafe { GetNamedPipeClientSessionId(pipe, &mut session) } == 0
        || session == 0
    {
        return Err(DENIED.into());
    }
    let raw = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_DUP_HANDLE | SYNCHRONIZE,
            0,
            pid,
        )
    };
    if raw.is_null() {
        return Err(DENIED.into());
    }
    let process = unsafe { OwnedHandle::from_raw_handle(raw) };
    let expected = folder(&FOLDERID_ProgramFiles)?
        .join("RouteLeap")
        .join("RouteLeap.exe");
    let mut path = [0u16; 1024];
    let mut len = path.len() as u32;
    if unsafe { QueryFullProcessImageNameW(raw, 0, path.as_mut_ptr(), &mut len) } == 0
        || !OsString::from_wide(&path[..len as usize]).eq_ignore_ascii_case(expected.as_os_str())
        || owner::interactive_session(raw) != Some(session)
        || unsafe { WaitForSingleObject(raw, 0) } != WAIT_TIMEOUT
    {
        return Err(DENIED.into());
    }
    Ok(process)
}

#[cfg(feature = "desktop")]
const POLICY_ID: &str = "ROUTELEAP_POLICY_ID";

#[cfg(feature = "desktop")]
fn session_event(id: u128, dirty: bool, create: bool) -> io::Result<OwnedHandle> {
    let kind = if dirty { "Dirty" } else { "Heartbeat" };
    let name = wide(OsStr::new(&format!(
        r"Global\RouteLeap.Packet.{kind}.{id:032x}"
    )));
    if create {
        let security = Security::private()?;
        unsafe {
            windows_sys::Win32::Foundation::SetLastError(0);
            let raw = CreateEventW(security.attributes(), dirty.into(), 0, name.as_ptr());
            let error = io::Error::last_os_error();
            if raw.is_null() {
                return Err(error);
            }
            let event = OwnedHandle::from_raw_handle(raw);
            if error.raw_os_error() == Some(183) {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            Ok(event)
        }
    } else {
        let raw = unsafe { OpenEventW(EVENT_MODIFY_STATE | SYNCHRONIZE, 0, name.as_ptr()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
    }
}

// A private auto-reset event carries no timestamp. The previous poll is
// the earliest possible time of a new pulse. Charging it to the current
// poll would grant a stalled service another lease after a long pause.
#[cfg(feature = "desktop")]
struct ServiceLease {
    observed: u64,
    end: u64,
}

#[cfg(feature = "desktop")]
impl ServiceLease {
    fn new(now: u64) -> Self {
        Self {
            observed: now,
            end: now.saturating_add(super::safety::LEASE),
        }
    }

    fn poll(&mut self, now: u64, wake: u32) -> bool {
        if now >= self.end || !matches!(wake, 3 | WAIT_TIMEOUT) {
            self.end = 0;
            return false;
        }
        if wake == 3 {
            self.end = self.observed.saturating_add(super::safety::LEASE);
        }
        self.observed = now;
        true
    }
}

#[cfg(feature = "desktop")]
pub(super) struct Guardian {
    id: u128,
    process: OwnedHandle,
    panel: OwnedHandle,
    heartbeat: OwnedHandle,
    dirty: OwnedHandle,
    lease: ServiceLease,
}

#[cfg(feature = "desktop")]
impl Guardian {
    pub(super) fn bind(now: u64) -> io::Result<Self> {
        let binding = std::env::var(POLICY_ID).map_err(|_| DENIED)?;
        let mut fields = binding.splitn(4, ':');
        let mut next = || fields.next().ok_or(DENIED);
        let pid = next()?.parse().map_err(|_| DENIED)?;
        let panel_pid = next()?.parse().map_err(|_| DENIED)?;
        let created = next()?.parse::<u64>().map_err(|_| DENIED)?;
        let id = next()?.parse().map_err(|_| DENIED)?;
        let (process, panel) = Self::owners(pid, panel_pid, created)?;
        Ok(Self {
            id,
            process,
            panel,
            heartbeat: session_event(id, false, false)?,
            dirty: session_event(id, true, false)?,
            lease: ServiceLease::new(now),
        })
    }

    fn owners(pid: u32, panel_pid: u32, created: u64) -> io::Result<(OwnedHandle, OwnedHandle)> {
        let raw = unsafe { OpenProcess(SYNCHRONIZE, 0, pid) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        // Bind the process before opening the service-only nonce events:
        // a reused PID cannot keep this session alive after an SCM restart.
        let process = unsafe { OwnedHandle::from_raw_handle(raw) };
        // Observe the authenticated panel directly, even if SCM is hung and
        // the worker still has a queued ARM or heartbeat from the old panel.
        let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, panel_pid) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let panel = unsafe { OwnedHandle::from_raw_handle(raw) };
        if owner::creation(raw) != Some(created) {
            return Err(DENIED.into());
        }
        Ok((process, panel))
    }

    pub(super) fn alive(&mut self, now: u64, stop: &OwnedHandle) -> bool {
        // Death and cancellation take precedence over a simultaneous pulse.
        let handles = [
            self.process.as_raw_handle(),
            self.panel.as_raw_handle(),
            stop.as_raw_handle(),
            self.heartbeat.as_raw_handle(),
        ];
        let wake = unsafe { WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, 0) };
        if self.lease.poll(now, wake) {
            return true;
        }
        unsafe { SetEvent(stop.as_raw_handle()) };
        false
    }

    pub(super) fn begin(&mut self, now: u64, stop: &OwnedHandle) -> io::Result<u128> {
        if !self.alive(now, stop) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if unsafe { SetEvent(self.dirty.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(self.id)
    }

    pub(super) fn released(&self) -> io::Result<()> {
        if unsafe { ResetEvent(self.dirty.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[derive(Default)]
struct Recovery {
    failure: std::cell::Cell<Option<u32>>,
}

impl Recovery {
    fn accepting(&self) -> bool {
        self.failure.get().is_none()
    }

    fn repair(&self, operation: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        let result = operation();
        self.failure.set(
            result
                .as_ref()
                .err()
                .map(|e| e.raw_os_error().unwrap_or(31) as u32),
        );
        result
    }

    #[cfg(feature = "desktop")]
    fn finish(
        &self,
        drained: io::Result<()>,
        dirty: bool,
        operation: impl FnOnce() -> io::Result<()>,
    ) {
        if dirty || drained.is_err() {
            // Exactly one service takeover, only after the old owner exited.
            // Failed readback blocks Connect until a verified local repair.
            let _ = self.repair(|| drained.and_then(|()| operation()));
        }
    }
}

// Create both outcomes exclusively before START. Neither a crashed guardian
// nor a later owner of the same names can complete this pair of handles.
#[cfg(feature = "desktop")]
struct Release {
    effective: OwnedHandle,
    confirmed: OwnedHandle,
    failed: OwnedHandle,
}

#[cfg(feature = "desktop")]
impl Release {
    fn finish(
        &self,
        gate: &Recovery,
        drained: io::Result<()>,
        dirty: bool,
        repair: impl FnOnce() -> io::Result<()>,
    ) {
        if !dirty && drained.is_ok() {
            // No takeover. A clean guardian signals its own acknowledgement.
            return;
        }
        // A killed guardian could have published between the first reset
        // and job termination. Its marker can still be held by the panel.
        let revoked = unsafe { ResetEvent(self.effective.as_raw_handle()) } != 0;
        gate.finish(drained, dirty, repair);
        if !revoked {
            gate.failure.set(Some(ERROR_INVALID_DATA));
        }
        let outcome = if gate.accepting() {
            &self.confirmed
        } else {
            &self.failed
        };
        if unsafe { SetEvent(outcome.as_raw_handle()) } == 0 {
            gate.failure.set(Some(
                io::Error::last_os_error().raw_os_error().unwrap_or(31) as u32,
            ));
        }
    }
}

#[cfg(feature = "desktop")]
struct Custody<'a> {
    id: u128,
    heartbeat: OwnedHandle,
    dirty: OwnedHandle,
    job: OwnedHandle,
    release: Release,
    recovery: &'a Recovery,
}

#[cfg(feature = "desktop")]
impl<'a> Custody<'a> {
    fn new(recovery: &'a Recovery) -> io::Result<Self> {
        let id = super::nrpt::nonce()?;
        // Unlike the guardian's inner job, this job must survive a service
        // crash without killing the guardian before it removes the rule.
        let raw =
            unsafe { windows_sys::Win32::System::JobObjects::CreateJobObjectW(null(), null()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let job = unsafe { OwnedHandle::from_raw_handle(raw) };
        Ok(Self {
            id,
            heartbeat: session_event(id, false, true)?,
            dirty: session_event(id, true, true)?,
            job,
            release: Release {
                effective: watchdog::marker(watchdog::NRPT_EFFECTIVE)?,
                confirmed: watchdog::marker(watchdog::NRPT_ACTIVE)?,
                failed: watchdog::marker(watchdog::NRPT_FAILED)?,
            },
            recovery,
        })
    }

    fn finish(&self, started: Instant) {
        // The guardian and policy child inherit this session-only job.
        // Never race either, even if the worker exited before the rollback.
        let job = self.job.as_raw_handle();
        // Reserve five seconds for forced drain. Takeover can use only
        // the remainder of the panel budget, including child cancellation.
        let deadline = started + super::safety::RELEASE_LIMIT - Duration::from_secs(1);
        let end = started + Duration::from_secs(23);
        let drained = watchdog::wait_job(job, end).or_else(|error| {
            if error.kind() == io::ErrorKind::TimedOut {
                watchdog::stop_job(job)
            } else {
                Err(error)
            }
        });
        let dirty = unsafe { WaitForSingleObject(self.dirty.as_raw_handle(), 0) } != WAIT_TIMEOUT;
        self.release.finish(self.recovery, drained, dirty, || {
            let _guard = super::exclusive()?;
            // NrptActive may still be open in the waiting panel. The empty
            // job proves only this nonce's owner and helpers have exited.
            super::nrpt::repair_session(self.id, deadline)
        });
    }
}

struct Session<'a> {
    worker: Child,
    panel: OwnedHandle,
    stop: OwnedHandle,
    #[cfg(feature = "desktop")]
    custody: Custody<'a>,
    #[cfg(not(feature = "desktop"))]
    _recovery: &'a Recovery,
}
impl<'a> Session<'a> {
    fn start(id: u128, panel: OwnedHandle, recovery: &'a Recovery) -> io::Result<Self> {
        let pid = unsafe { GetProcessId(panel.as_raw_handle()) };
        let raw = unsafe { OpenEventW(EVENT_MODIFY_STATE | SYNCHRONIZE, 0, watchdog::STOP_EVENT) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let stop = unsafe { OwnedHandle::from_raw_handle(raw) };
        let exe = std::env::current_exe()?;
        let mut command = Command::new(&exe);
        #[cfg(feature = "desktop")]
        let custody = Custody::new(recovery)?;
        #[cfg(feature = "desktop")]
        command.env(
            POLICY_ID,
            format!(
                "{}:{pid}:{}:{}",
                std::process::id(),
                owner::creation(panel.as_raw_handle()).ok_or(DENIED)?,
                custody.id
            ),
        );
        let worker = command
            .arg("session")
            .arg(format!("{id:032x}"))
            .arg(pid.to_string())
            .current_dir(exe.parent().ok_or(DENIED)?)
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        #[cfg(feature = "desktop")]
        if unsafe {
            windows_sys::Win32::System::JobObjects::AssignProcessToJobObject(
                custody.job.as_raw_handle(),
                worker.as_raw_handle(),
            )
        } == 0
        {
            // The panel cannot send START before it receives the wait handle.
            let error = io::Error::last_os_error();
            let mut worker = worker;
            let _ = worker.kill();
            return Err(error);
        }
        Ok(Self {
            worker,
            panel,
            stop,
            #[cfg(feature = "desktop")]
            custody,
            #[cfg(not(feature = "desktop"))]
            _recovery: recovery,
        })
    }
    fn wait_handle(&self) -> io::Result<usize> {
        let mut remote = null_mut();
        if unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                self.worker.as_raw_handle(),
                self.panel.as_raw_handle(),
                &mut remote,
                PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
                0,
                0,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(remote as usize)
    }
    fn service_stopping(&self, events: &Events) -> bool {
        let handles = [
            events.stop.as_raw_handle(),
            self.panel.as_raw_handle(),
            self.worker.as_raw_handle(),
            events.resume.as_raw_handle(),
            // A worker can stall before it has spawned the guardian. A
            // panel cancellation must still reach the bounded job drain.
            self.stop.as_raw_handle(),
        ];
        loop {
            #[cfg(feature = "desktop")]
            if unsafe { SetEvent(self.custody.heartbeat.as_raw_handle()) } == 0 {
                return false;
            }
            let wait = if cfg!(feature = "desktop") {
                1000
            } else {
                INFINITE
            };
            let wake =
                unsafe { WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, wait) };
            if wake == WAIT_TIMEOUT {
                continue;
            }
            if wake != 3 {
                return wake == 0;
            }
            let resume = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, RESUME) };
            if !resume.is_null() {
                unsafe {
                    SetEvent(resume);
                    drop(OwnedHandle::from_raw_handle(resume));
                }
            }
        }
    }
}
impl Drop for Session<'_> {
    fn drop(&mut self) {
        #[cfg(feature = "desktop")]
        let started = Instant::now();
        #[cfg(feature = "desktop")]
        let _ = watchdog::revoke(&self.stop, &self.custody.release.effective);
        #[cfg(not(feature = "desktop"))]
        unsafe {
            SetEvent(self.stop.as_raw_handle());
        }
        if unsafe { WaitForSingleObject(self.worker.as_raw_handle(), 5500) } == WAIT_TIMEOUT {
            let _ = self.worker.kill();
        }
        #[cfg(feature = "desktop")]
        self.custody.finish(started);
        // Non-desktop trials have no automatic service custody.
        #[cfg(not(feature = "desktop"))]
        let until = Instant::now() + MAX_WAIT;
        #[cfg(not(feature = "desktop"))]
        while Instant::now() < until {
            let marker = unsafe {
                OpenEventW(
                    SYNCHRONIZE,
                    0,
                    windows_sys::w!(r"Global\RouteLeap.Packet.NrptActive"),
                )
            };
            if marker.is_null() {
                break;
            }
            unsafe {
                drop(OwnedHandle::from_raw_handle(marker));
            }
            std::thread::sleep(Duration::from_millis(40));
        }
    }
}

#[cfg(feature = "desktop")]
pub(super) fn resume_event() -> io::Result<OwnedHandle> {
    let acl = Security::private()?;
    unsafe {
        windows_sys::Win32::Foundation::SetLastError(0);
    }
    let raw = unsafe { CreateEventW(acl.attributes(), 0, 0, RESUME) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    let event = unsafe { OwnedHandle::from_raw_handle(raw) };
    if io::Error::last_os_error().raw_os_error() == Some(183) {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    Ok(event)
}

fn receive(pipe: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    let end = Instant::now() + Duration::from_secs(1);
    loop {
        // PIPE_NOWAIT may report an empty read before the peer has sent its
        // acknowledgement. Do not disconnect and discard a queued reply.
        let mut available = 0;
        if unsafe {
            PeekNamedPipe(pipe.as_raw_handle(), null_mut(), 0, null_mut(), &mut available, null_mut())
        } == 0 {
            return Err(io::Error::last_os_error());
        }
        if available != 0 {
            return pipe.read(buf);
        }
        if Instant::now() >= end {
            return Err(io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}
fn admit<'a>(pipe: &mut File, events: &Events, recovery: &'a Recovery) -> Option<Session<'a>> {
    let mut request = [0; HEADER + 1];
    let mut session = None;
    let answer = (|| -> Result<usize, u32> {
        let n = receive(pipe, &mut request).map_err(|_| ERROR_INVALID_DATA)?;
        let command = Request::decode(&request[..n])?;
        let panel = client(pipe.as_raw_handle()).map_err(|_| ERROR_ACCESS_DENIED)?;
        if unsafe { WaitForSingleObject(events.stop.as_raw_handle(), 0) } != WAIT_TIMEOUT {
            return Err(ERROR_SERVICE_NOT_ACTIVE);
        }
        let error = |e: io::Error| e.raw_os_error().unwrap_or(31) as u32;
        match command {
            Request::Health => recovery.failure.get().map_or(Ok(0), Err),
            Request::Repair => recovery.repair(cleanup).map(|_| 0).map_err(error),
            Request::Connect(id) => {
                if !recovery.accepting() {
                    return Err(recovery.failure.get().unwrap_or(31));
                }
                let active = Session::start(id, panel, recovery).map_err(error)?;
                let handle = active.wait_handle().map_err(error)?;
                session = Some(active);
                Ok(handle)
            }
        }
    })();
    let mut reply = [0; REPLY];
    reply[..4].copy_from_slice(&PROTOCOL_VERSION.to_le_bytes());
    match answer {
        Err(code) => reply[4..8].copy_from_slice(&code.to_le_bytes()),
        Ok(handle) => reply[8..].copy_from_slice(&(handle as u64).to_le_bytes()),
    }
    let mut ack = [0];
    if pipe.write(&reply).ok() != Some(REPLY)
        || receive(pipe, &mut ack).ok() != Some(1)
        || ack != [1]
    {
        return None;
    }
    session
}
fn run(status_handle: SERVICE_STATUS_HANDLE) -> io::Result<()> {
    status(status_handle, SERVICE_START_PENDING, 0)?;
    EVENTS
        .set(Events {
            stop: event(true)?,
            resume: event(false)?,
        })
        .map_err(|_| DENIED)?;
    let events = EVENTS.get().ok_or(DENIED)?;
    let mut pipe = gate()?;
    let recovery = Recovery::default();
    // After an SCM crash the previous guardian may still be unwinding.
    // Wait only for exclusion; never repeat an attempted policy mutation.
    let end = Instant::now() + Duration::from_secs(28);
    loop {
        match cleanup() {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && Instant::now() < end => {
                std::thread::sleep(Duration::from_millis(100));
            }
            result => break result?,
        }
    }
    status(status_handle, SERVICE_RUNNING, 0)?;
    let raw = pipe.as_raw_handle();
    while unsafe { WaitForSingleObject(events.stop.as_raw_handle(), 0) } == WAIT_TIMEOUT {
        if unsafe { ConnectNamedPipe(raw, null_mut()) } == 0 {
            match io::Error::last_os_error().raw_os_error().map(|x| x as u32) {
                Some(ERROR_PIPE_CONNECTED) => {
                    if let Some(session) = admit(&mut pipe, events, &recovery)
                        && session.service_stopping(events)
                    {
                        // Publish the operator's intent before Drop signals
                        // the same drain event used by the guardian on faults.
                        status(status_handle, SERVICE_STOP_PENDING, 0)?;
                        drop(session);
                        return match recovery.failure.get() {
                            Some(code) => Err(io::Error::from_raw_os_error(code as i32)),
                            None => Ok(()),
                        };
                    }
                }
                Some(ERROR_PIPE_LISTENING) => {
                    unsafe {
                        WaitForSingleObject(events.stop.as_raw_handle(), 100);
                    }
                    continue;
                }
                Some(ERROR_NO_DATA) => (),
                _ => return Err(io::Error::last_os_error()),
            }
            unsafe {
                DisconnectNamedPipe(raw);
            }
        }
    }
    status(status_handle, SERVICE_STOP_PENDING, 0)?;
    cleanup()
}
