// SPDX-License-Identifier: AGPL-3.0-only
//! Elevated setup only. Keep the same SCM object open across an upgrade. Never
//! target a service by display name, enumerate drivers, or terminate processes.
use crate::paths::{invalid, wide};
use std::{
    ffi::{OsStr, OsString},
    io,
    os::windows::{
        ffi::OsStringExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    time::{Duration, Instant},
};
use windows_sys::{
    Win32::{
        Foundation::{
            ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST,
            ERROR_SERVICE_MARKED_FOR_DELETE, ERROR_SERVICE_NOT_ACTIVE, LocalFree, WAIT_OBJECT_0,
            WAIT_TIMEOUT,
        },
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            },
            DACL_SECURITY_INFORMATION, SECURITY_ATTRIBUTES,
        },
        Storage::FileSystem::{CreateDirectoryW, SYNCHRONIZE},
        System::{
            Services::*,
            Threading::{
                OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
                WaitForSingleObject,
            },
        },
        UI::WindowsAndMessaging::{
            FindWindowExW, GetWindowThreadProcessId, PostMessageW, SendMessageTimeoutW,
            SMTO_ABORTIFHUNG, SMTO_BLOCK, SMTO_ERRORONEXIT, WM_COMMAND,
        },
    },
    core::w,
};

const NAME: *const u16 = w!("RouteLeapService");
const TIMEOUT: Duration = Duration::from_secs(45);

// SCM repeats the final entry indefinitely. End in NONE, not RESTART.
// Only process loss counts: keep the non-crash failure flag off so a
// reported SERVICE_STOPPED (even a failed cooperative drain) stays stopped.
const RESET_SECONDS: u32 = 3600;
const CRASH_ACTIONS: [SC_ACTION; 3] = [
    SC_ACTION { Type: SC_ACTION_RESTART, Delay: 5_000 },
    SC_ACTION { Type: SC_ACTION_RESTART, Delay: 30_000 },
    SC_ACTION { Type: SC_ACTION_NONE, Delay: 0 },
];

fn managed_policy(reset: u32, actions: &[SC_ACTION], non_crash: bool) -> io::Result<bool> {
    if !non_crash {
        if actions.is_empty() {
            return Ok(false);
        }
        if reset == RESET_SECONDS
            && actions.len() == CRASH_ACTIONS.len()
            && actions.iter().zip(CRASH_ACTIONS).all(|(a, b)| {
                a.Type == b.Type && a.Delay == b.Delay
            })
        {
            return Ok(true);
        }
    }
    Err(invalid("Özel hizmet kurtarma ilkesi korunuyor / Custom service recovery policy preserved"))
}

fn check(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

struct Security(SECURITY_ATTRIBUTES);
impl Security {
    fn new(sddl: *const u16) -> io::Result<Self> {
        let mut attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            ..Default::default()
        };
        check(unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl,
                SDDL_REVISION_1,
                &mut attributes.lpSecurityDescriptor,
                null_mut(),
            )
        })?;
        Ok(Self(attributes))
    }
}
impl Drop for Security {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0.lpSecurityDescriptor);
        }
    }
}

pub(in super::super) fn create_stage(path: &Path) -> io::Result<()> {
    // Apply before the first file exists. The protected inheritable ACL travels
    // with the directory on the same-volume rename into the service image path.
    let security = Security::new(w!(
        "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)"
    ))?;
    check(unsafe { CreateDirectoryW(wide(path.as_os_str()).as_ptr(), &security.0) })
}

fn process(pid: u32, expected: &Path) -> io::Result<OwnedHandle> {
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut path = [0u16; 1024];
    let mut len = path.len() as u32;
    check(unsafe { QueryFullProcessImageNameW(raw, 0, path.as_mut_ptr(), &mut len) })?;
    if !OsString::from_wide(&path[..len as usize]).eq_ignore_ascii_case(expected.as_os_str()) {
        return Err(invalid(
            "Çalışan uygulama yolu RouteLeap kurulumuyla eşleşmiyor",
        ));
    }
    Ok(handle)
}

fn wait_exit(handle: OwnedHandle) -> io::Result<()> {
    match unsafe { WaitForSingleObject(handle.as_raw_handle(), TIMEOUT.as_millis() as u32) } {
        WAIT_OBJECT_0 => Ok(()),
        WAIT_TIMEOUT => Err(io::ErrorKind::TimedOut.into()),
        _ => Err(io::Error::last_os_error()),
    }
}

pub(in super::super) fn close_panel(dir: &Path, replacing: bool) -> io::Result<bool> {
    let expected = dir.join("RouteLeap.exe");
    let mut window = null_mut();
    loop {
        window = unsafe { FindWindowExW(null_mut(), window, w!("RouteLeapDailyWindow"), null()) };
        if window.is_null() {
            return Ok(false);
        }
        let mut pid = 0;
        let thread = unsafe { GetWindowThreadProcessId(window, &mut pid) };
        if thread == 0 || pid == 0 {
            continue;
        }
        // A portable copy may use the same class. Ignore it, and hold the
        // verified process while rechecking the window and waiting for exit.
        let panel = match process(pid, &expected) {
            Err(e) if e.kind() == io::ErrorKind::InvalidData => continue,
            result => result?,
        };
        super::super::verify_panel_user(&panel)?;
        let mut current = 0;
        if unsafe { GetWindowThreadProcessId(window, &mut current) } != thread || current != pid {
            return Err(invalid("RouteLeap penceresi değişti"));
        }
        // WM_CLOSE minimizes. A replacement must drain like Quit but keep
        // the user's connection intent. Uninstall is an explicit stop.
        let resume = if replacing {
            // Capture the decision while the verified old instance still owns
            // the connection. A cold repair has no such instance.
            let mut reply = 0;
            if unsafe { SendMessageTimeoutW(window, WM_COMMAND, 108, 1,
                SMTO_ABORTIFHUNG | SMTO_BLOCK | SMTO_ERRORONEXIT, 3000, &mut reply) } == 0 {
                return Err(io::ErrorKind::ResourceBusy.into());
            }
            crate::first_launch::continue_panel(reply, crate::first_launch::download_id().is_some())
        } else {
            check(unsafe { PostMessageW(window, WM_COMMAND, 108, 0) })?;
            false
        };
        return wait_exit(panel).map(|()| resume).map_err(|error| {
            if error.kind() == io::ErrorKind::TimedOut {
                io::Error::new(io::ErrorKind::ResourceBusy, "RouteLeap zamanında kapanmadı / RouteLeap did not exit in time")
            } else {
                error
            }
        });
    }
}

fn poll(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    std::thread::sleep(Duration::from_millis(100));
    Ok(())
}

struct Handle(SC_HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}

impl Handle {
    fn validate(&self, quoted: &OsStr) -> io::Result<u32> {
        // QueryServiceConfigW returns pointers into its aligned 8 KiB buffer.
        let mut buf = [0u64; 1024];
        let raw = buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
        let mut needed = 0;
        check(unsafe { QueryServiceConfigW(self.0, raw, size_of_val(&buf) as u32, &mut needed) })?;
        let config = unsafe { &*raw };
        let field = |ptr: *const u16| -> io::Result<OsString> {
            let error = || invalid("Geçersiz hizmet yapılandırması");
            let offset = (ptr as usize)
                .checked_sub(buf.as_ptr() as usize)
                .ok_or_else(error)?;
            if offset >= size_of_val(&buf) || !offset.is_multiple_of(2) {
                return Err(error());
            }
            let units =
                unsafe { std::slice::from_raw_parts(ptr, (size_of_val(&buf) - offset) / 2) };
            let end = units.iter().position(|&x| x == 0).ok_or_else(error)?;
            Ok(OsString::from_wide(&units[..end]))
        };
        if config.dwServiceType != SERVICE_WIN32_OWN_PROCESS
            || !field(config.lpBinaryPathName)?.eq_ignore_ascii_case(quoted)
            || !field(config.lpServiceStartName)?.eq_ignore_ascii_case(OsStr::new("LocalSystem"))
        {
            return Err(invalid("Aynı adı kullanan farklı bir hizmete dokunulmadı"));
        }
        Ok(config.dwStartType)
    }

    fn status(&self) -> io::Result<SERVICE_STATUS_PROCESS> {
        let mut status = SERVICE_STATUS_PROCESS::default();
        let mut needed = 0;
        check(unsafe {
            QueryServiceStatusEx(
                self.0,
                SC_STATUS_PROCESS_INFO,
                (&raw mut status).cast(),
                size_of_val(&status) as u32,
                &mut needed,
            )
        })?;
        Ok(status)
    }

    fn has_recovery(&self) -> io::Result<bool> {
        let mut flag = SERVICE_FAILURE_ACTIONS_FLAG::default();
        let mut needed = 0;
        check(unsafe {
            QueryServiceConfig2W(
                self.0,
                SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
                (&raw mut flag).cast(),
                size_of_val(&flag) as u32,
                &mut needed,
            )
        })?;
        let mut buf = [0u64; 1024];
        check(unsafe {
            QueryServiceConfig2W(
                self.0,
                SERVICE_CONFIG_FAILURE_ACTIONS,
                buf.as_mut_ptr().cast(),
                size_of_val(&buf) as u32,
                &mut needed,
            )
        })?;
        let policy = unsafe { &*buf.as_ptr().cast::<SERVICE_FAILURE_ACTIONSW>() };
        let actions = if policy.cActions == 0 {
            &[][..]
        } else {
            // The SCM returns an array within the query buffer. Never copy
            // back a command, path or reboot message from existing policy.
            let ptr = policy.lpsaActions;
            if policy.cActions as usize != CRASH_ACTIONS.len()
                || !ptr.is_aligned()
                || !(buf.as_ptr() as usize
                    ..=buf.as_ptr() as usize + size_of_val(&buf) - size_of_val(&CRASH_ACTIONS))
                    .contains(&(ptr as usize))
            {
                return Err(invalid("Beklenmeyen hizmet kurtarma ilkesi / Unexpected service recovery policy"));
            }
            unsafe { std::slice::from_raw_parts(ptr, CRASH_ACTIONS.len()) }
        };
        managed_policy(policy.dwResetPeriod, actions, flag.fFailureActionsOnNonCrashFailures != 0)
    }

    fn set_recovery(&self, enabled: bool) -> io::Result<()> {
        let mut actions = CRASH_ACTIONS;
        // A non-null array with zero count deletes the actions and reset
        // period. Null command/message pointers leave those fields alone.
        let mut policy = SERVICE_FAILURE_ACTIONSW {
            dwResetPeriod: if enabled { RESET_SECONDS } else { 0 },
            cActions: if enabled { actions.len() as u32 } else { 0 },
            lpsaActions: actions.as_mut_ptr(),
            ..Default::default()
        };
        check(unsafe {
            ChangeServiceConfig2W(self.0, SERVICE_CONFIG_FAILURE_ACTIONS, (&raw mut policy).cast())
        })
    }

    fn start_type(&self, mode: u32) -> io::Result<()> {
        check(unsafe {
            ChangeServiceConfigW(
                self.0,
                SERVICE_NO_CHANGE,
                mode,
                SERVICE_NO_CHANGE,
                null(),
                null(),
                null_mut(),
                null(),
                null(),
                null(),
                null(),
            )
        })
    }

    fn stop(&self, image: &Path) -> io::Result<()> {
        let deadline = Instant::now() + TIMEOUT;
        let mut active = None;
        loop {
            let status = self.status()?;
            match status.dwCurrentState {
                SERVICE_STOPPED => return active.map_or(Ok(()), wait_exit),
                SERVICE_START_PENDING | SERVICE_STOP_PENDING => (),
                SERVICE_RUNNING if active.is_none() => {
                    active = Some(process(status.dwProcessId, image)?);
                    let mut result = SERVICE_STATUS::default();
                    if unsafe { ControlService(self.0, SERVICE_CONTROL_STOP, &mut result) } == 0 {
                        let error = io::Error::last_os_error();
                        if error.raw_os_error() != Some(ERROR_SERVICE_NOT_ACTIVE as i32) {
                            return Err(error);
                        }
                    }
                }
                SERVICE_RUNNING => (),
                _ => return Err(invalid("Beklenmeyen hizmet durumu")),
            }
            poll(deadline)?;
        }
    }

    fn start(&self, image: &Path) -> io::Result<()> {
        if unsafe { StartServiceW(self.0, 0, null()) } == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_SERVICE_ALREADY_RUNNING as i32) {
                return Err(error);
            }
        }
        let deadline = Instant::now() + TIMEOUT;
        loop {
            let status = self.status()?;
            match status.dwCurrentState {
                SERVICE_RUNNING => return process(status.dwProcessId, image).map(drop),
                SERVICE_START_PENDING => poll(deadline)?,
                _ => return Err(io::Error::other("RouteLeap hizmeti başlatılamadı")),
            }
        }
    }
}

struct Previous {
    start_type: u32,
    running: bool,
    remove_recovery: bool,
}

impl Previous {
    fn capture(service: &Handle, quoted: &OsStr, image: &Path, updating: bool) -> io::Result<Self> {
        let start_type = service.validate(quoted)?;
        let state = service.status()?;
        if state.dwCurrentState == SERVICE_RUNNING {
            process(state.dwProcessId, image)?;
        }
        let mut previous = Self {
            start_type,
            running: matches!(state.dwCurrentState, SERVICE_RUNNING | SERVICE_START_PENDING),
            remove_recovery: false,
        };
        if updating {
            previous.require_active()?;
            previous.remove_recovery = start_type == SERVICE_AUTO_START && !service.has_recovery()?;
        }
        Ok(previous)
    }

    fn require_active(&self) -> io::Result<()> {
        // The trusted update handshake requires a live service. Refuse the
        // update rather than undo an operator stop just to pass that probe.
        if !self.running || !matches!(self.start_type, SERVICE_AUTO_START | SERVICE_DEMAND_START) {
            return Err(io::Error::from_raw_os_error(ERROR_SERVICE_NOT_ACTIVE as i32));
        }
        Ok(())
    }

    fn restore_required(&self, current: u32, phase: &str) -> io::Result<bool> {
        // A disabled mode alone is not proof that setup changed it. Until
        // the successful SCM write is recorded, leave operator choices alone.
        if phase == "prepared" {
            return Ok(false);
        }
        if current == self.start_type {
            // With the original policy already in place only a previously
            // active service can still have an outstanding restart.
            return Ok(phase == "restoring" && self.require_active().is_ok());
        }
        if current == SERVICE_DISABLED {
            return Ok(true);
        }
        Err(invalid(
            "Hizmet ayarı değişti / Service configuration changed",
        ))
    }

    fn encode(&self) -> [u8; 6] {
        let mut bytes = [0; 6];
        bytes[0] = if self.remove_recovery { 2 } else { 1 };
        bytes[1..5].copy_from_slice(&self.start_type.to_le_bytes());
        bytes[5] = u8::from(self.running);
        bytes
    }

    fn decode(bytes: [u8; 6]) -> Option<Self> {
        (bytes[0] != 0).then(|| Self {
            start_type: u32::from_le_bytes(bytes[1..5].try_into().unwrap()),
            running: bytes[5] == 1,
            remove_recovery: bytes[0] == 2,
        })
    }
}

pub(super) struct Registration {
    manager: Handle,
    service: Option<Handle>,
    image: PathBuf,
    quoted: OsString,
    previous: Option<Previous>,
}

impl Registration {
    pub(super) fn open(dir: &Path) -> io::Result<Self> {
        Self::connect(dir, SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE, SERVICE_ALL_ACCESS)
    }

    pub(super) fn probe(dir: &Path) -> io::Result<bool> {
        let registration = Self::connect(dir, SC_MANAGER_CONNECT, SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS)?;
        let Some(service) = &registration.service else { return Ok(false) };
        let status = service.status()?;
        if status.dwCurrentState == SERVICE_RUNNING {
            process(status.dwProcessId, &registration.image)?;
        }
        Ok(true)
    }

    pub(super) fn exists(&self) -> bool {
        self.service.is_some()
    }

    fn connect(dir: &Path, manager_access: u32, service_access: u32) -> io::Result<Self> {
        let image = dir.join("RouteLeapService.exe");
        let mut quoted = OsString::from("\"");
        quoted.push(&image);
        quoted.push("\"");
        let raw = unsafe {
            OpenSCManagerW(
                null(),
                null(),
                manager_access,
            )
        };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let manager = Handle(raw);
        let raw = unsafe { OpenServiceW(manager.0, NAME, service_access) };
        let service = if raw.is_null() {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) {
                return Err(error);
            }
            None
        } else {
            let service = Handle(raw);
            service.validate(&quoted)?;
            Some(service)
        };
        Ok(Self {
            manager,
            service,
            image,
            quoted,
            previous: None,
        })
    }

    // Snapshot before disabling the service so an interrupted upgrade can
    // reconstruct its previous start policy without executing unknown files.
    pub(super) fn snapshot(&self, repair: bool) -> io::Result<[u8; 6]> {
        let Some(service) = &self.service else {
            return Ok([0; 6]);
        };
        let inactive = repair && service.status()?.dwCurrentState == SERVICE_STOPPED;
        let previous = Previous::capture(service, &self.quoted, &self.image, !inactive)?;
        if inactive && (previous.running || !matches!(previous.start_type, 2..=4)) {
            return Err(invalid("Hizmet durumu değişti / Service state changed"));
        }
        Ok(previous.encode())
    }

    // A failed panel close or a crash immediately after the prepare record
    // can precede *any* SCM write. The first write would disable the service;
    // do not stop or restart an unchanged service just to undo a preparation.
    pub(super) fn paused_before_swap(&self, snapshot: [u8; 6], phase: &str) -> io::Result<bool> {
        match (&self.service, Previous::decode(snapshot)) {
            (None, None) => Ok(false),
            (Some(service), Some(previous)) => {
                previous.restore_required(service.validate(&self.quoted)?, phase)
            }
            _ => Err(invalid(
                "Hizmet kaydı değişti / Service registration changed",
            )),
        }
    }

    // Files were already restored and authenticated. Do not pause the service
    // again: it may already be running, or only the start type may be back.
    pub(super) fn resume_restore(&mut self, snapshot: [u8; 6]) -> io::Result<()> {
        self.previous = Previous::decode(snapshot);
        let old = self.previous.as_ref().ok_or(io::ErrorKind::InvalidData)?;
        let service = self.service.as_ref().ok_or(io::ErrorKind::NotFound)?;
        let required = old.restore_required(service.validate(&self.quoted)?, "restoring")?;
        if !old.running && service.status()?.dwCurrentState != SERVICE_STOPPED {
            return Err(invalid("Hizmet durumu değişti / Service state changed"));
        }
        if required {
            self.restore(true, true)?;
        }
        Ok(())
    }

    pub(super) fn recover(&mut self, dir: &Path, snapshot: [u8; 6]) -> io::Result<()> {
        if snapshot[0] != 0 && self.service.is_none() {
            return Err(invalid("Önceki hizmet eksik / Previous service missing"));
        }
        close_panel(dir, true)?;
        // The interrupted transaction can already have disabled the service.
        // Still validate any running image before touching its registration.
        self.pause_service(None)?;
        self.previous = Previous::decode(snapshot);
        Ok(())
    }

    pub(super) fn pause_install(
        &mut self,
        dir: &Path,
        state: [u8; 6],
        journal: &mut super::journal::Journal,
    ) -> io::Result<bool> {
        let resume = close_panel(dir, true)?;
        self.pause_service(Some((state, journal)))?;
        Ok(resume)
    }

    pub(super) fn pause_removal(&mut self, dir: &Path) -> io::Result<()> {
        close_panel(dir, false)?;
        self.pause_service(None)
    }

    fn pause_service(
        &mut self,
        install: Option<([u8; 6], &mut super::journal::Journal)>,
    ) -> io::Result<()> {
        let Some(service) = &self.service else {
            return Ok(());
        };
        let updating = install.as_ref().is_some_and(|(state, _)| state[5] != 0);
        let previous = Previous::capture(service, &self.quoted, &self.image, updating)?;
        if install
            .as_ref()
            .is_some_and(|(state, _)| *state != previous.encode())
        {
            return Err(invalid("Hizmet durumu değişti / Service state changed"));
        }
        // Prevent an interactive StartService call from racing the file swap.
        service.start_type(SERVICE_DISABLED)?;
        if let Some((_, journal)) = install
            && let Err(error) = journal.advance("paused")
        {
            // No stop request was sent. Undo only our configuration write.
            if service.validate(&self.quoted)? == SERVICE_DISABLED {
                service.start_type(previous.start_type)?;
            }
            return Err(error);
        }
        self.previous = Some(previous);
        service.stop(&self.image)
    }

    pub(super) fn activate(&mut self, progress: &mut super::Progress) -> io::Result<()> {
        // An existing registration keeps its DACL, including on rollback.
        // IU: query config/status, start and stop only (CC, LC, RP, WP).
        if self.service.is_none() {
            let acl = Security::new(w!(
                "D:P(A;;0xF01FF;;;SY)(A;;0xF01FF;;;BA)(A;;CCLCRPWP;;;IU)"
            ))?;
            let raw = unsafe {
                CreateServiceW(
                    self.manager.0,
                    NAME,
                    NAME,
                    SERVICE_ALL_ACCESS,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_DISABLED,
                    SERVICE_ERROR_NORMAL,
                    wide(&self.quoted).as_ptr(),
                    null(),
                    null_mut(),
                    null(),
                    w!("LocalSystem"),
                    null(),
                )
            };
            if raw.is_null() {
                return Err(io::Error::last_os_error());
            }
            self.service = Some(Handle(raw));
            check(unsafe {
                SetServiceObjectSecurity(raw, DACL_SECURITY_INFORMATION, acl.0.lpSecurityDescriptor)
            })?;
        }
        let service = self.service.as_ref().unwrap();
        service.validate(&self.quoted)?;
        let mode = self.previous.as_ref().map_or(SERVICE_AUTO_START, |old| old.start_type);
        if mode == SERVICE_AUTO_START && !service.has_recovery()? {
            service.set_recovery(true)?;
        }
        service.start_type(mode)?;
        progress.start_service(|| service.start(&self.image))
    }

    pub(super) fn restore(&mut self, promoted: bool, trusted_previous: bool) -> io::Result<()> {
        // Only activation can create a new registration. Restore the original
        // files first, so external SCM handles cannot strand them in backup.
        if promoted && self.previous.is_none() && self.service.is_some() {
            return self.delete();
        }
        if let (Some(service), Some(old)) = (&self.service, &self.previous) {
            service.validate(&self.quoted)?;
            if !trusted_previous {
                return service.start_type(SERVICE_DISABLED);
            }
            if old.remove_recovery && service.has_recovery()? {
                service.set_recovery(false)?;
            }
            service.start_type(old.start_type)?;
            if old.require_active().is_ok() {
                service.start(&self.image)?;
            }
        }
        Ok(())
    }

    pub(super) fn delete(&mut self) -> io::Result<()> {
        if let Some(service) = &self.service {
            service.validate(&self.quoted)?;
            check(unsafe { DeleteService(service.0) })?;
            drop(self.service.take());
        }
        let deadline = Instant::now() + TIMEOUT;
        loop {
            let raw = unsafe { OpenServiceW(self.manager.0, NAME, SERVICE_QUERY_STATUS) };
            if !raw.is_null() {
                // A pending deletion can remain visible while other handles
                // drain. Never send controls to a newly opened registration.
                drop(Handle(raw));
                poll(deadline)?;
                continue;
            }
            let error = io::Error::last_os_error();
            match error.raw_os_error().map(|code| code as u32) {
                Some(ERROR_SERVICE_DOES_NOT_EXIST) => return Ok(()),
                Some(ERROR_SERVICE_MARKED_FOR_DELETE) => poll(deadline)?,
                _ => return Err(error),
            }
        }
    }
}
