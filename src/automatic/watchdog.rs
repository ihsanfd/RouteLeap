// SPDX-License-Identifier: AGPL-3.0-only
//! A separate process owns the only remaining handle to the worker's private
//! kill-on-close job. Only a bound temporary trial also owns driver rollback.
pub(super) mod network;
use super::{
    safety::{Lease, connectivity},
    supervisor::now,
};
use std::{
    io::{self, IsTerminal, Read, Write},
    os::windows::{
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
        process::CommandExt,
    },
    path::Path,
    process::{ChildStdin, ChildStdout, Command, Stdio},
    ptr::{null, null_mut},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};
use windows_sys::Win32::{
    Foundation::{DuplicateHandle, HANDLE, WAIT_TIMEOUT},
    NetworkManagement::IpHelper::PNETWORK_CONNECTIVITY_HINT_CHANGE_CALLBACK,
    Networking::WinSock::NL_NETWORK_CONNECTIVITY_HINT,
    System::{
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject,
        },
        LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
        Threading::{CREATE_NO_WINDOW, CreateEventW, GetCurrentProcess, OpenEventW, SetEvent},
    },
};

#[cfg(feature = "dev-live")]
#[repr(C)]
#[derive(Default)]
struct JobAccounting {
    user_time: i64,
    kernel_time: i64,
    period_user_time: i64,
    period_kernel_time: i64,
    page_faults: u32,
    total_processes: u32,
    active_processes: u32,
    terminated_processes: u32,
}

#[cfg(feature = "dev-live")]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn TerminateJobObject(job: HANDLE, exit_code: u32) -> i32;
    fn QueryInformationJobObject(
        job: HANDLE,
        class: i32,
        info: *mut std::ffi::c_void,
        len: u32,
        returned: *mut u32,
    ) -> i32;
}

#[cfg(feature = "dev-live")]
pub(super) fn stop_job(job: HANDLE) -> io::Result<()> {
    if unsafe { TerminateJobObject(job, 1) } == 0 {
        return Err(io::Error::last_os_error());
    }
    wait_job(
        job,
        std::time::Instant::now() + std::time::Duration::from_secs(5),
    )
}

#[cfg(feature = "dev-live")]
pub(super) fn wait_job(job: HANDLE, deadline: std::time::Instant) -> io::Result<()> {
    loop {
        let mut info = JobAccounting::default();
        if unsafe {
            QueryInformationJobObject(
                job,
                1,
                (&raw mut info).cast(),
                size_of_val(&info) as u32,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if info.active_processes == 0 {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        thread::sleep(std::time::Duration::from_millis(10));
    }
}

const READY: u8 = 1;
#[cfg(feature = "dev-live")]
pub(super) const NRPT_ACTIVE: *const u16 = windows_sys::w!(r"Global\RouteLeap.Packet.NrptActive");
#[cfg(feature = "dev-live")]
pub(super) const NRPT_EFFECTIVE: *const u16 = windows_sys::w!(r"Global\RouteLeap.Packet.NrptEffective");
#[cfg(feature = "dev-live")]
pub(super) const NRPT_FAILED: *const u16 = windows_sys::w!(r"Global\RouteLeap.Packet.NrptFailed");

// A request on the existing authenticated control channel, not a lease
// renewal. The guardian rejects stale requests and a second activation.
#[cfg(feature = "dev-live")]
pub(super) const ARM_DNS: u64 = 1 << 63;

#[cfg(feature = "dev-live")]
fn can_arm(automatic: bool, armed: bool, stopping: bool, sent: u64, now: u64) -> bool {
    automatic && !armed && !stopping && now.checked_sub(sent).is_some_and(|age| age < 1_000)
}

#[cfg(feature = "dev-live")]
pub(super) fn marker(name: *const u16) -> io::Result<OwnedHandle> {
    let security = super::service::Security::marker()?;
    unsafe {
        windows_sys::Win32::Foundation::SetLastError(0);
        let raw = CreateEventW(security.attributes(), 1, 0, name);
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let event = OwnedHandle::from_raw_handle(raw);
        if io::Error::last_os_error().raw_os_error() == Some(183) {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, "NRPT guardian busy"));
        }
        Ok(event)
    }
}
#[cfg(feature = "dev-live")]
fn withdraw(marker: &OwnedHandle, published: &mut bool) -> io::Result<()> {
    if *published {
        if unsafe { windows_sys::Win32::System::Threading::ResetEvent(marker.as_raw_handle()) } == 0
        {
            return Err(io::Error::last_os_error());
        }
        *published = false;
    }
    Ok(())
}

#[cfg(feature = "desktop")]
pub(super) fn open_marker(name: *const u16) -> io::Result<OwnedHandle> {
    use windows_sys::Win32::System::Threading::EVENT_MODIFY_STATE;
    let raw = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, name) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

#[cfg(feature = "dev-live")]
pub(super) fn revoke(stop: &OwnedHandle, effective: &OwnedHandle) -> io::Result<()> {
    use windows_sys::Win32::System::Threading::ResetEvent;
    let stopping = unsafe { SetEvent(stop.as_raw_handle()) } != 0;
    let withdrawn = unsafe { ResetEvent(effective.as_raw_handle()) } != 0;
    if !stopping || !withdrawn {
        return Err(io::ErrorKind::Interrupted.into());
    }
    Ok(())
}

#[cfg(feature = "dev-live")]
pub(super) fn rollback(
    stop: &OwnedHandle,
    effective: &OwnedHandle,
    confirmed: &OwnedHandle,
    remove: impl FnOnce() -> io::Result<()>,
    drain: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    // Eagerly attempt both cleanups, even on a lost marker or policy error.
    // A failed job drain must not certify release or disarm SCM takeover.
    revoke(stop, effective).and(remove()).and(drain())?;
    if unsafe { SetEvent(confirmed.as_raw_handle()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(super) const STOP_EVENT: *const u16 = windows_sys::w!(r"Global\RouteLeap.Packet.EmergencyStop");

// Called only inside the packet worker, before loading WinDivert or opening
// filters. Spawn first: the watchdog itself must never belong to this job.
pub(super) fn arm(
    exe: &Path,
    sent: u64,
    live: bool,
    temporary: bool,
    cutoff: u64,
    selective: bool,
    automatic: bool,
) -> io::Result<(ChildStdin, ChildStdout)> {
    if (selective && !temporary) || (automatic && !selective) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut child = Command::new(exe)
        .arg("packet-watchdog")
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut input = child.stdin.take().unwrap();
    let mut remote = null_mut();
    unsafe {
        let raw = CreateJobObjectW(null(), null());
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let job = OwnedHandle::from_raw_handle(raw);
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let current = GetCurrentProcess();
        // The guardian verifies membership and can stop all descendants.
        const JOB_OBJECT_QUERY_AND_TERMINATE: u32 = 4 | 8;
        if SetInformationJobObject(
            raw,
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            size_of_val(&limits) as u32,
        ) == 0
            || DuplicateHandle(
                current,
                raw,
                child.as_raw_handle(),
                &mut remote,
                JOB_OBJECT_QUERY_AND_TERMINATE,
                0,
                0,
            ) == 0
            || AssignProcessToJobObject(raw, current) == 0
        {
            return Err(io::Error::last_os_error());
        }
        drop(job);
    }
    let mut start = [0; 25];
    start[0] = if automatic {
        4
    } else if selective {
        3
    } else if temporary {
        2
    } else {
        u8::from(live)
    };
    start[1..9].copy_from_slice(&sent.to_le_bytes());
    start[9..17].copy_from_slice(&cutoff.to_le_bytes());
    if temporary {
        start[17..].copy_from_slice(&(remote as u64).to_le_bytes());
    }
    input.write_all(&start)?;
    let mut reply = [0; 26];
    let mut output = child.stdout.take().unwrap();
    output.read_exact(&mut reply)?;
    if reply[0] == 0 {
        let code = i32::from_le_bytes(reply[1..5].try_into().unwrap());
        if code == 0 {
            let message = String::from_utf8_lossy(&reply[5..]);
            return Err(io::Error::other(format!(
                "driver: {}",
                message.trim_end_matches('\0')
            )));
        }
        return Err(io::Error::from_raw_os_error(code));
    }
    if reply[0] != READY || reply[1..] != start {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok((input, output))
}

static STOP: AtomicBool = AtomicBool::new(false);

// Resolve Windows 10 2004+ APIs at runtime. The panel checks once before
// admission; the guardian subscribes first, then repeats the same check.
pub(super) fn require_network(live: bool) -> io::Result<()> {
    type Query = unsafe extern "system" fn(*mut NL_NETWORK_CONNECTIVITY_HINT) -> u32;
    // Keep one reference for the lifetime of the cached function pointer.
    static QUERY: std::sync::LazyLock<Option<Query>> = std::sync::LazyLock::new(|| unsafe {
        let module = LoadLibraryExW(
            windows_sys::w!("iphlpapi.dll"),
            null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
        if module.is_null() {
            return None;
        }
        let query = GetProcAddress(module, c"GetNetworkConnectivityHint".as_ptr().cast())?;
        Some(std::mem::transmute::<
            unsafe extern "system" fn() -> isize,
            Query,
        >(query))
    });
    let query = QUERY.ok_or(io::ErrorKind::Unsupported)?;
    let mut hint = NL_NETWORK_CONNECTIVITY_HINT::default();
    if unsafe { query(&mut hint) } != 0 {
        return Err(io::ErrorKind::NotConnected.into());
    }
    if live && hint.ConnectivityLevel == windows_sys::Win32::Networking::WinSock::NetworkConnectivityLevelHintConstrainedInternetAccess {
        return Err(io::ErrorKind::NetworkUnreachable.into());
    }
    if !connectivity(live, hint.ConnectivityLevel) {
        return Err(io::ErrorKind::NotConnected.into());
    }
    Ok(())
}

fn stop_on_hint(live: bool, level: i32) -> bool {
    // Still require Internet at admission. Once admitted, desktop uses
    // actual route and resolver health, not NCSI's independent probe.
    !(live && cfg!(feature = "desktop")) && !connectivity(live, level)
}

fn watch_connectivity(live: bool) -> io::Result<()> {
    static LIVE: AtomicBool = AtomicBool::new(false);
    LIVE.store(live, Ordering::Release);
    type Subscribe = unsafe extern "system" fn(
        PNETWORK_CONNECTIVITY_HINT_CHANGE_CALLBACK,
        *const std::ffi::c_void,
        bool,
        *mut HANDLE,
    ) -> u32;
    unsafe extern "system" fn changed(
        _: *const std::ffi::c_void,
        hint: NL_NETWORK_CONNECTIVITY_HINT,
    ) {
        if stop_on_hint(LIVE.load(Ordering::Acquire), hint.ConnectivityLevel) {
            STOP.store(true, Ordering::Release);
        }
    }
    unsafe {
        // Module, notification and callback state have this process's lifetime.
        let module = LoadLibraryExW(
            windows_sys::w!("iphlpapi.dll"),
            null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
        if module.is_null() {
            return Err(io::Error::last_os_error());
        }
        let subscribe = GetProcAddress(
            module,
            c"NotifyNetworkConnectivityHintChange".as_ptr().cast(),
        )
        .ok_or(io::ErrorKind::Unsupported)?;
        let subscribe =
            std::mem::transmute::<unsafe extern "system" fn() -> isize, Subscribe>(subscribe);
        let mut handle = null_mut();
        if subscribe(Some(changed), null(), false, &mut handle) != 0 || handle.is_null() {
            return Err(io::ErrorKind::NotConnected.into());
        }
    }
    require_network(live)
}

fn stopped(lease: &Lease) -> bool {
    STOP.load(Ordering::Acquire) || now() >= lease.expires
}

pub(crate) fn watchdog() -> io::Result<()> {
    if io::stdin().is_terminal() || io::stdout().is_terminal() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut start = [0; 25];
    io::stdin().read_exact(&mut start)?;
    let sent = u64::from_le_bytes(start[1..9].try_into().unwrap());
    let cutoff = u64::from_le_bytes(start[9..17].try_into().unwrap());
    let job = u64::from_le_bytes(start[17..].try_into().unwrap());
    let automatic = start[0] == 4;
    let selective = start[0] >= 3;
    if start[0] > 4
        || (start[0] >= 2) != (job != 0)
        || (selective && !cfg!(feature = "dev-live"))
        || (start[0] != 0
            && !(cfg!(feature = "desktop") && automatic && cutoff == u64::MAX)
            && cutoff.saturating_sub(sent)
                > if selective {
                    super::safety::ENDURANCE_MS
                } else {
                    60_000
                })
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut lease = Lease::for_mode(sent, now(), cutoff, selective, automatic)
        .ok_or(io::ErrorKind::TimedOut)?;
    #[cfg(feature = "desktop")]
    let mut service = automatic
        .then(|| super::service::Guardian::bind(now()))
        .transpose()?;
    // Extend the worker's existing exclusion through rollback, even on a
    // worker crash. The watchdog never creates or takes over this mutex.
    let _exclusion = if selective {
        let raw = unsafe {
            windows_sys::Win32::System::Threading::OpenMutexW(
                0x0010_0000,
                0,
                windows_sys::w!(r"Global\RouteLeap.Automatic"),
            )
        };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        Some(unsafe { OwnedHandle::from_raw_handle(raw) })
    } else {
        None
    };
    watch_connectivity(start[0] != 0)?;
    let mut network = if selective {
        Some(network::Watch::start()?)
    } else {
        None
    };
    let mut stamp = [0; 8];
    let stop_event = unsafe {
        // The guardian can request a cooperative drain before closing the job.
        let raw = OpenEventW(0x0010_0002, 0, STOP_EVENT); // SYNCHRONIZE | EVENT_MODIFY_STATE
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        OwnedHandle::from_raw_handle(raw)
    };
    if stopped(&lease)
        || unsafe {
            windows_sys::Win32::System::Threading::WaitForSingleObject(
                stop_event.as_raw_handle(),
                0,
            )
        } != WAIT_TIMEOUT
    {
        return Err(io::ErrorKind::Interrupted.into());
    }
    // Registration, network subscription and the independent job all precede
    // the vendor call. Drop the job before checking for other device users.
    // Child stdin is a synchronous Windows pipe. Query its server PID
    // before a blocking read can serialize the query behind the first pulse.
    // The parent sends that pulse only after receiving READY.
    let acquisition = (start[0] >= 2)
        .then(|| super::divert::TemporaryDriver::acquire(job, lease.expires))
        .transpose();
    // A status sample can follow a curl heartbeat within a single watchdog
    // wait. Wake the hotkey loop for each pulse rather than treating a full
    // one-slot queue as EOF. Only the loop below can renew the deadline.
    let pulse = unsafe {
        let raw = CreateEventW(null(), 0, 0, null());
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        Arc::new(OwnedHandle::from_raw_handle(raw))
    };
    let signal = pulse.clone();
    let (tx, rx) = mpsc::sync_channel(1);
    thread::Builder::new().spawn(move || {
        let mut reader = io::stdin().lock();
        while reader.read_exact(&mut stamp).is_ok() {
            if tx.send(stamp).is_err() || unsafe { SetEvent(signal.as_raw_handle()) } == 0 {
                break;
            }
        }
        STOP.store(true, Ordering::Release);
        unsafe {
            SetEvent(signal.as_raw_handle());
        }
    })?;
    #[cfg(feature = "dev-live")]
    let mut _nrpt_event: Option<OwnedHandle> = None;
    #[cfg(all(feature = "dev-live", not(feature = "desktop")))]
    let mut rollback_failed = None;
    #[cfg(feature = "dev-live")]
    let mut effective = None;
    #[cfg(feature = "dev-live")]
    let mut published = false;
    let mut driver_guard = None;
    #[cfg(feature = "dev-live")]
    let acquisition = acquisition.and_then(|driver| {
        driver_guard = driver;
        let rules = if selective {
            #[cfg(feature = "desktop")]
            {
                // SCM created this object before launching the worker and
                // retains its original handle until orphan recovery finishes.
                _nrpt_event = Some(open_marker(NRPT_ACTIVE)?);
            }
            #[cfg(not(feature = "desktop"))]
            {
                _nrpt_event = Some(marker(NRPT_ACTIVE)?);
            }
            let remaining = lease.expires.saturating_sub(now()).min(3_000);
            if remaining == 0 || STOP.load(Ordering::Acquire) {
                return Err(io::ErrorKind::TimedOut.into());
            }
            if automatic {
                // READY admits the packet loop, not DNS. The panel can now
                // launch the real resolver, which itself needs that loop.
                #[cfg(feature = "desktop")]
                {
                    effective = Some(open_marker(NRPT_EFFECTIVE)?);
                }
                #[cfg(not(feature = "desktop"))]
                {
                    effective = Some(marker(NRPT_EFFECTIVE)?);
                    rollback_failed = Some(marker(NRPT_FAILED)?);
                }
                None
            } else {
                Some(super::nrpt::Rules::install(std::time::Duration::from_millis(remaining))?)
            }
        } else {
            None
        };
        Ok(rules)
    });
    #[cfg(not(feature = "dev-live"))]
    let acquisition = acquisition.map(|driver| {
        driver_guard = driver;
    });
    // Rules drop before the driver guard on every early-return path.
    let _temporary = driver_guard;
    let mut _nrpt = match acquisition {
        Ok(acquired) => acquired,
        Err(error) => {
            let mut failed = [0u8; 26];
            let code = error.raw_os_error().unwrap_or(0);
            failed[1..5].copy_from_slice(&code.to_le_bytes());
            if code == 0 {
                for (dest, byte) in failed[5..].iter_mut().zip(error.to_string().bytes()) {
                    *dest = byte;
                }
            }
            let mut reply = io::stdout().lock();
            reply.write_all(&failed)?;
            reply.flush()?;
            // The last job handle kills the worker when this process
            // exits. Give it time to deliver the startup error first.
            let _ = rx.recv_timeout(std::time::Duration::from_millis(500));
            return Err(error);
        }
    };
    if stopped(&lease) || network.as_mut().is_some_and(|watch| watch.changed(now()) || watch.pending()) {
        return Err(io::ErrorKind::Interrupted.into());
    }
    #[cfg(feature = "desktop")]
    if service.as_mut().is_some_and(|owner| !owner.alive(now(), &stop_event)) {
        return Err(io::ErrorKind::Interrupted.into());
    }
    let mut reply = io::stdout().lock();
    reply.write_all(&[READY])?;
    reply.write_all(&start)?;
    reply.flush()?;
    while !stopped(&lease) {
        if network.as_mut().is_some_and(|watch| watch.changed(now())) {
            break;
        }
        #[cfg(feature = "desktop")]
        if service.as_mut().is_some_and(|owner| !owner.alive(now(), &stop_event)) {
            break;
        }
        #[cfg(feature = "dev-live")]
        if let (Some(marker), Some(rules)) = (&effective, &mut _nrpt) {
            match rules.installed(|| withdraw(marker, &mut published)) {
                Ok(false) => (),
                Ok(true) if published => (),
                Ok(true) => {
                    if stopped(&lease)
                        || network
                            .as_mut()
                            .is_some_and(|watch| watch.changed(now()) || watch.pending())
                        || unsafe {
                            windows_sys::Win32::System::Threading::WaitForSingleObject(
                                stop_event.as_raw_handle(),
                                0,
                            )
                        } != WAIT_TIMEOUT
                    {
                        break;
                    }
                    // A policy read or network snapshot can outlast its owner.
                    #[cfg(feature = "desktop")]
                    if service.as_mut().is_some_and(|owner| !owner.alive(now(), &stop_event)) {
                        break;
                    }
                    if stopped(&lease) || unsafe { SetEvent(marker.as_raw_handle()) } == 0 {
                        break;
                    }
                    published = true;
                }
                Err(_) => break,
            }
        }
        // The thread that actually handles emergency stops must acknowledge
        // each pulse. A live pipe reader alone cannot keep filters enabled.
        match rx.try_recv() {
            #[cfg(feature = "dev-live")]
            Ok(stamp) if u64::from_le_bytes(stamp) & ARM_DNS != 0 => {
                let sent = u64::from_le_bytes(stamp) & !ARM_DNS;
                if !lease.current(sent)
                    || network
                        .as_mut()
                        .is_some_and(|watch| watch.changed(now()) || watch.pending())
                {
                    break;
                }
                // Charge a potentially slow network snapshot to ARM as well.
                let stopping = stopped(&lease)
                    || unsafe { windows_sys::Win32::System::Threading::WaitForSingleObject(
                        stop_event.as_raw_handle(), 0,
                    ) } != WAIT_TIMEOUT;
                if !can_arm(automatic, _nrpt.is_some(), stopping, sent, now()) {
                    break;
                }
                #[cfg(feature = "desktop")]
                let id = service
                    .as_mut()
                    .ok_or(io::ErrorKind::PermissionDenied)?
                    .begin(now(), &stop_event);
                #[cfg(not(feature = "desktop"))]
                let id = super::nrpt::nonce();
                match id.and_then(super::nrpt::Rules::begin_auto) {
                    Ok(rules) => _nrpt = Some(rules),
                    Err(_) => break,
                }
            }
            Ok(pulse) => {
                if lease.pulse(u64::from_le_bytes(pulse), now()).is_none() {
                    break;
                }
                if reply
                    .write_all(&pulse)
                    .and_then(|()| reply.flush())
                    .is_err()
                {
                    break;
                }
            }
            Err(mpsc::TryRecvError::Disconnected) => break,
            Err(mpsc::TryRecvError::Empty) => {}
        }
        let wait = lease.expires.saturating_sub(now()).min(100) as u32;
        // No blocking command read here. A hotkey, unexpected wake or wait
        // failure ends the session. Check the monotonic clock after every wait.
        let events = [stop_event.as_raw_handle(), pulse.as_raw_handle()];
        let wake = unsafe {
            windows_sys::Win32::System::Threading::WaitForMultipleObjects(2, events.as_ptr(), 0, wait)
        };
        if !matches!(wake, 1 | WAIT_TIMEOUT) {
            break;
        }
    }
    #[cfg(feature = "dev-live")]
    if let (Some(event), Some(confirmed)) = (&effective, &_nrpt_event) {
        let result = rollback(
            &stop_event,
            event,
            confirmed,
            || _nrpt.as_mut().map_or(Ok(()), super::nrpt::Rules::cleanup),
            || {
                if let Some(driver) = &_temporary {
                    driver.wait_for_drain();
                }
                let stopped = stop_job(job as HANDLE);
                drop(_temporary);
                stopped
            },
        );
        #[cfg(not(feature = "desktop"))]
        if result.is_err() && let Some(marker) = rollback_failed {
            unsafe { SetEvent(marker.as_raw_handle()); }
        }
        result?;
        // A crash before this reset leaves the nonce in SCM's custody.
        #[cfg(feature = "desktop")]
        if let Some(owner) = &service {
            owner.released()?;
        }
        return Ok(());
    }
    if let Some(driver) = &_temporary {
        unsafe {
            windows_sys::Win32::System::Threading::SetEvent(stop_event.as_raw_handle());
        }
        driver.wait_for_drain();
    }
    drop(_temporary);
    #[cfg(feature = "dev-live")]
    if let Some(rules) = &mut _nrpt {
        rules.cleanup()?;
    }
    #[cfg(feature = "dev-live")]
    if let Some(marker) = &_nrpt_event {
        // Disappearance alone is not proof: a crashed guardian also loses its handle.
        // The guardian can certify its own verified rollback directly.
        if unsafe { SetEvent(marker.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}
