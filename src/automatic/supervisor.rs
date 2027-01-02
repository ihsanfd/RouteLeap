// SPDX-License-Identifier: AGPL-3.0-only
//! Only a foreground, explicitly activated, local child may own packet handles.
//! One outstanding exchange. Live probes select one authorized IPv4 endpoint at a time.
use super::{
    Stats, WorkerFrame, divert, exclusive, launch, require_no_legacy_device,
    safety::{Deadlines, Lease},
    split::Trial,
    watchdog, worker_frame, worker_stats,
};
use std::{
    fs::File,
    io::{self, Read, Write},
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    process::ChildStdin,
    ptr::null,
    sync::{Arc, mpsc},
    thread,
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::{ERROR_ALREADY_EXISTS, GetLastError, HANDLE, SetLastError},
    System::{
        SystemInformation::GetTickCount64,
        Threading::{
            CreateEventW, GetCurrentProcess, SetEvent, TerminateProcess, WaitForSingleObject,
        },
    },
};

const START: u8 = 1;
const RENEW: u8 = 2;
const START_TRIAL: u8 = 4;
const FINISH: u8 = 5;
const START_LIVE: u8 = 6;
const START_TEMPORARY: u8 = 8;
#[cfg(feature = "dev-live")]
const START_BRIDGE: u8 = 9;
#[cfg(feature = "dev-live")]
const ALLOW: u8 = 10;
#[cfg(feature = "dev-live")]
const ARM_DNS: u8 = 12;
const SELECT: u8 = 7;
#[cfg(feature = "dev-live")]
use super::bridge::{self, Change, Feedback};
#[cfg(feature = "dev-live")]
type Message = [u8; bridge::REQUEST_LEN];
#[cfg(not(feature = "dev-live"))]
type Message = [u8; 11];

pub(super) enum Operation {
    Renew,
    Select(Trial, bool),
    #[cfg(feature = "dev-live")]
    Allow(std::net::Ipv4Addr, u32),
    #[cfg(feature = "dev-live")]
    Policy(Change),
    Finish,
}
const RESPONSE: Duration = Duration::from_millis(1500);
pub(super) fn now() -> u64 {
    unsafe { GetTickCount64() }
}

// A cooperative drain and the external guardian share one kernel event.
// Remember who requested it so that a normal drain cannot turn a later
// transport error into a successful emergency stop.
#[cfg(feature = "dev-live")]
struct BridgeStop {
    event: Arc<OwnedHandle>,
    local: bool,
}

// Never extend the worker lifetime or reopen the event by name after exit.
#[cfg(feature = "desktop")]
static OWN_STOP: std::sync::Mutex<std::sync::Weak<OwnedHandle>> =
    std::sync::Mutex::new(std::sync::Weak::new());

#[cfg(feature = "desktop")]
pub(super) fn signal_own_worker() -> io::Result<()> {
    let own = OWN_STOP.lock().unwrap_or_else(|e| e.into_inner()).upgrade();
    if let Some(event) = own && unsafe { SetEvent(event.as_raw_handle()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(feature = "dev-live")]
impl BridgeStop {
    fn own(event: OwnedHandle) -> Self {
        let event = Arc::new(event);
        #[cfg(feature = "desktop")]
        { *OWN_STOP.lock().unwrap_or_else(|e| e.into_inner()) = Arc::downgrade(&event); }
        Self { event, local: false }
    }

    fn external(&self) -> bool {
        !self.local
            && unsafe {
                WaitForSingleObject(self.event.as_raw_handle(), 0)
                    == windows_sys::Win32::Foundation::WAIT_OBJECT_0
            }
    }

    fn drain(&mut self) -> io::Result<()> {
        if !self.local && !self.external() {
            if unsafe { SetEvent(self.event.as_raw_handle()) } == 0 {
                return Err(io::Error::last_os_error());
            }
            self.local = true;
        }
        Ok(())
    }
}



pub(super) struct Worker {
    #[cfg(feature = "dev-live")]
    pub(super) data: Option<super::bridge::Pipe>,
    child: OwnedHandle,
    commands: Option<File>,
    replies: mpsc::Receiver<io::Result<(Stats, bool)>>,
    terminal: Option<Report>,
    _install: divert::Installation,
    #[cfg(feature = "dev-live")]
    stop: BridgeStop,
    #[cfg(not(feature = "dev-live"))]
    _stop: OwnedHandle,
}

impl Worker {
    pub(super) fn start(trial: Option<Trial>, cancelled: &dyn Fn() -> bool) -> io::Result<Self> {
        let live = trial.is_some_and(|t| t.live);
        let install = launch::prepare(live, trial.is_some_and(|t| t.temporary))?;
        if cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        // The standard-user panel owns the stop-only event. Reject a pre-existing
        // object rather than trusting a name supplied by another process.
        let stop = unsafe {
            let acl = super::service::Security::private()?;
            SetLastError(0);
            let raw = CreateEventW(acl.attributes(), 1, 0, watchdog::STOP_EVENT);
            if raw.is_null() {
                return Err(io::Error::last_os_error());
            }
            let existing = GetLastError() == ERROR_ALREADY_EXISTS;
            let event = OwnedHandle::from_raw_handle(raw);
            if existing {
                return Err(io::Error::new(io::ErrorKind::AlreadyExists, "busy: session stop event"));
            }
            event
        };
        let (child, mut commands, mut output, _id) = launch::start(&install)?;
        #[cfg(feature = "dev-live")]
        let spec = trial.and_then(|t| t.bridge);
        #[cfg(feature = "dev-live")]
        let listener = spec.map(|_| super::bridge::Pipe::server(_id)).transpose()?;
        if let Some(t) = trial.filter(|t| t.live) {
            let sent = now();
            if cancelled() || sent >= t.deadline {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let mut start = [0; 19];
            let mode = if t.temporary {
                START_TEMPORARY
            } else {
                START_LIVE
            };
            #[cfg(feature = "dev-live")]
            let mode = if spec.is_some() { START_BRIDGE } else { mode };
            start[..3].copy_from_slice(&[mode, t.seconds, t.strategy.encode(t.hosts)]);
            start[3..11].copy_from_slice(&sent.to_le_bytes());
            start[11..].copy_from_slice(&t.deadline.to_le_bytes());
            commands.write_all(&start)?;
            #[cfg(feature = "dev-live")]
            if let Some(spec) = spec {
                spec.write(&mut commands)?;
            }
        }
        #[cfg(feature = "dev-live")]
        let data = listener
            .map(|file| super::bridge::Pipe::accept(file, &child))
            .transpose()?;
        let (send, replies) = mpsc::sync_channel(1);
        let mut worker = Self {
            #[cfg(feature = "dev-live")]
            data,
            child,
            commands: Some(commands),
            replies,
            terminal: None,
            _install: install,
            #[cfg(feature = "dev-live")]
            stop: BridgeStop::own(stop),
            #[cfg(not(feature = "dev-live"))]
            _stop: stop,
        };
        thread::Builder::new().spawn(move || {
            let mut frame = [0; size_of::<WorkerFrame>()];
            while output.read_exact(&mut frame).is_ok() {
                if frame[..4] == ERROR_VERSION.to_le_bytes() {
                    let code = i32::from_le_bytes(frame[4..8].try_into().unwrap());
                    let error = if code != 0 {
                        io::Error::from_raw_os_error(code)
                    } else {
                        let message = String::from_utf8_lossy(&frame[8..]);
                        io::Error::other(message.trim_end_matches('\0').to_owned())
                    };
                    let _ = send.send(Err(error));
                    break;
                }
                #[cfg(feature = "dev-live")]
                if spec.is_some() {
                    let version = u32::from_le_bytes(frame[..4].try_into().unwrap());
                    let finished = version == (super::bridge::VERSION | 0x8000_0000);
                    if !finished && version != super::bridge::VERSION {
                        break;
                    }
                    let mut extended = [0; super::bridge::FRAME_SIZE];
                    extended[..frame.len()].copy_from_slice(&frame);
                    if output.read_exact(&mut extended[frame.len()..]).is_err() {
                        break;
                    }
                    let counts = std::array::from_fn(|i| {
                        u32::from_le_bytes(extended[4 + 4 * i..8 + 4 * i].try_into().unwrap())
                    });
                    let feedback = match Feedback::decode(&extended[bridge::COUNTS_END..]) {
                        Ok(value) => value,
                        Err(error) => {
                            let _ = send.send(Err(error));
                            break;
                        }
                    };
                    let stats = Stats {
                        bridge: Some(counts),
                        feedback: Some(feedback),
                        ..Stats::default()
                    };
                    if send.send(Ok((stats, finished))).is_err() || finished {
                        break;
                    }
                    continue;
                }
                let finished = frame[..4] == FINISHED_VERSION.to_le_bytes();
                if finished {
                    frame[..4].copy_from_slice(&super::WORKER_VERSION.to_le_bytes());
                }
                let Ok(stats) = worker_stats(frame) else {
                    break;
                };
                if send.send(Ok((stats, finished))).is_err() || finished {
                    break;
                }
            }
        })?;
        if cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if live {
            let startup = if worker._install.temporary {
                Duration::from_millis(3500)
            } else {
                RESPONSE
            };
            worker
                .receive(Ok(()), startup)
                .inspect_err(|e| eprintln!("worker_ready: {e}"))?
                .regular()?;
        } else {
            let start = trial.map_or([START, 0, 0], |t| [START_TRIAL, t.seconds, t.hosts]);
            worker.exchange(start)?.regular()?;
        }
        Ok(worker)
    }

    fn exchange(&mut self, header: [u8; 3]) -> io::Result<Report> {
        let mut message = [0; 11];
        message[..3].copy_from_slice(&header);
        message[3..].copy_from_slice(&now().to_le_bytes());
        // The worker may have already published its terminal counters and
        // closed the pipe at its independent cutoff, before the next pulse.
        let write = self.commands.as_mut().unwrap().write_all(&message);
        self.receive(write, RESPONSE)
    }

    #[cfg(feature = "dev-live")]
    pub(super) fn select(
        &mut self,
        host: u8,
        ip: std::net::Ipv4Addr,
        pid: u32,
        attempt: u8,
    ) -> io::Result<()> {
        let mut message = [0; 11];
        message[0] = SELECT;
        message[1] = host;
        message[2] = attempt;
        message[3..7].copy_from_slice(&ip.octets());
        message[7..].copy_from_slice(&pid.to_le_bytes());
        self.commands.as_mut().unwrap().write_all(&message)?;
        let report = self.receive(Ok(()), RESPONSE)?;
        self.active(report).map(drop)
    }

    #[cfg(feature = "dev-live")]
    pub(super) fn allow(&mut self, ip: std::net::Ipv4Addr, ttl: u32) -> io::Result<()> {
        let mut msg = [0; 11];
        msg[0] = ALLOW;
        msg[3..7].copy_from_slice(&ip.octets());
        msg[7..].copy_from_slice(&ttl.to_le_bytes());
        let write = self.commands.as_mut().unwrap().write_all(&msg);
        let report = self.receive(write, RESPONSE)?;
        self.active(report).map(drop)
    }

    #[cfg(feature = "dev-live")]
    pub(super) fn drain_bridge(&mut self) -> io::Result<()> {
        // Signal guardian, capture loop and controller pump together. Keep both
        // pipe handles alive until the verified terminal reply has arrived.
        if self.terminal.is_none() {
            self.stop.drain()?;
            let report = self.receive(Ok(()), Duration::from_secs(5))?;
            if !report.finished {
                return Err(io::ErrorKind::InvalidData.into());
            }
            self.terminal = Some(report);
        }
        Ok(())
    }

    #[cfg(feature = "dev-live")]
    pub(super) fn emergency_requested(&self) -> bool {
        self.stop.external()
    }

    #[cfg(feature = "dev-live")]
    pub(super) fn policy(&mut self, change: Change) -> io::Result<Feedback> {
        let write = self.commands.as_mut().unwrap().write_all(&change.encode()?);
        let report = self.receive(write, RESPONSE)?;
        self.active(report)?
            .feedback
            .ok_or(io::ErrorKind::InvalidData.into())
    }

    fn receive(&mut self, write: io::Result<()>, timeout: Duration) -> io::Result<Report> {
        let (stats, finished) = self.replies.recv_timeout(timeout).map_err(|e| match e {
            mpsc::RecvTimeoutError::Timeout => io::ErrorKind::TimedOut,
            mpsc::RecvTimeoutError::Disconnected => io::ErrorKind::BrokenPipe,
        })??;
        if !finished {
            write?;
        }
        Ok(Report { stats, finished })
    }
    // A hotkey can finish the worker while a probe awaits SELECT or RENEW.
    // Interrupt the probe but keep its verified terminal reply for cleanup.
    fn active(&mut self, report: Report) -> io::Result<Stats> {
        if report.finished {
            self.terminal = Some(report);
            return Err(io::ErrorKind::Interrupted.into());
        }
        Ok(report.stats)
    }

    #[cfg(feature = "dev-live")]
    pub(super) fn arm_dns(&mut self) -> io::Result<()> {
        let report = self.exchange([ARM_DNS, 0, 0])?;
        self.active(report).map(drop)
    }

    pub(super) fn tick(&mut self) -> io::Result<Stats> {
        let report = self.exchange([RENEW, 0, 0])?;
        self.active(report)
    }

    pub(super) fn sample(&mut self, stop: bool) -> io::Result<Report> {
        if let Some(report) = self.terminal.take() {
            return Ok(report);
        }
        self.exchange([if stop { FINISH } else { RENEW }, 0, 0])
    }

    pub(super) fn wait_for_exit(mut self) -> bool {
        drop(self.commands.take());
        unsafe {
            WaitForSingleObject(self.child.as_raw_handle(), 5000)
                == windows_sys::Win32::Foundation::WAIT_OBJECT_0
        }
    }
}

const FINISHED_VERSION: u32 = super::WORKER_VERSION | 0x8000_0000;
const ERROR_VERSION: u32 = super::WORKER_VERSION | 0x2000_0000;

fn report_error(mut output: &File, error: &io::Error) {
    let mut frame = [0; size_of::<WorkerFrame>()];
    frame[..4].copy_from_slice(&ERROR_VERSION.to_le_bytes());
    if let Some(code) = error.raw_os_error() {
        frame[4..8].copy_from_slice(&code.to_le_bytes());
    } else {
        for (dest, byte) in frame[8..].iter_mut().zip(error.to_string().bytes()) {
            *dest = byte;
        }
    }
    let _ = output.write_all(&frame);
}

pub(super) struct Report {
    pub(super) stats: Stats,
    pub(super) finished: bool,
}

impl Report {
    fn regular(self) -> io::Result<Stats> {
        if self.finished {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(self.stats)
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        // EOF requests a drain. A standard panel may not be allowed to
        // terminate a high-integrity child; the independent lease still runs.
        drop(self.commands.take());
        unsafe {
            let handle = self.child.as_raw_handle();
            if WaitForSingleObject(handle, 350) == windows_sys::Win32::Foundation::WAIT_TIMEOUT {
                TerminateProcess(handle, 1);
            }
        }
    }
}

pub(super) struct Commands {
    #[cfg(feature = "dev-live")]
    pub(super) data: Option<super::bridge::Pipe>,
    event: Arc<OwnedHandle>,
    input: mpsc::Receiver<Message>,
    pub(super) trial: Option<Trial>,
    allowed: u8,
    attempt: u8,
    pub(super) cutoff: u64,
    lease: Lease,
    guardian: ChildStdin,
    output: File,
}
impl Commands {
    pub(super) fn event(&self) -> HANDLE {
        self.event.as_raw_handle()
    }
    pub(super) fn next(&mut self) -> io::Result<Operation> {
        let command = self
            .input
            .try_recv()
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        #[cfg(feature = "dev-live")]
        if command[0] == bridge::COMMAND
            && self
                .trial
                .and_then(|t| t.bridge)
                .is_some_and(|s| s.automatic)
        {
            return Ok(Operation::Policy(Change::decode(&command)?));
        }
        let command = &command[..11];
        if command[0] == SELECT {
            let mut trial = self
                .trial
                .filter(|t| t.live)
                .ok_or(io::ErrorKind::InvalidInput)?;
            let host = command[1];
            let ip = std::net::Ipv4Addr::new(command[3], command[4], command[5], command[6]);
            let attempt = command[2];
            let first = attempt == 0;
            if host.count_ones() != 1
                || (first && self.allowed & host == 0)
                || (!first
                    && (usize::from(attempt) > trial.strategy.layouts().len()
                        || attempt != self.attempt + 1
                        || trial.hosts != host
                        || trial.endpoint != Some(ip)))
                || !crate::client_hello::public(ip.into())
                || super::known_block_page(ip.into())
                || super::DOH_V4.contains(&ip)
            {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let pid = u32::from_le_bytes(command[7..].try_into().unwrap());
            trial.probe = Some(super::owner::probe(pid).ok_or(io::ErrorKind::PermissionDenied)?);
            self.attempt = attempt;
            self.allowed &= !host;
            trial.hosts = host;
            trial.endpoint = Some(ip);
            self.trial = Some(trial);
            return Ok(Operation::Select(trial, first));
        }
        if command[1..3] != [0, 0] {
            return Err(io::ErrorKind::InvalidData.into());
        }
        match command[0] {
            #[cfg(feature = "dev-live")]
            ALLOW
                if self
                    .trial
                    .and_then(|t| t.bridge)
                    .is_some_and(|s| s.selective && !s.automatic) =>
            {
                let ip = std::net::Ipv4Addr::from(<[u8; 4]>::try_from(&command[3..7]).unwrap());
                let ttl = u32::from_le_bytes(command[7..].try_into().unwrap());
                Ok(Operation::Allow(ip, ttl))
            }
            #[cfg(feature = "dev-live")]
            ARM_DNS if self.trial.and_then(|t| t.bridge).is_some_and(|s| s.selective && s.automatic) => {
                let sent = u64::from_le_bytes(command[3..].try_into().unwrap());
                if sent & watchdog::ARM_DNS != 0 || !authorized() {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                self.guardian.write_all(&(sent | watchdog::ARM_DNS).to_le_bytes())?;
                // Reuse the ordinary empty bridge reply. This only confirms
                // delivery; NrptEffective is signaled by the guardian alone.
                Ok(Operation::Renew)
            }
            FINISH if self.trial.is_some() => Ok(Operation::Finish),
            RENEW => {
                // Forward only pulses processed by the packet loop. Neither
                // a queued pipe write nor clearing counters extends a lease.
                let sent = u64::from_le_bytes(command[3..].try_into().unwrap());
                let old = self.lease.expires;
                let end = self
                    .lease
                    .pulse(sent, now())
                    .ok_or(io::ErrorKind::TimedOut)?;
                if !DEADLINES.advance(old, end) {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                self.guardian.write_all(&command[3..])?;
                Ok(Operation::Renew)
            }
            _ => Err(io::ErrorKind::InvalidData.into()),
        }
    }
    #[cfg(feature = "dev-live")]
    pub(super) fn bridge_reply(
        &self,
        counts: super::bridge::Counts,
        finished: bool,
        feedback: Option<Feedback>,
    ) -> io::Result<()> {
        let mut frame = [0; super::bridge::FRAME_SIZE];
        if let Some(reply) = feedback {
            reply.encode(&mut frame[bridge::COUNTS_END..])?;
        }
        let version = super::bridge::VERSION | if finished { 0x8000_0000 } else { 0 };
        for (n, dest) in std::iter::once(version).chain(counts).zip(frame.as_chunks_mut::<4>().0) {
            *dest = n.to_le_bytes();
        }
        (&self.output).write_all(&frame)
    }

    pub(super) fn reply(
        &self,
        stats: [u32; 5],
        discovery: [u32; 3],
        dns: [u32; 2],
        packets: [u32; 3],
        hops: Option<[u8; 2]>,
    ) -> io::Result<()> {
        let frame = worker_frame(stats, discovery, dns, packets, hops);
        (&self.output).write_all(&frame)
    }

    pub(super) fn finished(
        &self,
        stats: [u32; 5],
        packets: [u32; 3],
        hops: Option<[u8; 2]>,
    ) -> io::Result<()> {
        let mut frame = worker_frame(stats, [0; 3], [0; 2], packets, hops);
        frame[..4].copy_from_slice(&FINISHED_VERSION.to_le_bytes());
        (&self.output).write_all(&frame)
    }
}

static DEADLINES: Deadlines = Deadlines::new();
pub(super) fn authorized() -> bool {
    now() < DEADLINES.expires()
}
pub(super) fn revoke() {
    DEADLINES.revoke();
}

pub(super) fn worker(id: u128, panel_pid: u32) -> io::Result<()> {
    let (live, temporary) = (true, true);
    // Bound a launch abandoned before START as well as the active lease.
    let startup = now() + 4000;
    DEADLINES.advance(0, startup);
    DEADLINES.acknowledge(startup);
    thread::Builder::new().spawn(|| {
        loop {
            let wait = DEADLINES.expires().saturating_sub(now());
            if wait == 0 {
                unsafe {
                    TerminateProcess(GetCurrentProcess(), 1);
                }
                std::process::abort();
            }
            thread::sleep(Duration::from_millis(wait.min(250)));
        }
    })?;
    let install = divert::Installation::for_worker(live, temporary)?;
    let (panel, mut reader, output) = launch::connect(id, &install.panel, panel_pid)?;
    let mut command = [0; 11];
    reader.read_exact(&mut command)?;
    let sent = u64::from_le_bytes(command[3..].try_into().unwrap());
    #[cfg(feature = "dev-live")]
    let bridge = live && temporary && command[0] == START_BRIDGE;
    #[cfg(feature = "dev-live")]
    if bridge {
        command[0] = START_TEMPORARY;
    }
    let mut trial = match command[..3] {
        [START, 0, 0] if !live => None,
        [START_TRIAL, seconds, hosts] if !live => Some(Trial::new(seconds, hosts, false)?),
        [mode, seconds, hosts]
            if live
                && mode
                    == if temporary {
                        START_TEMPORARY
                    } else {
                        START_LIVE
                    } =>
        {
            let (strategy, hosts) = super::packet::Strategy::decode(hosts);
            let mut t = Trial::new(seconds, hosts, true)?;
            t.strategy = strategy;
            t.temporary = temporary;
            let mut end = [0; 8];
            reader.read_exact(&mut end)?;
            t.deadline = u64::from_le_bytes(end);
            t.pid = unsafe {
                windows_sys::Win32::System::Threading::GetProcessId(panel.as_raw_handle())
            };
            t.controller_start = super::owner::creation(panel.as_raw_handle())
                .ok_or(io::ErrorKind::PermissionDenied)?;
            if t.pid == 0 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            Some(t)
        }
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    #[cfg(feature = "dev-live")]
    let data = if bridge {
        let t = trial
            .as_mut()
            .filter(|t| t.hosts == 15)
            .ok_or(io::ErrorKind::InvalidData)?;
        t.bridge = Some(super::bridge::Spec::read(&mut reader)?);
        Some(super::bridge::Pipe::client(id, t.pid)?)
    } else {
        None
    };
    #[cfg(feature = "dev-live")]
    let selective = trial.and_then(|t| t.bridge).is_some_and(|s| s.selective);
    #[cfg(not(feature = "dev-live"))]
    let selective = false;
    #[cfg(feature = "dev-live")]
    let automatic = trial.and_then(|t| t.bridge).is_some_and(|s| s.automatic);
    #[cfg(not(feature = "dev-live"))]
    let automatic = false;
    #[cfg(feature = "desktop")]
    if !automatic || !selective || !temporary || !live {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let allowed = trial.map_or(0, |t| t.hosts);
    let mut lease = Lease::start(sent, now()).ok_or(io::ErrorKind::TimedOut)?;
    let cutoff = if let Some(t) = trial.as_mut().filter(|t| t.live) {
        t.hosts = 0;
        if !selective && t.deadline.saturating_sub(sent) > u64::from(t.seconds) * 1000 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        lease =
            Lease::for_mode(sent, now(), t.deadline, selective, automatic).ok_or(io::ErrorKind::TimedOut)?;
        t.deadline
    } else {
        trial.map_or(u64::MAX, |t| sent + u64::from(t.seconds) * 1000)
    };
    if now() >= startup {
        return Err(io::ErrorKind::TimedOut.into());
    }
    if !DEADLINES.advance(startup, lease.expires) {
        return Err(io::Error::new(io::ErrorKind::AlreadyExists, "busy: worker lease"));
    }
    DEADLINES.acknowledge(lease.expires);
    let _guard = exclusive()?;
    require_no_legacy_device()?;
    if temporary {
        divert::require_absent()?;
    } else {
        divert::device_access()?;
    }
    let hard_stop = lease.cutoff();
    let mut acknowledgements =
        Lease::for_mode(sent, now(), hard_stop, selective, automatic).ok_or(io::ErrorKind::TimedOut)?;
    let (guardian, mut replies) = watchdog::arm(
        &install.exe,
        sent,
        live,
        temporary,
        hard_stop,
        selective,
        automatic,
    )
    .inspect_err(|e| report_error(&output, e))?;
    if !authorized() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    thread::Builder::new().spawn(move || {
        let mut stamp = [0; 8];
        while replies.read_exact(&mut stamp).is_ok() {
            let Some(end) = acknowledgements.pulse(u64::from_le_bytes(stamp), now()) else {
                break;
            };
            DEADLINES.acknowledge(end);
        }
        revoke();
    })?;
    let raw = unsafe { CreateEventW(null(), 0, 0, null()) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    let event = Arc::new(unsafe { OwnedHandle::from_raw_handle(raw) });
    let signal = event.clone();
    // Pin the same stop-only object while the guardian owns the session.
    // The command reader must not depend on a responsive packet loop or
    // look up a potentially reused name after the controller disappears.
    #[cfg(feature = "desktop")]
    let control_stop = watchdog::open_marker(watchdog::STOP_EVENT)?;
    let (tx, input) = mpsc::sync_channel(1);
    thread::Builder::new().spawn(move || {
        while reader.read_exact(&mut command).is_ok() {
            let mut message = [0u8; size_of::<Message>()];
            message[..11].copy_from_slice(&command);
            #[cfg(feature = "dev-live")]
            if command[0] == bridge::COMMAND
                && (!automatic || reader.read_exact(&mut message[11..]).is_err())
            {
                break;
            }
            if tx.send(message).is_err() {
                return;
            }
            unsafe {
                SetEvent(signal.as_raw_handle());
            }
        }
        // The L3 loop also watches pipe EOF; wake it for a cooperative drain.
        // Without renewals both independent hard deadlines still apply.
        #[cfg(feature = "desktop")]
        unsafe {
            SetEvent(control_stop.as_raw_handle());
        }
        #[cfg(feature = "dev-live")]
        if !bridge {
            revoke();
        }
        #[cfg(not(feature = "dev-live"))]
        revoke();
        drop(tx);
        unsafe {
            SetEvent(signal.as_raw_handle());
        }
    })?;
    let mut commands = Commands {
        #[cfg(feature = "dev-live")]
        data,
        event,
        input,
        trial,
        allowed,
        attempt: 0,
        cutoff,
        lease,
        guardian,
        output,
    };
    divert::run(&mut commands, &install).inspect_err(|e| report_error(&commands.output, e))
}
