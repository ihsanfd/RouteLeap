// SPDX-License-Identifier: AGPL-3.0-only
//! Offline by default. A separate, explicit Windows build admits a bounded live trial.
use super::packet::Strategy;
use std::io;

const USAGE: &str = "routeleap split-test --check\nrouteleap split-test --seconds 10..90 [--host www.mozilla.org] [--host www.microsoft.com]\nYalnız yalıtılmış Windows / Isolated Windows only. TCP 443.\nHedef yoksa yalnız dinler / No hosts: passive only. Ctrl+C, Ctrl+Alt+F10.";
use super::DIAGNOSTIC_HOSTS as HOSTS;

#[cfg(all(windows, feature = "dev-live"))]
mod live;
#[cfg(all(windows, feature = "dev-live"))]
pub use live::{Outcome, Probes, compare};
#[cfg(all(windows, feature = "dev-live"))]
pub use live::tunnel_test;
#[cfg(all(windows, feature = "desktop"))]
pub use live::{Desktop, cleanup_ready, desktop_ready, reconcile, run_desktop};

/// The controller chooses the next generation only after the previous one has drained.
#[cfg(all(windows, feature = "dev-live"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DesktopIssue {
    Port,
    Network,
    Cleanup,
    Access,
    Uncertain,
    RollbackUnconfirmed,
    HttpsAccess,
    DnsReadiness,
    DnsActivation,
    PhysicalDns,
    Ipv4Required,
}

#[cfg(all(windows, feature = "dev-live"))]
impl std::fmt::Display for DesktopIssue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
#[cfg(all(windows, feature = "dev-live"))]
impl std::error::Error for DesktopIssue {}

// Preserve the first operation error. Cleanup is a separate admission gate;
// it must neither erase the cause nor be mistaken for a successful rollback.
#[cfg(all(windows, feature = "dev-live"))]
#[derive(Debug)]
pub struct IncompleteCleanup(pub io::Error);

#[cfg(all(windows, feature = "dev-live"))]
impl std::fmt::Display for IncompleteCleanup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("session cleanup unconfirmed")
    }
}
#[cfg(all(windows, feature = "dev-live"))]
impl std::error::Error for IncompleteCleanup {}

/// Readiness of the current Discord-relevant routing policy, not reachability.
#[cfg(all(windows, feature = "dev-live"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DiscordPolicy {
    #[default]
    Pending,
    Applied,
    TargetUntil(std::time::Instant),
    Exception,
    Unavailable,
}

/// Aggregate observations from the last heartbeat. No names, paths, addresses
/// or packet contents cross the desktop reporting boundary.
#[cfg(all(windows, feature = "dev-live"))]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct SessionStats {
    pub health: crate::routing::Connectivity,
    pub dns_ready: bool,
    dns_generation: u64,
    pub discord_policy: DiscordPolicy,
    policy_revision: (u64, u64, u64),
    pub rules: usize,
    pub tx: u64,
    pub rx: u64,
    pub direct_out: u64,
    pub reconnects: u32,
    pub peak_flows: u32,
    pub drops: u64,
    pub ipc_errors: u64,
    pub ipc_in_us: [u32; 4],
    pub udp: [u32; 2],
    pub oversize: [u32; 2],
    pub rekeys: u64,
}

#[cfg(all(windows, feature = "dev-live"))]
impl SessionStats {
    /// A copied heartbeat cannot outlive the guardian's effective policy.
    pub fn dns_current(&self) -> bool {
        self.dns_ready && live::dns_current(self.dns_generation)
    }

    /// Reject a heartbeat captured before a preference, network or alias change.
    pub fn discord_policy_current(self) -> DiscordPolicy {
        self.dispatch_policy(
            crate::routing::discord_revisions(),
            self.dns_current(),
            std::time::Instant::now(),
        )
    }

    fn dispatch_policy(
        &self,
        revision: (u64, u64, u64),
        effective: bool,
        now: std::time::Instant,
    ) -> DiscordPolicy {
        if self.policy_revision != revision || !effective {
            return DiscordPolicy::Pending;
        }
        match self.discord_policy {
            DiscordPolicy::TargetUntil(end) if now >= end => DiscordPolicy::Pending,
            DiscordPolicy::TargetUntil(_) => DiscordPolicy::Applied,
            policy => policy,
        }
    }
}


#[derive(Clone, Copy)]
pub(super) struct Trial {
    #[cfg(all(windows, feature = "dev-live"))]
    pub(super) bridge: Option<super::bridge::Spec>,
    pub(super) seconds: u8,
    pub(super) hosts: u8,
    pub(super) strategy: Strategy,
    #[cfg_attr(not(any(windows, test)), allow(dead_code))]
    pub(super) live: bool,
    #[cfg(windows)]
    pub(super) temporary: bool,
    #[cfg(windows)]
    pub(super) deadline: u64,
    #[cfg(any(windows, test))]
    pub(super) pid: u32,
    #[cfg(windows)]
    pub(super) controller_start: u64,
    #[cfg(windows)]
    pub(super) probe: Option<(u32, u64)>,
    #[cfg(any(windows, test))]
    pub(super) endpoint: Option<std::net::Ipv4Addr>,
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, USAGE)
}

impl Trial {
    pub(super) fn new(seconds: u8, hosts: u8, live: bool) -> io::Result<Self> {
        if live {
            if !cfg!(all(windows, feature = "dev-live"))
                || !(10..=60).contains(&seconds)
                || hosts >= (1 << HOSTS.len())
            {
                return Err(invalid());
            }
        } else if !(10..=90).contains(&seconds) || hosts >= 4 {
            return Err(invalid());
        }
        Ok(Self {
            seconds,
            hosts,
            strategy: Strategy::default(),
            #[cfg(all(windows, feature = "dev-live"))]
            bridge: None,
            live,
            #[cfg(windows)]
            temporary: false,
            #[cfg(any(windows, test))]
            pid: 0,
            #[cfg(windows)]
            controller_start: 0,
            #[cfg(windows)]
            probe: None,
            #[cfg(any(windows, test))]
            endpoint: None,
            #[cfg(windows)]
            deadline: 0,
        })
    }

    fn parse(args: &[String], live: bool) -> io::Result<Self> {
        let mut seconds = None;
        let mut hosts = 0;
        for pair in args.chunks(2) {
            let [key, value] = pair else {
                return Err(invalid());
            };
            match key.as_str() {
                "--seconds" if seconds.is_none() && value.bytes().all(|b| b.is_ascii_digit()) => {
                    seconds = Some(value.parse().map_err(|_| invalid())?);
                }
                "--host" => {
                    let i = HOSTS
                        .iter()
                        .position(|h| h.eq_ignore_ascii_case(value))
                        .ok_or_else(invalid)?;
                    if hosts & (1 << i) != 0 {
                        return Err(invalid());
                    }
                    hosts |= 1 << i;
                }
                _ => return Err(invalid()),
            }
        }
        Self::new(
            match seconds {
                Some(value) => value,
                None if live => 60,
                None => return Err(invalid()),
            },
            hosts,
            live,
        )
    }

    pub(super) fn accepts(self, sni: &[u8]) -> bool {
        HOSTS.iter().enumerate().any(|(i, host)| {
            self.hosts & (1 << i) != 0 && sni.eq_ignore_ascii_case(host.as_bytes())
        })
    }
}

pub fn run(args: &[String]) -> io::Result<()> {
    if matches!(args, [arg] if arg == "--help" || arg == "-h") {
        println!("{USAGE}");
        #[cfg(all(windows, feature = "dev-live"))]
        println!(
            "routeleap split-test --dev-live [--disorder] --check\nrouteleap split-test --dev-live [--temporary-driver] [--disorder] [--seconds 10..60] [--host NAME]...\n--disorder: ters sıra / reverse order: 2-byte, SNI, 2-byte + SNI\nVarsayılan / Default: 60 s. İzinli / Allowed: {}",
            HOSTS.join(", ")
        );
        return Ok(());
    }
    let check = matches!(args, [arg] if arg == "--check");
    let trial = if check {
        None
    } else {
        Some(Trial::parse(args, false)?)
    };
    #[cfg(windows)]
    let pinned = super::launch::pins().is_ok();
    #[cfg(not(windows))]
    let pinned = false;
    if let Some(t) = trial {
        let mode = if t.hosts == 0 { "passive" } else { "split" };
        println!("mode={mode} seconds={}", t.seconds);
        for host in HOSTS {
            if t.accepts(host.as_bytes()) {
                println!("sni={host}");
            }
        }
    }
    if check || !pinned {
        println!(
            "build=offline-only live=false helper_pins_configured={pinned} driver_access=not_attempted"
        );
        if check {
            return Ok(());
        }
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "İmzalı yardımcıya bağlı yalıtılmış Windows derlemesi gerekli / Requires a pinned, signed isolated Windows build",
        ));
    }
    #[cfg(windows)]
    return console::measure(trial.ok_or_else(invalid)?);
    #[cfg(not(windows))]
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(windows)]
pub(super) mod inventory;

#[cfg(windows)]
pub(super) use console::cancelled;

#[cfg(windows)]
pub(super) mod console {
    use super::super::{standard_user, supervisor::Worker};
    use super::inventory::{Snapshot, wfp::Engine};
    use super::{Trial, io};
    use std::{
        io::{IsTerminal, Write},
        sync::atomic::{AtomicBool, Ordering},
        thread,
        time::{Duration, Instant},
    };
    use windows_sys::Win32::System::Console::{
        CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT,
        SetConsoleCtrlHandler,
    };

    static CANCEL: AtomicBool = AtomicBool::new(false);
    static CLOSED: AtomicBool = AtomicBool::new(false);
    pub(in crate::automatic) fn cancelled() -> bool {
        CANCEL.load(Ordering::Acquire)
    }

    pub(in crate::automatic) fn ready(engine: &Engine) -> io::Result<Snapshot> {
        let snapshot = engine.snapshot().map_err(io::Error::other)?;
        if snapshot.passive_count() != 4 || snapshot.filters.len() != 4 {
            return Err(io::Error::other("WinDivert filter baseline ambiguous"));
        }
        engine
            .confirm_present(&snapshot)
            .map_err(io::Error::other)?;
        Ok(snapshot)
    }

    pub(in crate::automatic) fn released(
        engine: &Engine,
        before: &Snapshot,
        start: Instant,
    ) -> io::Result<Duration> {
        let mut remaining = engine.snapshot().map_err(io::Error::other)?;
        if remaining
            .filters
            .iter()
            .any(|f| !before.filters.contains(f))
        {
            return Err(io::Error::other("unexpected filter after worker exit"));
        }
        loop {
            if start.elapsed() > Duration::from_secs(5) {
                return Err(io::ErrorKind::TimedOut.into());
            }
            if remaining.filters.is_empty() {
                engine
                    .confirm_missing(before, &remaining)
                    .map_err(io::Error::other)?;
                let bound = start.elapsed();
                if bound > Duration::from_secs(5) {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                thread::sleep(Duration::from_millis(250));
                if !engine
                    .snapshot()
                    .map_err(io::Error::other)?
                    .filters
                    .is_empty()
                {
                    return Err(io::Error::other("filters reappeared"));
                }
                return Ok(bound);
            }
            thread::sleep(Duration::from_millis(50));
            let next = engine.snapshot().map_err(io::Error::other)?;
            if next.filters.iter().any(|f| !remaining.filters.contains(f)) {
                return Err(io::Error::other("WinDivert filter changed during release"));
            }
            engine
                .confirm_missing(&remaining, &next)
                .map_err(io::Error::other)?;
            remaining = next;
        }
    }
    unsafe extern "system" fn cancel(event: u32) -> i32 {
        if !matches!(
            event,
            CTRL_C_EVENT
                | CTRL_BREAK_EVENT
                | CTRL_CLOSE_EVENT
                | CTRL_LOGOFF_EVENT
                | CTRL_SHUTDOWN_EVENT
        ) {
            return 0;
        }
        CANCEL.store(true, Ordering::Release);
        // Windows ends the process as soon as a close handler returns.
        if !matches!(event, CTRL_C_EVENT | CTRL_BREAK_EVENT) {
            let stop = Instant::now() + Duration::from_secs(4);
            while !CLOSED.load(Ordering::Acquire) && Instant::now() < stop {
                thread::sleep(Duration::from_millis(20));
            }
        }
        1
    }

    pub(super) struct Handler;
    impl Drop for Handler {
        fn drop(&mut self) {
            unsafe {
                CLOSED.store(true, Ordering::Release);
                SetConsoleCtrlHandler(Some(cancel), 0);
            }
        }
    }

    pub(super) fn handler() -> io::Result<Handler> {
        CANCEL.store(false, Ordering::Release);
        CLOSED.store(false, Ordering::Release);
        if unsafe { SetConsoleCtrlHandler(Some(cancel), 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Handler)
    }

    pub(super) fn measure(trial: Trial) -> io::Result<()> {
        if !io::stdin().is_terminal() || !io::stdout().is_terminal() || !standard_user() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        println!(
            "Yalnız çevrimdışı. Tüm uygulamalardan TCP açılışları görülebilir.\nOffline only. TCP openings across apps may be visible.\nDurdur / Stop: Ctrl+C, Ctrl+Alt+F10. Başlat / Start: E or Y + Enter"
        );
        io::stdout().flush()?;
        let mut input = String::new();
        io::stdin().read_line(&mut input)?;
        if !matches!(input.trim(), "E" | "e" | "Y" | "y") {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let _handler = handler()?;
        // The guest inventory independently requires local-only connectivity.
        let engine = Engine::open().map_err(io::Error::other)?;
        if !engine
            .snapshot()
            .map_err(io::Error::other)?
            .filters
            .is_empty()
        {
            return Err(io::Error::other("WinDivert filters present before run"));
        }
        let mut worker = Worker::start(Some(trial), &cancelled)?;
        // Include the last successful exchange, not just the time after
        // a blocked read notices a hotkey or a dead worker.
        let mut origin = Instant::now();
        let before = ready(&engine);
        let mut last = None;
        let result = loop {
            let stop = cancelled() || before.is_err();
            let sent = Instant::now();
            let report = match worker.sample(stop) {
                Ok(report) => report,
                Err(error) => break Err(error),
            };
            last = Some(report.stats);
            if report.finished {
                break Ok(());
            }
            if stop {
                break Err(io::ErrorKind::InvalidData.into());
            }
            origin = sent;
            thread::sleep(Duration::from_millis(250));
        };
        let exited = worker.wait_for_exit();
        let release = before.and_then(|snapshot| released(&engine, &snapshot, origin));
        println!(
            "worker_exited={exited} drain_confirmed={} driver_stop=not_requested",
            result.is_ok()
        );
        if let Some(stats) = last {
            let [received, two, three] = stats.packets;
            let segments = 2 * u64::from(two) + 3 * u64::from(three);
            let sample = if result.is_ok() { "final" } else { "last_ack" };
            println!(
                "sample={sample} received={received} split2={two} split3={three} submitted_segments={segments} resets={}",
                stats.resets
            );
        } else {
            println!("sample=unavailable");
        }
        match &release {
            Ok(bound) => println!(
                "wfp_release_upper_ms={}",
                bound.as_nanos().div_ceil(1_000_000)
            ),
            Err(error) => println!("wfp_release=unverified ({error})"),
        }
        if !exited {
            return Err(io::ErrorKind::TimedOut.into());
        }
        release?;
        result
    }
}
