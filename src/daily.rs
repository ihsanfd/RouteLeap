// SPDX-License-Identifier: AGPL-3.0-only
//! One controller owns admission, cancellation, teardown and the next deadline.
//! Window messages are commands, never the clock that drives connectivity.
mod plan;
mod wake;
use crate::{automatic, doh, paths, recovery, startup as login};
use automatic::split::{self, DesktopIssue, SessionStats as Stats};
use plan::{Attempt, Fault, Gate, Link, Plan};
use routeleap::tunnel::{events::{self, Event, record}, profiles::{self, Hold, Intent, Target}};
pub(crate) use events::timeline;
use std::{
    hash::{BuildHasher, RandomState},
    io,
    net::{IpAddr, Ipv4Addr},
    sync::{Arc, Condvar, Mutex, atomic::{AtomicU64, Ordering}},
    thread::{self, JoinHandle},
    time::{Duration, SystemTime},
};
use windows_sys::Win32::{System::SystemInformation::GetTickCount64, UI::Shell::FOLDERID_ProgramFiles};

fn now() -> u64 { unsafe { GetTickCount64() } }
static RESUMES: AtomicU64 = AtomicU64::new(0);

pub(crate) fn resumed() {
    wake::resume(now());
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum State {
    #[default]
    Off, Starting, Active, Stopping, Waiting, Retrying, Blocked, Failed,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Snapshot {
    pub state: State,
    pub error: Option<io::ErrorKind>,
    pub failure: Failure,
    pub session: Stats,
    pub wanted: bool,
    pub generation: u64,
    pub retry_secs: Option<u64>,
    pub last_success: Option<SystemTime>,
    pub last_success_generation: u64,
    pub last_os_error: Option<i32>,
    pub last_error: Option<(u64, u64, io::ErrorKind, Failure)>,
    pub reconciliation: Option<bool>,
    pub checks: routeleap::doctor::NetworkChecks,
    pub recent: bool,
    pub outage_secs: u64,
    pub manually_stopped: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Failure {
    #[default]
    Other,
    WireSock,
    Nrpt,
    Busy,
    Helper,
    Protocol,
    Driver,
    Cleanup,
    Profile,
    ServiceStopped,
    Storage,
    Access,
    Uncertain,
    RollbackUnconfirmed,
    HttpsAccess,
    FilterInventory,
    DnsReadiness,
    DnsActivation,
    PhysicalDns,
    Ipv4Required,
    TunnelPort,
    NetworkChange,
}

fn issue(error: &io::Error) -> Option<DesktopIssue> {
    error.get_ref()?.downcast_ref::<DesktopIssue>().copied()
}

pub(crate) fn classify(error: &io::Error) -> Failure {
    match issue(error) {
        Some(DesktopIssue::Port) => return Failure::TunnelPort,
        Some(DesktopIssue::Network) => return Failure::NetworkChange,
        Some(DesktopIssue::Cleanup) => return Failure::Cleanup,
        Some(DesktopIssue::RollbackUnconfirmed) => return Failure::RollbackUnconfirmed,
        Some(DesktopIssue::Access) => return Failure::Access,
        Some(DesktopIssue::HttpsAccess) => return Failure::HttpsAccess,
        Some(DesktopIssue::Uncertain) => return Failure::Uncertain,
        Some(DesktopIssue::DnsReadiness) => return Failure::DnsReadiness,
        Some(DesktopIssue::DnsActivation) => return Failure::DnsActivation,
        Some(DesktopIssue::PhysicalDns) => return Failure::PhysicalDns,
        Some(DesktopIssue::Ipv4Required) => return Failure::Ipv4Required,
        _ => (),
    }
    let message = error.to_string().to_ascii_lowercase();
    if error.raw_os_error() == Some(1306) {
        Failure::Protocol
    } else if matches!(error.raw_os_error(), Some(1058 | 1062)) {
        Failure::ServiceStopped
    } else if message.contains("wiresock") {
        Failure::WireSock
    } else if message.contains("nrpt") || message.contains("dns policy") {
        Failure::Nrpt
    } else if message.contains("busy") {
        Failure::Busy
    } else if message.contains("helper") || message.contains("routeleap service") || error.raw_os_error() == Some(1060) {
        Failure::Helper
    } else if message.contains("wfp") || message.contains("filter inventory") {
        Failure::FilterInventory
    } else if message.contains("driver") || message.contains("windivert") {
        Failure::Driver
    } else if error.kind() == io::ErrorKind::AlreadyExists {
        Failure::Busy
    } else {
        Failure::Other
    }
}

fn fault(error: io::Error) -> Fault {
    use io::ErrorKind::*;
    let unfinished = error
        .get_ref()
        .and_then(|s| s.downcast_ref::<split::IncompleteCleanup>());
    let error = unfinished.map_or(&error, |cleanup| &cleanup.0);
    let failure = classify(error);
    let kind = error.kind();
    let state = if matches!(failure, Failure::DnsReadiness | Failure::DnsActivation)
        && kind != PermissionDenied
    {
        State::Retrying
    } else if matches!(
        failure,
        Failure::ServiceStopped
            | Failure::Protocol
            | Failure::WireSock
            | Failure::Driver
            | Failure::Busy
            | Failure::Nrpt
            | Failure::Cleanup
            | Failure::Access
            | Failure::HttpsAccess
            | Failure::Uncertain
            | Failure::RollbackUnconfirmed
    ) || matches!(
        kind,
        PermissionDenied | InvalidInput | InvalidData | Unsupported
    ) || error.raw_os_error() == Some(1060)
    {
        State::Blocked
    } else if matches!(kind, NotConnected | NetworkUnreachable | NetworkDown | HostUnreachable | AddrNotAvailable) {
        State::Waiting
    } else {
        State::Retrying
    };
    Fault {
        kind,
        failure,
        state,
        os: error.raw_os_error(),
        cleanup: unfinished.is_some(),
    }
}

fn profile_error(error: io::Error) -> Fault {
    if matches!(error.raw_os_error(), Some(32 | 33))
        || matches!(
            error.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::NotFound
        )
    {
        Fault {
            state: State::Retrying,
            failure: Failure::Profile,
            os: error.raw_os_error(),
            kind: error.kind(),
            cleanup: false,
        }
    } else {
        Fault::blocked_error(&error, Failure::Profile)
    }
}

fn peer_addresses(host: &str) -> io::Result<Vec<IpAddr>> {
    // An invalid DNS response is a resolver failure, not a corrupt profile.
    doh::lookup_v4(host).map(|a| a.addresses).map_err(|e| match e.kind() {
        io::ErrorKind::InvalidData | io::ErrorKind::NotFound => io::ErrorKind::AddrNotAvailable.into(),
        _ => e,
    })
}

fn resolve(host: &str) -> io::Result<Ipv4Addr> {
    peer_addresses(host)?.into_iter().find_map(|ip| match ip {
        IpAddr::V4(v4) if !automatic::known_block_page(ip) => Some(v4),
        _ => None,
    }).ok_or(io::ErrorKind::AddrNotAvailable.into())
}

fn verify_cleanup(repair: bool) -> io::Result<()> {
    if repair {
        split::reconcile()?;
    }
    split::cleanup_ready()
}

#[derive(Default)]
struct Controller {
    plan: Mutex<Plan>,
    changed: Condvar,
}

impl Controller {
    fn lock(&self) -> std::sync::MutexGuard<'_, Plan> {
        self.plan.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn next(&self) -> Option<Attempt> {
        let mut plan = self.lock();
        let mut resumes = RESUMES.load(Ordering::Acquire);
        let mut candidate = None;
        while !plan.exit {
            let time = now();
            if let Some(attempt) = plan.begin(time) { return Some(attempt); }
            if plan.paused() {
                // Read only local state after rollback. An interface notification
                // alone (including our own cleanup) must not reinstall the rule.
                drop(plan);
                let current = automatic::route_state();
                let online = automatic::network_ready().is_ok();
                plan = self.lock();
                let epoch = RESUMES.load(Ordering::Acquire);
                if !plan.paused() || resumes != epoch {
                    // Time asleep cannot prove a replacement route was stable.
                    candidate = None;
                    resumes = epoch;
                    continue;
                }
                let old = *plan.routes.get_or_insert(current);
                // Never count an interface broadcast, a transient withdrawal
                // or a v6 addition on the same link as a stable new path.
                let changed = if online && old.requires_restart(current) {
                    let (route, since) = candidate.get_or_insert((current, time));
                    if *route != current {
                        *route = current;
                        *since = time;
                    }
                    time.saturating_sub(*since) >= 3_000
                } else {
                    candidate = None;
                    false
                };
                if plan.network_returned(time, changed, online) {
                    routeleap::doctor::refresh_network();
                    record(Event::Network, plan.view.generation, 1);
                    continue;
                }
                plan = self.changed.wait_timeout(plan, Duration::from_secs(3))
                    .unwrap_or_else(|e| e.into_inner()).0;
                continue;
            }
            plan = match plan.due {
                Some(due) => {
                    let mut wait = due.saturating_sub(time);
                    if wait > 1_000 && plan.monitoring() {
                        // DHCP can change only DNS, and a router can regain its
                        // uplink without a route notification. Read local state
                        // outside the lock, including once just after cleanup.
                        let old = plan.routes;
                        drop(plan);
                        let (changed, link) = if automatic::network_ready().is_ok() {
                            let current = automatic::route_state();
                            let changed = old.is_some_and(|r| r.requires_restart(current));
                            (changed, Link::Online(current.resolver_key()))
                        } else {
                            (false, Link::Offline)
                        };
                        plan = self.lock();
                        if plan.exit || plan.due != Some(due) { continue; }
                        let sampled = now();
                        if plan.observed(sampled, changed, link) {
                            let id = plan.view.generation;
                            drop(plan);
                            routeleap::doctor::network_changed();
                            record(Event::Network, id, 1);
                            plan = self.lock();
                            continue;
                        }
                        let poll = if link == Link::Offline { 1_000 } else { 3_000 };
                        wait = due.saturating_sub(sampled).min(poll);
                    }
                    self.changed.wait_timeout(plan, Duration::from_millis(wait))
                        .unwrap_or_else(|e| e.into_inner()).0
                }
                None => self.changed.wait(plan).unwrap_or_else(|e| e.into_inner()),
            };
        }
        None
    }

    fn attempt(&self, a: &mut Attempt) -> Result<(), Fault> {
        let checked = a.preflight(|repair| {
            automatic::service_ready()?;
            verify_cleanup(repair)
        })?;
        if checked {
            let mut plan = self.lock();
            if !plan.current(a) {
                return Ok(());
            }
            plan.view.reconciliation = Some(true);
            drop(plan);
            record(Event::Cleanup, a.id, 1);
        }
        if a.cancelled() { return Ok(()); }
        // Until the first admission, recheck the authority for a delayed
        // launch. An update never inherits login's legacy migration rights.
        let saved = match a.source {
            Some(source) => {
                let mode = source.mode().map_err(fault)?;
                let Some(read) = source.decision(mode, a.target.is_some()) else {
                    return Ok(());
                };
                read
            }
            None => profiles::saved(),
        }
        .map_err(profile_error)?;
        let Some(target) = saved.target else {
            let mut plan = self.lock();
            if plan.current(a) {
                plan.cancel(true);
            }
            return Ok(());
        };
        if a.target.is_some_and(|requested| requested != target) {
            return Err(Fault::blocked(io::ErrorKind::InvalidData, Failure::Profile));
        }
        if !self.lock().bind(a, target) {
            return Ok(());
        }
        let late = a.target.is_none();
        a.target = Some(target);
        if let Some(hold) = saved.hold
            && a.release != Some(hold)
        {
            a.from_disk = true;
            return Err(Fault::blocked(io::ErrorKind::Other, Failure::held(hold)));
        }
        if late && startup(None).unwrap_or(false) && recovery::arm_late(&a.stop).is_err() {
            record(Event::GuardFailed, a.id, 1);
        }
        if a.cancelled() { return Ok(()); }
        profiles::target_ready(target).map_err(profile_error)?;
        automatic::service_ready().map_err(fault)?;
        record(Event::ServiceReady, a.id, 1);
        if a.gate == Gate::Check { split::desktop_ready().map_err(fault)?; }
        if let Err(error) = automatic::network_ready() {
            // Remember the failed admission check even if Windows reports
            // Internet again before the controller enters its first wait.
            let mut plan = self.lock();
            if plan.current(a) { plan.link = Some(Link::Offline); }
            return Err(fault(error));
        }
        if a.cancelled() {
            return Ok(());
        }
        if let Some(hold) = saved.hold {
            // Profile/service availability may have delayed this attempt
            // past a previous successful preflight. Require current proof.
            if !checked && matches!(hold, Hold::Rollback | Hold::Cleanup) {
                a.gate = Gate::Reconcile;
                a.repair = false;
                a.preflight(verify_cleanup)?;
            }
            let released = profiles::safety(saved, None)
                .map_err(|e| Fault::blocked_error(&e, Failure::Storage))?;
            if !released.permits(target) {
                return Err(Fault::blocked(io::ErrorKind::Interrupted, Failure::Profile));
            }
        }
        let routes = automatic::route_state();
        let resolver_key = routes.resolver_key();
        if !self.lock().admitted(a, routes, resolver_key) {
            return Ok(());
        }
        if a.cancelled() {
            return Ok(());
        }
        doh::prewarm();
        let result = split::run_desktop(split::Desktop {
            target, port: a.port, resolve, peer_addresses, fallback: doh::fallback, prewarm: doh::prewarm,
            stop: &a.stop, resumes: &RESUMES,
            publish: &|sample| {
                let mut plan = self.lock();
                let Some(stats) = sample else {
                    plan.draining(a, now());
                    return;
                };
                if !plan.current(a) {
                    return;
                }
                let health = stats.health;
                let old = plan.view.session.health;
                let changed = health.proof.is_some() && health.proof != old.proof;
                let proof = if health.proof == old.proof && health.proof.is_some() {
                    plan.view.last_success
                } else {
                    health.proof.and_then(|t| SystemTime::now().checked_sub(t.elapsed()))
                };
                let recovered = plan.publish(a, now(), proof, stats);
                drop(plan);
                if !a.cancelled() && (recovered || changed) {
                    record(Event::Verified, a.id, u64::from(recovered));
                }
                if !a.cancelled() && health.last_failure != old.last_failure && let Some(check) = health.last_failure {
                    record(Event::CheckFailed, a.id, check.outcome as u64);
                }
            },
        });
        if result.as_ref().is_err_and(|e| issue(e) == Some(DesktopIssue::Network)) {
            record(Event::Network, a.id, 1);
        }
        // No desktop trial has a natural end. The guardian also signals the
        // worker event on network/lease loss; only the panel cancels intent.
        match result {
            Ok(()) if a.cancelled() => Ok(()),
            Ok(()) => Err(fault(io::ErrorKind::ConnectionAborted.into())),
            Err(e) => Err(fault(e)),
        }
    }

    fn run(self: Arc<Self>) {
        let random = RandomState::new();
        while let Some(mut attempt) = self.next() {
            let id = attempt.id;
            routeleap::doctor::begin_attempt(id, attempt.retries);
            record(Event::Attempt, id, attempt.port as u64);
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.attempt(&mut attempt)));
            let failure = result.unwrap_or_else(|_| Err(Fault::blocked(io::ErrorKind::Other, Failure::Cleanup))).err();
            // Record the attempt, not the scheduling decision after reconciliation.
            if let Some(f) = failure && attempt.reportable(f) {
                record(Event::Failure, id, (f.failure as u64) << 32 | f.kind as u64);
                if f.failure == Failure::TunnelPort { record(Event::Port, id, attempt.port as u64); }
            }
            let reconciliation = attempt
                .reconcile_failure(failure, || {
                    self.lock().draining(&attempt, now());
                    record(Event::Cleanup, id, 0);
                    // A lost ARM reply must not trigger another mutation. Verify
                    // effective policy and worker release before any retry.
                    let repair = !failure.is_some_and(|f| f.failure == Failure::DnsActivation);
                    verify_cleanup(repair).is_ok()
                })
                .or_else(|| (attempt.gate == Gate::Reconcile).then_some(false));
            if reconciliation == Some(true) {
                record(Event::Cleanup, id, 1);
            }
            attempt.reconciliation = reconciliation;
            let hold = failure.and_then(|f| f.after_cleanup(reconciliation).failure.hold());
            // Persist only a newly observed safety stop, never replay a
            // recovered marker or turn a concurrent Stop back into Connect.
            let storage = if let (Some(hold), Some(target)) = (hold, attempt.target)
                && !attempt.from_disk
                && attempt.gate != Gate::Reconcile
                && self.lock().may_suspend(&attempt)
            {
                profiles::safety(
                    Intent {
                        target: Some(target),
                        hold: None,
                    },
                    Some(hold),
                )
                .err()
            } else {
                None
            };
            let time = now();
            let mut plan = self.lock();
            plan.finish(&attempt, time, failure, random.hash_one(id));
            if let Some(error) = storage
                && plan.view.wanted
            {
                plan.view.failure = Failure::Storage;
                plan.view.error = Some(error.kind());
                record(Event::Storage, id, 0);
            }
            let due = plan.due;
            let view = plan.view;
            drop(plan);
            if attempt.cancelled() { record(Event::Cancelled, id, 1); }
            routeleap::doctor::finish_connection_attempt(id, reconciliation, view.manually_stopped && !view.wanted, due.is_some());
            if view.state == State::Blocked { record(Event::Blocked, id, view.failure as u64); }
            if let Some(due) = due { record(Event::Retry, id, due.saturating_sub(time)); }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Resume { Login, Recovery, Update }

impl Resume {
    fn mode(self) -> io::Result<login::Status> {
        if self == Self::Update {
            // Same shell identity, installation and reparse checks as login.
            login::automatic("status", &installed()?)
        } else {
            status()
        }
    }

    fn decision(self, mode: login::Status, bound: bool) -> Option<io::Result<Intent>> {
        self.read(mode, |legacy| {
            if self == Self::Update || bound {
                profiles::saved()
            } else {
                profiles::intent(legacy)
            }
        })
    }

    // Only a live, committed replacement may continue with sign-in disabled.
    // Never migrate an old selected slot during that handoff.
    fn read<T>(self, mode: login::Status, load: impl FnOnce(bool) -> T) -> Option<T> {
        if self != Self::Update && mode == login::Status::Off { return None; }
        Some(load(self != Self::Update && mode == login::Status::Automatic))
    }
}


pub(crate) struct Engine {
    thread: Option<JoinHandle<()>>,
    controller: Arc<Controller>,
    _watch: wake::Watch,
}

impl Default for Engine {
    fn default() -> Self {
        let controller = Arc::new(Controller::default());
        // The offline Doctor also needs cancellation when Windows changes networks.
        let watch = wake::Watch::new(&controller);
        Self { thread: None, controller, _watch: watch }
    }
}

impl Engine {
    fn request(&mut self, target: Option<Target>, source: Option<Resume>) -> io::Result<()> {
        if self.thread.is_none() {
            let controller = self.controller.clone();
            self.thread = Some(thread::Builder::new().name("routeleap-controller".into()).spawn(move || controller.run())?);
        }
        let mut plan = self.controller.lock();
        if plan.view.generation == 0 {
            plan.view.generation = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default().as_millis() as u64;
        }
        if !plan.request(now(), target, source.is_some()) {
            return Ok(());
        }
        plan.source = source;
        let origin = match source {
            None => Event::Connect,
            Some(Resume::Login) => Event::Login,
            Some(Resume::Recovery) => Event::Recover,
            Some(Resume::Update) => Event::Update,
        };
        let id = plan.view.generation.wrapping_add(1);
        record(origin, id, 1);
        drop(plan);
        self.controller.changed.notify_one();
        if target.is_some() && recovery::register(startup(None).unwrap_or(false)).is_err() {
            record(Event::GuardFailed, id, 1);
        }
        Ok(())
    }

    pub(crate) fn start(&mut self) -> io::Result<()> {
        {
            let plan = self.controller.lock();
            if plan.exit || plan.view.wanted {
                return Ok(());
            }
        }
        let target = profiles::want_active()?;
        routeleap::doctor::refresh_network();
        self.request(Some(target), None)
    }

    pub(crate) fn update_wanted(&self) -> bool {
        // Never query Windows under the controller lock. A late profile binding
        // is not admission; only an admitted session can outlive disabled login.
        let pending = self.controller.lock().pending_login();
        let enabled = pending && startup(None).unwrap_or(false);
        self.controller.lock().handoff_profile(enabled).is_some()
    }

    pub(crate) fn ensure_connected(&mut self, source: Resume) -> io::Result<()> {
        let view = {
            let plan = self.controller.lock();
            if plan.exit || plan.view.wanted || plan.view.manually_stopped {
                return Ok(());
            }
            plan.view
        };
        let mode = match source.mode() {
            Ok(mode) => mode,
            Err(e) if e.kind() == io::ErrorKind::NotConnected => {
                return self.request(None, Some(source));
            }
            Err(e) => return Err(e),
        };
        let Some(intent) = source.decision(mode, false) else {
            return Ok(());
        };
        let target = match intent {
            Ok(intent) if intent.target.is_none() => {
                self.controller.lock().view.manually_stopped = true;
                record(Event::Disabled, view.generation, 0);
                return Ok(());
            }
            Ok(intent) => intent.target,
            Err(_) => None, // Profile store may not be mounted yet. The controller rechecks it.
        };
        self.request(target, Some(source))
    }

    pub(crate) fn stop(&mut self) -> io::Result<()> {
        let mut plan = self.controller.lock();
        let id = plan.view.generation;
        routeleap::doctor::manual_stop(id);
        plan.cancel(true);
        drop(plan);
        self.controller.changed.notify_one();
        routeleap::doctor::invalidate_checks();
        routeleap::routing::clear_connectivity();
        let saved = profiles::want_stopped();
        record(Event::Stop, id, u64::from(saved.is_ok()));
        if let Err(e) = &saved {
            let mut plan = self.controller.lock();
            plan.view.failure = Failure::Storage;
            plan.view.error = Some(e.kind());
            if plan.view.reconciliation != Some(false) {
                plan.view.last_os_error = e.raw_os_error();
                plan.view.last_error = Some((id, now(), e.kind(), Failure::Storage));
                plan.view.reconciliation = None;
            }
            plan.view.state = State::Failed;
            record(Event::Storage, id, 0);
        }
        let _ = recovery::register(false);
        saved
    }

    pub(crate) fn shutdown(&mut self) {
        let mut plan = self.controller.lock();
        if plan.exit { return; }
        plan.exit = true;
        routeleap::doctor::revoke_network();
        plan.cancel(false);
        let id = plan.view.generation;
        drop(plan);
        self.controller.changed.notify_one();
        if self.thread.is_some() {
            let _ = recovery::register(false);
            record(Event::Shutdown, id, 1);
        }
    }

    pub(crate) fn try_now(&mut self) {
        let mut plan = self.controller.lock();
        if plan.wake(now(), true) {
            routeleap::doctor::refresh_network();
            record(Event::RetryNow, plan.view.generation, 1);
            self.controller.changed.notify_one();
        }
    }

    pub(crate) fn drained(&self) -> bool { self.controller.lock().drained() }

    pub(crate) fn restored(&self, clean: bool) {
        let mut plan = self.controller.lock();
        plan.restored(now(), clean);
        record(Event::Restore, plan.view.generation, u64::from(clean));
    }

    pub(crate) fn snapshot(&self) -> Snapshot {
        self.current().0
    }

    pub(crate) fn current(&self) -> (Snapshot, Option<Target>) {
        let plan = self.controller.lock();
        let mut view = plan.snapshot(now());
        let target = plan.requested_profile();
        drop(plan);
        view.checks = routeleap::doctor::network_checks();
        refresh_health(&mut view);
        (view, target)
    }
}

fn refresh_health(view: &mut Snapshot) {
    if view.session.health.network != view.checks.network
        || (view.session.dns_ready && !view.session.dns_current())
    {
        view.session.health = routeleap::routing::Connectivity {
            network: view.checks.network,
            ..Default::default()
        };
        view.session.dns_ready = false;
        view.session.discord_policy = split::DiscordPolicy::Pending;
        view.session.rules = 0;
        if view.state == State::Active {
            view.state = State::Starting;
        }
    }
    view.recent = view.session.health.proven();
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.shutdown();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
            events::flush();
        }
    }
}

fn installed() -> io::Result<std::path::PathBuf> {
    Ok(paths::folder(&FOLDERID_ProgramFiles)?.join("RouteLeap").join("RouteLeap.exe"))
}

pub(crate) fn status() -> io::Result<login::Status> {
    let path = installed()?;
    if !std::env::current_exe()?.as_os_str().eq_ignore_ascii_case(path.as_os_str()) {
        return Ok(login::Status::Off);
    }
    login::automatic("status", &path)
}

pub(crate) fn startup(enabled: Option<bool>) -> io::Result<bool> {
    let current = status()?;
    let Some(on) = enabled else { return Ok(current != login::Status::Off) };
    let path = installed()?;
    if !std::env::current_exe()?.as_os_str().eq_ignore_ascii_case(path.as_os_str()) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    // Disabling the Run entry must remain possible with an unavailable
    // profile store. Enabling must settle migration before editing that entry.
    let guard = on && profiles::intent(current == login::Status::Automatic)?.target.is_some();
    let new = login::automatic(if on { "on" } else { "off" }, &path)?;
    if on && new == login::Status::Off { return Err(io::ErrorKind::PermissionDenied.into()); }
    recovery::register(guard)?;
    Ok(on)
}
