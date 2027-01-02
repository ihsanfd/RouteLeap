// SPDX-License-Identifier: AGPL-3.0-only
//! Pure monotonic schedule. One immutable cancellation token per admitted attempt.
use super::{Failure, Hold, Resume, Snapshot, State, Target};
use crate::automatic::Routes;
use std::{io, sync::{Arc, atomic::{AtomicBool, Ordering}}, time::SystemTime};

const BACKOFF: [u64; 7] = [1, 2, 4, 8, 15, 30, 60];
const STABLE: u64 = 30_000;

// Local Windows hint and effective resolver configuration, never a probe or
// evidence of tunnel health. Only a waiting controller compares these keys.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Link {
    Offline,
    Online(u64),
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum Gate {
    #[default]
    Open,
    // Re-read local preconditions, never launch a worker merely to test a blocker.
    Check,
    // A failed rollback requires positive reconciliation, never a timed re-install.
    Reconcile,
    // Only a changed physical path, confirmed network return or user retry
    // can authorize another attempt after a DNS safety rollback.
    Paused,
}

#[derive(Clone, Copy)]
pub(super) struct Fault {
    pub kind: io::ErrorKind,
    pub os: Option<i32>,
    pub failure: Failure,
    pub state: State,
    pub cleanup: bool,
}

impl Failure {
    pub(super) fn hold(self) -> Option<Hold> {
        Some(match self {
            Self::Access => Hold::Access,
            Self::HttpsAccess => Hold::HttpsAccess,
            Self::Uncertain => Hold::Uncertain,
            Self::RollbackUnconfirmed => Hold::Rollback,
            Self::Cleanup => Hold::Cleanup,
            _ => return None,
        })
    }

    pub(super) fn held(hold: Hold) -> Self {
        match hold {
            Hold::Access => Self::Access,
            Hold::HttpsAccess => Self::HttpsAccess,
            Hold::Uncertain => Self::Uncertain,
            Hold::Rollback => Self::RollbackUnconfirmed,
            Hold::Cleanup => Self::Cleanup,
        }
    }
}

impl Fault {
    pub fn blocked(kind: io::ErrorKind, failure: Failure) -> Self {
        Self {
            kind,
            os: None,
            failure,
            state: State::Blocked,
            cleanup: false,
        }
    }

    pub fn blocked_error(error: &io::Error, failure: Failure) -> Self {
        Self { os: error.raw_os_error(), ..Self::blocked(error.kind(), failure) }
    }

    pub fn after_cleanup(self, reconciliation: Option<bool>) -> Self {
        if self.cleanup && reconciliation != Some(true) {
            return Self::blocked(self.kind, Failure::RollbackUnconfirmed);
        }
        match (self.failure, reconciliation) {
            (Failure::DnsActivation, None | Some(false)) => {
                Self::blocked(self.kind, Failure::RollbackUnconfirmed)
            }
            (Failure::RollbackUnconfirmed, Some(true)) => {
                Self::blocked(self.kind, Failure::Uncertain)
            }
            (Failure::Cleanup, Some(true)) => Self {
                state: State::Retrying,
                failure: Failure::Other,
                ..self
            },
            _ => self,
        }
    }
}

pub(super) struct Attempt {
    pub id: u64,
    pub retries: u32,
    pub target: Option<Target>,
    pub port: usize,
    pub gate: Gate,
    pub repair: bool,
    pub source: Option<Resume>,
    pub release: Option<Hold>,
    pub reconciliation: Option<bool>,
    pub from_disk: bool,
    pub stop: Arc<AtomicBool>,
}
impl Attempt {
    pub fn cancelled(&self) -> bool { self.stop.load(Ordering::Acquire) }

    // A cancelled worker may return a pipe or network error while draining.
    // Only a separate safety or cleanup fault belongs in the report and journal.
    pub fn reportable(&self, fault: Fault) -> bool {
        !self.cancelled() || fault.cleanup || fault.failure.hold().is_some()
            || fault.failure == Failure::DnsActivation
    }

    pub fn preflight(&mut self, verify: impl FnOnce(bool) -> io::Result<()>) -> Result<bool, Fault> {
        if self.gate != Gate::Reconcile { return Ok(false); }
        verify(self.repair).map_err(|e| {
            let failure = if self.release == Some(Hold::Rollback) {
                Failure::RollbackUnconfirmed
            } else {
                Failure::Cleanup
            };
            Fault::blocked_error(&e, failure)
        })?;
        // This gate concerned the previous worker. A failure while draining the
        // new worker must get its own single reconciliation, even after Stop.
        self.gate = Gate::Open;
        Ok(true)
    }

    pub fn reconcile_failure(
        &self,
        failure: Option<Fault>,
        repair: impl FnOnce() -> bool,
    ) -> Option<bool> {
        (!self.from_disk
            && self.gate != Gate::Reconcile
            && failure.is_some_and(|f| {
                f.cleanup
                    || matches!(
                        f.failure,
                        Failure::Cleanup | Failure::RollbackUnconfirmed | Failure::DnsActivation
                    )
            }))
        .then(repair)
    }
}

#[derive(Default)]
pub(super) struct Plan {
    pub view: Snapshot,
    pub exit: bool,
    pub due: Option<u64>,
    pub source: Option<Resume>,
    pub routes: Option<Routes>,
    pub link: Option<Link>,
    target: Option<Target>,
    hold: Option<Hold>,
    active: Option<Arc<AtomicBool>>,
    gate: Gate,
    repair: bool,
    outage: Option<u64>,
    stable: Option<u64>,
    last_wake: Option<u64>,
    missing_since: Option<u64>,
    tier: usize,
    port: usize,
    retries: u32,
}

impl Plan {
    pub fn snapshot(&self, now: u64) -> Snapshot {
        Snapshot {
            retry_secs: self.due.map(|t| t.saturating_sub(now).div_ceil(1000)),
            outage_secs: self.outage.map_or(0, |t| now.saturating_sub(t) / 1000),
            ..self.view
        }
    }

    pub fn request(&mut self, now: u64, target: Option<Target>, automatic: bool) -> bool {
        if self.exit || self.view.wanted || (automatic && self.view.manually_stopped) {
            return false;
        }
        self.target = target;
        self.source = None;
        self.routes = None;
        if self.gate != Gate::Reconcile {
            self.hold = None;
        }
        self.view.error = None;
        self.view.failure = Failure::Other;
        self.repair = !automatic && self.gate == Gate::Reconcile;
        self.view.wanted = true;
        self.view.manually_stopped = false;
        self.view.state = State::Starting;
        if self.gate == Gate::Paused { self.gate = Gate::Open; }
        self.due = Some(now);
        self.outage = Some(now);
        self.last_wake = None;
        self.stable = None;
        self.tier = 0;
        self.port = 0;
        self.retries = 0;
        true
    }

    fn revoke_readiness(&mut self) {
        self.view.session.health = Default::default();
        self.view.session.dns_ready = false;
        self.view.session.discord_policy = crate::automatic::split::DiscordPolicy::Pending;
        self.view.session.rules = 0;
        self.stable = None;
    }

    fn owns(&self, attempt: &Attempt) -> bool {
        self.view.generation == attempt.id
            && self
                .active
                .as_ref()
                .is_some_and(|s| Arc::ptr_eq(s, &attempt.stop))
    }

    pub fn current(&self, attempt: &Attempt) -> bool {
        self.owns(attempt) && !attempt.cancelled() && self.view.state != State::Stopping
    }

    pub fn draining(&mut self, attempt: &Attempt, now: u64) {
        if !self.current(attempt) {
            return;
        }
        self.revoke_readiness();
        self.outage.get_or_insert(now);
        self.view.state = State::Stopping;
    }

    // A real path change or power resume supersedes this worker, not the
    // user's intent. Its completion still owns the cleanup barrier.
    pub fn interrupt(&mut self, now: u64) -> bool {
        // Time asleep is not evidence that the uplink was unavailable.
        self.missing_since = None;
        if !self.view.wanted || self.exit || self.gate != Gate::Open {
            return false;
        }
        let Some(stop) = &self.active else {
            return self.wake(now, false);
        };
        if self.view.state == State::Stopping {
            // A worker already draining on its own still owns its result.
            // Retain the wake without disguising a failure as cancellation.
            return !stop.load(Ordering::Acquire) && self.expedite(now);
        }
        if stop.swap(true, Ordering::AcqRel) { return false; }
        self.revoke_readiness();
        self.outage.get_or_insert(now);
        self.view.state = State::Stopping;
        self.expedite(now)
    }

    pub fn cancel(&mut self, manual: bool) {
        self.view.wanted = false;
        self.view.manually_stopped |= manual;
        if manual && self.view.failure == Failure::Storage {
            self.view.failure = Failure::Other;
            self.view.error = None;
        }
        self.revoke_readiness();
        self.target = None;
        self.routes = None;
        self.link = None;
        self.source = None;
        self.due = None;
        self.outage = None;
        self.view.state = if let Some(stop) = &self.active {
            stop.store(true, Ordering::Release);
            State::Stopping
        } else if self.gate == Gate::Reconcile { State::Failed } else { State::Off };
    }

    pub fn may_suspend(&self, attempt: &Attempt) -> bool {
        self.owns(attempt)
            && !self.view.manually_stopped
            && (!attempt.cancelled() || self.exit || self.view.state == State::Stopping)
    }

    pub fn drained(&self) -> bool { self.active.is_none() && !self.view.wanted }

    fn wanted(&self) -> bool {
        !self.exit && self.view.wanted && !self.view.manually_stopped
    }

    fn cancelled(&self) -> bool {
        self.active
            .as_ref()
            .is_some_and(|stop| stop.load(Ordering::Acquire))
    }

    pub fn requested_profile(&self) -> Option<Target> {
        if self.wanted() && !self.cancelled() {
            self.target
        } else {
            None
        }
    }

    pub fn pending_login(&self) -> bool {
        matches!(self.source, Some(Resume::Login | Resume::Recovery))
    }

    pub fn handoff_profile(&self, login_enabled: bool) -> Option<Target> {
        if self.can_handoff(login_enabled) {
            self.target
        } else {
            None
        }
    }

    fn can_handoff(&self, login_enabled: bool) -> bool {
        if !self.wanted() || self.hold.is_some() || (self.pending_login() && !login_enabled) {
            return false;
        }
        // Only interrupt schedules a successor while the cancelled worker
        // drains. Its token still revokes readiness, not the next attempt.
        if self.cancelled() {
            return self.gate == Gate::Open
                && self.view.state == State::Stopping
                && self.due.is_some();
        }
        // An update may fix a service mismatch, but cannot clear a safety gate.
        match self.gate {
            Gate::Open => matches!(
                self.view.state,
                State::Starting | State::Active | State::Waiting | State::Retrying
            ),
            Gate::Check => self.due.is_some() || self.active.is_some(),
            Gate::Paused | Gate::Reconcile => false,
        }
    }

    pub fn restored(&mut self, now: u64, clean: bool) {
        if !self.drained() { return; }
        self.view.reconciliation = Some(clean);
        if clean {
            self.gate = Gate::Open;
            self.hold = None;
        }
        if self.view.failure == Failure::Storage {
            if !clean {
                self.gate = Gate::Reconcile;
            }
            return;
        }
        if !clean {
            // A manual restore is still recovery of the failed attempt, not
            // another connection. A clean intervening session breaks that link.
            if self.view.last_error.is_none_or(|(id, ..)| {
                self.gate != Gate::Reconcile && id != self.view.generation
            }) {
                self.view.last_os_error = None;
                self.view.last_error = Some((self.view.generation, now, io::ErrorKind::Other, Failure::Cleanup));
            }
            self.gate = Gate::Reconcile;
            self.view.state = State::Failed;
            self.view.failure = Failure::Cleanup;
            self.view.error = Some(io::ErrorKind::Other);
        } else {
            self.view.state = State::Off;
            self.view.error = None;
            self.view.failure = Failure::Other;
        }
    }

    pub fn paused(&self) -> bool {
        self.gate == Gate::Paused && self.view.wanted && self.due.is_none() && !self.exit
    }

    pub fn network_returned(&mut self, now: u64, changed: bool, online: bool) -> bool {
        if !self.paused() { return false; }
        if !online {
            self.missing_since.get_or_insert(now);
            return false;
        }
        let back = self.missing_since.take().is_some_and(|t| now.saturating_sub(t) >= 15_000);
        if !changed && !back { return false; }
        self.gate = Gate::Open;
        self.due = Some(now.saturating_add(250));
        true
    }

    pub fn monitoring(&self) -> bool {
        self.gate == Gate::Open && self.link.is_some()
            && matches!(self.view.state, State::Waiting | State::Retrying)
    }

    pub fn observed(&mut self, now: u64, changed_route: bool, link: Link) -> bool {
        if !self.monitoring() { return false; }
        let changed = self.link.replace(link) != Some(link);
        // An empty list or failed enumeration isn't recovery. Remember the
        // gap so the same usable resolver returning is still a useful edge.
        matches!(link, Link::Online(1..)) && (changed_route || changed) && self.wake(now, false)
    }

    // Keep the first deadline in a burst. A different change just after that
    // retry belongs to the next slot, not to the full outage backoff.
    fn expedite(&mut self, now: u64) -> bool {
        let earliest = self.last_wake.map_or(0, |t| t.saturating_add(1_000));
        let due = now.saturating_add(250).max(earliest);
        if self.due.is_some_and(|t| t <= due) { return false; }
        self.last_wake = Some(due);
        self.due = Some(due);
        true
    }

    pub fn wake(&mut self, now: u64, user: bool) -> bool {
        if !self.view.wanted || self.active.is_some() || self.exit { return false; }
        if user {
            self.repair = self.gate == Gate::Reconcile;
            if self.gate == Gate::Paused { self.gate = Gate::Open; }
            self.due = Some(now);
            true
        } else {
            self.gate == Gate::Open && self.due.is_some() && self.expedite(now)
        }
    }

    pub fn begin(&mut self, now: u64) -> Option<Attempt> {
        if self.exit || !self.view.wanted || self.active.is_some() || self.due.is_none_or(|t| t > now) {
            return None;
        }
        self.due = None;
        // A callback during preflight must not compare the new attempt with
        // the old owner's path. Admission establishes a fresh baseline.
        self.routes = None;
        self.link = None;
        self.view.generation = self.view.generation.wrapping_add(1);
        // A running recheck no longer has a countdown, but isn't a terminal
        // block either. Keep the Check gate until local admission succeeds.
        if matches!(self.gate, Gate::Open | Gate::Check) {
            self.view.state = State::Starting;
        }
        self.view.session = Default::default();
        let stop = Arc::new(AtomicBool::new(false));
        self.active = Some(stop.clone());
        let retries = self.retries;
        self.retries = retries.saturating_add(1);
        Some(Attempt {
            id: self.view.generation,
            retries,
            target: self.target,
            port: self.port,
            gate: self.gate,
            repair: std::mem::take(&mut self.repair),
            source: self.source,
            release: self.hold,
            reconciliation: None,
            from_disk: false,
            stop,
        })
    }

    pub fn bind(&mut self, attempt: &Attempt, target: Target) -> bool {
        if !self.current(attempt) {
            return false;
        }
        self.target = Some(target);
        true
    }

    pub fn admitted(&mut self, attempt: &Attempt, routes: Routes, resolver_key: u64) -> bool {
        if !self.current(attempt) {
            return false;
        }
        self.source = None;
        self.routes = Some(routes);
        self.link = Some(Link::Online(resolver_key));
        self.hold = None;
        self.gate = Gate::Open;
        self.view.state = State::Starting;
        true
    }

    pub fn publish(
        &mut self,
        attempt: &Attempt,
        now: u64,
        proof: Option<SystemTime>,
        stats: super::Stats,
    ) -> bool {
        if !self.current(attempt) {
            return false;
        }
        self.view.session = stats;
        let Some(success) = proof else {
            self.stable = None;
            self.outage.get_or_insert(now);
            self.view.state = State::Starting;
            return false;
        };
        self.outage = None;
        self.view.last_success = Some(success);
        self.view.last_success_generation = attempt.id;
        self.view.error = None;
        self.view.failure = Failure::Other;
        let recovered = self.view.state != State::Active;
        self.view.state = State::Active;
        if stats.health.problem() {
            self.stable = None;
        } else if now.saturating_sub(*self.stable.get_or_insert(now)) >= STABLE {
            self.tier = 0;
        }
        recovered
    }

    pub fn finish(&mut self, attempt: &Attempt, now: u64, fault: Option<Fault>, jitter: u64) {
        if !self.owns(attempt) {
            return;
        }
        self.active = None;
        self.revoke_readiness();
        let original = fault;
        let fault = fault.map(|f| f.after_cleanup(attempt.reconciliation));
        let cleanup = fault.filter(|f| matches!(f.failure, Failure::Cleanup | Failure::RollbackUnconfirmed));
        let safety = fault.is_some_and(|f| f.failure.hold().is_some());
        if let Some(f) = original && attempt.reportable(f) {
            // A failed preflight rechecks the old worker, not a new connection.
            if attempt.gate != Gate::Reconcile || self.view.last_error.is_none() {
                self.view.last_os_error = f.os;
                self.view.last_error = Some((attempt.id, now, f.kind, f.failure));
            }
            self.view.reconciliation = attempt.reconciliation;
        }
        // Even a cancelled old generation may report failed cleanup. It cannot
        // start a worker, but its successor must respect the same safety gate.
        if let Some(f) = cleanup {
            self.gate = Gate::Reconcile;
            self.hold = f.failure.hold();
            if self.view.failure != Failure::Storage || self.view.wanted {
                self.view.failure = f.failure;
                self.view.error = Some(f.kind);
            }
            self.view.state = if self.view.wanted { State::Blocked } else { State::Failed };
            self.due = (self.view.wanted && f.failure == Failure::Cleanup).then_some(now.saturating_add(30_000));
            return;
        }
        if attempt.cancelled()
            && !(safety && self.view.wanted && self.view.state == State::Stopping)
        {
            if self.view.state == State::Stopping {
                self.view.state = if self.view.wanted {
                    State::Retrying
                } else {
                    State::Off
                };
            }
            return;
        }
        let Some(f) = fault else { self.cancel(false); return };
        // The tunnel can observe a scoped resolver replacement without any
        // route notification. Repeated identical failures still back off.
        let new_path = f.failure == Failure::NetworkChange && self.view.failure != f.failure;
        self.view.state = f.state;
        self.view.error = Some(f.kind);
        self.view.failure = f.failure;
        self.outage.get_or_insert(now);
        self.port = if f.failure == Failure::TunnelPort { (self.port + 1) % 4 } else { 0 };
        if matches!(f.failure, Failure::Access | Failure::HttpsAccess | Failure::Uncertain) {
            self.gate = Gate::Paused;
            self.hold = f.failure.hold();
            self.missing_since = None;
            self.due = None;
            return;
        }
        if f.state == State::Blocked {
            self.gate = Gate::Check;
            self.due = Some(now.saturating_add(15_000));
            return;
        }
        self.gate = Gate::Open;
        let base = BACKOFF[self.tier] * 1000;
        self.tier = (self.tier + 1).min(BACKOFF.len() - 1);
        let wait = (base - base / 20 + jitter % (base / 10 + 1)).min(60_000);
        let retry = now.saturating_add(wait);
        // Only a transient outcome can retain a wake received during teardown.
        self.due = Some(self.due.map_or(retry, |pending| pending.min(retry)));
        if new_path { self.expedite(now); }
    }
}
