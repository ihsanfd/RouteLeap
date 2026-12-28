// SPDX-License-Identifier: AGPL-3.0-only
//! Pure monotonic schedule. One immutable cancellation token per admitted attempt.
use super::{Failure, Snapshot, State, Target};
use std::{io, sync::{Arc, atomic::{AtomicBool, Ordering}}, time::SystemTime};

const BACKOFF: [u64; 7] = [1, 2, 4, 8, 15, 30, 60];
const STABLE: u64 = 30_000;

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum Gate {
    #[default]
    Open,
    // Re-read local preconditions, never launch a worker merely to test a blocker.
    Check,
    // A failed rollback requires positive reconciliation, never a timed re-install.
    Reconcile,
}

#[derive(Clone, Copy)]
pub(super) struct Fault {
    pub kind: io::ErrorKind,
    pub failure: Failure,
    pub state: State,
    pub port: bool,
}

impl Fault {
    pub fn blocked(kind: io::ErrorKind, failure: Failure) -> Self {
        Self { kind, failure, state: State::Blocked, port: false }
    }
}

pub(super) struct Attempt {
    pub id: u64,
    pub target: Option<Target>,
    pub port: usize,
    pub gate: Gate,
    pub repair: bool,
    pub stop: Arc<AtomicBool>,
}
impl Attempt {
    pub fn cancelled(&self) -> bool { self.stop.load(Ordering::Acquire) }
}

#[derive(Default)]
pub(super) struct Plan {
    pub view: Snapshot,
    pub exit: bool,
    pub due: Option<u64>,
    target: Option<Target>,
    active: Option<Arc<AtomicBool>>,
    gate: Gate,
    repair: bool,
    outage: Option<u64>,
    stable: Option<u64>,
    last_wake: Option<u64>,
    tier: usize,
    port: usize,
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
        if self.exit || (automatic && (self.view.manually_stopped || self.view.wanted)) { return false; }
        if let Some(old) = &self.active { old.store(true, Ordering::Release); }
        self.target = target;
        self.repair = !automatic && self.gate == Gate::Reconcile;
        self.view.wanted = true;
        self.view.manually_stopped = false;
        self.view.state = State::Starting;
        self.due = Some(now);
        self.outage = Some(now);
        self.last_wake = None;
        self.stable = None;
        self.tier = 0;
        self.port = 0;
        true
    }

    pub fn cancel(&mut self, manual: bool) {
        self.view.wanted = false;
        self.view.manually_stopped |= manual;
        self.target = None;
        self.due = None;
        self.outage = None;
        self.stable = None;
        self.view.state = if let Some(stop) = &self.active {
            stop.store(true, Ordering::Release);
            State::Stopping
        } else if self.gate == Gate::Reconcile { State::Failed } else { State::Off };
    }

    pub fn wake(&mut self, now: u64, user: bool) -> bool {
        if !self.view.wanted || self.active.is_some() || self.exit { return false; }
        if user {
            self.repair = self.gate == Gate::Reconcile;
            self.due = Some(now);
        } else {
            if self.gate != Gate::Open || self.last_wake.is_some_and(|t| now.saturating_sub(t) < 1000) {
                return false;
            }
            self.last_wake = Some(now);
            self.due = self.due.map(|t| t.min(now + 250));
        }
        true
    }

    pub fn begin(&mut self, now: u64) -> Option<Attempt> {
        if self.exit || !self.view.wanted || self.active.is_some() || self.due.is_none_or(|t| t > now) {
            return None;
        }
        self.due = None;
        self.view.generation = self.view.generation.wrapping_add(1);
        if self.gate == Gate::Open { self.view.state = State::Starting; }
        self.view.session = Default::default();
        let stop = Arc::new(AtomicBool::new(false));
        self.active = Some(stop.clone());
        Some(Attempt { id: self.view.generation, target: self.target, port: self.port, gate: self.gate,
            repair: std::mem::take(&mut self.repair), stop })
    }

    pub fn admitted(&mut self, attempt: &Attempt, target: Target) -> bool {
        if attempt.cancelled() || self.view.generation != attempt.id { return false; }
        self.target = Some(target);
        self.gate = Gate::Open;
        self.view.state = State::Starting;
        true
    }

    pub fn publish(&mut self, attempt: &Attempt, now: u64, proof: Option<SystemTime>, stats: super::Stats) -> bool {
        if attempt.cancelled() || self.view.generation != attempt.id || self.active.is_none() { return false; }
        self.view.session = stats;
        let Some(success) = proof else {
            self.stable = None;
            self.outage.get_or_insert(now);
            self.view.state = State::Starting;
            return false;
        };
        self.outage = None;
        self.view.last_success = Some(success);
        let recovered = self.view.state != State::Active;
        self.view.state = State::Active;
        if now.saturating_sub(*self.stable.get_or_insert(now)) >= STABLE { self.tier = 0; }
        recovered
    }

    pub fn finish(&mut self, attempt: &Attempt, now: u64, fault: Option<Fault>, jitter: u64) {
        if self.view.generation != attempt.id { return; }
        self.active = None;
        self.stable = None;
        self.view.session.rules = 0;
        // Even a cancelled old generation may report failed cleanup. It cannot
        // start a worker, but its successor must respect the same safety gate.
        if let Some(f) = fault.filter(|f| f.failure == Failure::Cleanup) {
            self.gate = Gate::Reconcile;
            self.view.failure = f.failure;
            self.view.error = Some(f.kind);
            self.view.state = if self.view.wanted { State::Blocked } else { State::Failed };
            self.due = self.view.wanted.then_some(now.saturating_add(30_000));
            return;
        }
        if attempt.cancelled() {
            if !self.view.wanted && self.view.state == State::Stopping { self.view.state = State::Off; }
            return;
        }
        let Some(f) = fault else { self.cancel(false); return };
        self.view.state = f.state;
        self.view.error = Some(f.kind);
        self.view.failure = f.failure;
        self.outage.get_or_insert(now);
        self.port = if f.port { (self.port + 1) % 4 } else { 0 };
        let wait = if f.state == State::Blocked {
            self.gate = Gate::Check;
            15_000
        } else {
            self.gate = Gate::Open;
            let base = BACKOFF[self.tier] * 1000;
            self.tier = (self.tier + 1).min(BACKOFF.len() - 1);
            (base - base / 20 + jitter % (base / 10 + 1)).min(60_000)
        };
        self.due = Some(now.saturating_add(wait));
    }
}
