// SPDX-License-Identifier: AGPL-3.0-only
//! Compare like-for-like controls, not a handshake with an unrelated HTTP result.
//! Only one repeat, only on a paired regression. The passive safety net never
//! assigns a cause. Packet collection and cancellation stay on the controller.
use super::{DesktopIssue, Panel, Worker, dns, probe};
use crate::{
    automatic::{self, bridge::Change},
    doctor::{
        self, Https,
        comparison::{Auditor, Batch, Path, Round, Scope},
        diagnostics, trace,
    },
    routing,
};
use std::{
    io,
    sync::{Arc, mpsc},
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Loss { Dns, Https }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Regression {
    families: [Option<Loss>; 2],
    opposed: bool,
}

impl Regression {
    fn collect(opposed: bool, loss: impl FnMut(usize) -> Option<Loss>) -> Option<Self> {
        let families = std::array::from_fn(loss);
        families
            .iter()
            .any(Option::is_some)
            .then_some(Self { families, opposed })
    }

    fn repeated(self, next: Self) -> Option<Self> {
        Self::collect(self.opposed || next.opposed, |i| {
            self.families[i].filter(|loss| Some(*loss) == next.families[i])
        })
    }

    fn general(self, before: &Round) -> bool {
        !self.opposed && (0..2).all(|i| !healthy(before, i) || self.families[i].is_some())
    }
}

fn healthy(round: &Round, family: usize) -> bool {
    round.pair(family).iter().all(|s| s.verified() && s.path == Path::OutsideSession)
}

fn regression(before: Round, after: Round) -> Option<Regression> {
    // A peer answering on either family contradicts a general outage, even
    // if that path had no healthy baseline or disappears on the repeat.
    let opposed = after.rows.iter().any(|s| {
        s.https
            .is_some_and(|h| !matches!(h.outcome, Https::Tcp | Https::NoReply))
    });
    Regression::collect(opposed, |family| {
        if !healthy(&before, family) {
            return None;
        }
        if after.dns_loss(family) {
            return Some(Loss::Dns);
        }
        // An HTTP response (including 403/5xx), certificate error, failed
        // challenge, missing peer, or a single timeout is not an outage.
        after.transport_loss(family).then_some(Loss::Https)
    })
}
fn outcome(loss: Option<Regression>, restored: Option<Round>) -> DesktopIssue {
    let (Some(loss), Some(round)) = (loss, restored) else { return DesktopIssue::Uncertain };
    let mut cause = None;
    for (i, family) in loss.families.into_iter().enumerate() {
        let Some(kind) = family else { continue };
        if !healthy(&round, i) || cause.is_some_and(|other| other != kind) { return DesktopIssue::Uncertain; }
        cause = Some(kind);
    }
    match cause {
        Some(Loss::Dns) => DesktopIssue::Access,
        Some(Loss::Https) => DesktopIssue::HttpsAccess,
        None => DesktopIssue::Uncertain,
    }
}

fn eligible(panel: &Panel<'_>, policy: &routing::Scope, name: &str) -> bool {
    // NCSI loss cannot change which two controls are compared. Proxy, suffix,
    // profile, route or grant changes invalidate the entire comparison.
    !panel.filters.blocks(name) && policy.permits(name)
}

pub(super) struct Check {
    scope: Option<Scope>,
    baseline: Option<Round>,
    batch: Option<Batch>,
    loss: Option<Regression>,
    confirmed: Option<Regression>,
    physical: Option<mpsc::Receiver<bool>>,
    bypass: Option<bool>,
    generation: u64,
    since: Instant,
    adapter: Arc<dns::physical::Servers>,
    policy: Option<routing::Scope>,
}
impl Check {
    pub(super) fn new() -> Self {
        Self {
            scope: None,
            baseline: None,
            batch: None,
            loss: None,
            confirmed: None,
            physical: None,
            bypass: None,
            generation: 0,
            since: Instant::now(),
            adapter: Arc::default(),
            policy: None,
        }
    }

    // Runs before profile and handshake preparation, without changing the
    // Windows resolver or admitting a packet. An unmeasured path stays unknown.
    pub(super) fn start(
        &mut self,
        panel: &Panel<'_>,
        servers: Arc<dns::physical::Servers>,
        policy: &routing::Scope,
    ) {
        self.scope = Scope::capture(true);
        trace::preparing(self.scope);
        let Some(scope) = self.scope else { return };
        policy.install();
        self.adapter = servers;
        self.batch = Batch::begin(scope, false, |name| eligible(panel, policy, name));
        self.policy = Some(policy.clone());
    }
    pub(super) fn prepared(&mut self, cancelled: &dyn Fn() -> bool) {
        trace::handshake();
        let time = Instant::now();
        if let Some(b) = self.batch.take() && let Some(r) = b.wait(cancelled) {
            self.baseline = Some(r);
            trace::before(r, time.elapsed());
        }
    }
    fn comparable(&self) -> bool {
        self.scope.is_some_and(Scope::current)
            && self.policy.as_ref().is_some_and(|before| {
                routing::Scope::sample(true)
                    .as_ref()
                    .is_ok_and(|s| s.same_policy(before))
                    && probe::servers() == *self.adapter
            })
    }
    fn measure(&self, panel: &Panel<'_>, active: bool) -> Option<Batch> {
        let policy = self.policy.as_ref()?;
        Batch::begin(self.scope?, active, |name| eligible(panel, policy, name))
    }
    pub(super) fn activated(&mut self, panel: &Panel<'_>) {
        trace::armed();
        self.generation = doctor::network_checks().generation;
        self.since = Instant::now();
        if let Some(scope) = self.scope && self.comparable() {
            scope.completed();
            self.batch = self.measure(panel, true);
        }
    }
    fn physical_check(&mut self, loss: Regression) {
        let Some(scope) = self.scope else { return };
        let servers = self.adapter.primary.clone();
        if servers.is_empty() { return; }
        let (tx, rx) = mpsc::sync_channel(1);
        self.physical = Some(rx);
        let _ = std::thread::Builder::new().name("routeleap-physical".into()).spawn(move || {
            let start = Instant::now();
            let end = start + Duration::from_secs(5);
            let current = || scope.live() && Instant::now() < end;
            let ok = std::thread::scope(|tasks| {
                let mut checks = Vec::with_capacity(4);
                for (family, loss) in loss.families.into_iter().enumerate() {
                    if loss.is_none() { continue; }
                    let servers = &servers;
                    for name in doctor::comparison::NAMES {
                        checks.push(std::thread::Builder::new().spawn_scoped(tasks, move || {
                            if !scope.current() { return false; }
                            let Some(peer) = probe::control_peer(name, servers, family == 1,
                                start + Duration::from_secs(3), current) else { return false };
                            doctor::network::https(name, peer, end, &current, &mut |_| current()).verified()
                        }));
                    }
                }
                checks.into_iter().all(|j| j.is_ok_and(|handle| handle.join().unwrap_or(false)))
            });
            if scope.current() { let _ = tx.send(ok); }
        });
    }

    pub(super) fn invalidate(
        &mut self,
        probe: Option<&dns::Probe>,
        enabled: Option<bool>,
        routes: automatic::Routes,
    ) {
        doctor::network_changed();
        trace::network(enabled, routes.available(true));
        if let Some(probe) = probe {
            probe.reset_evidence();
        }
        *self = Self::new();
        self.generation = doctor::network_checks().generation;
    }
    pub(super) fn tick(&mut self, panel: &Panel<'_>, worker: &mut Worker, auditor: &Auditor) -> io::Result<()> {
        for cmd in auditor.pending() {
            let result = worker.policy(Change::Audit(cmd.index, cmd.bind))?;
            let _ = cmd.answer.send(Path::from_bits(result.probes, cmd.index));
        }
        if let Some(rx) = &self.physical {
            match rx.try_recv() {
                Ok(value) => {
                    self.physical = None;
                    if self.scope.is_some_and(Scope::current) {
                        self.bypass = Some(value);
                        trace::physical(value);
                    }
                }
                Err(mpsc::TryRecvError::Disconnected) => self.physical = None,
                Err(mpsc::TryRecvError::Empty) => (),
            }
        }
        if let Some(round) = self.batch.as_mut().and_then(Batch::poll) {
            self.batch = None;
            if !self.comparable() || !round.measured() { return Ok(()); }
            diagnostics::publish(self.generation, round, self.scope);
            trace::active(round, self.loss.is_some());
            let regression = self.baseline.and_then(|pre| regression(pre, round));
            if let Some(first) = self.loss {
                self.confirmed = regression
                    .and_then(|next| first.repeated(next))
                    .filter(|loss| self.baseline.is_some_and(|pre| loss.general(&pre)));
            } else if let Some(loss) = regression {
                trace::issue();
                self.loss = Some(loss);
                self.physical_check(loss);
                self.batch = self.measure(panel, true);
            }
        }
        if self.physical.is_none() && self.confirmed_loss(|| self.comparable()) {
            return Err(io::Error::other(DesktopIssue::Uncertain));
        }
        Ok(())
    }

    fn confirmed_loss(&self, current: impl FnOnce() -> bool) -> bool {
        self.confirmed.is_some() && current()
    }

    // A dying worker can interrupt the physical probe. The two failed rounds
    // still warrant a pause, but cannot establish attribution on their own.
    pub(super) fn interrupted(&self) -> Option<DesktopIssue> {
        self.confirmed_loss(|| self.comparable()).then_some(DesktopIssue::Uncertain)
            .or_else(|| self.passive())
    }
    pub(super) fn passive(&self) -> Option<DesktopIssue> {
        // Only a short, diverse cluster can request corroboration. Neither
        // inactivity nor the existence of a pending Doctor batch is evidence.
        dns::failures_since(self.since, |failed, strong, fresh| {
            diagnostics::passive(self.generation, failed, fresh)
                .outage(strong, || automatic::internet_hint() == Some(false))
        })
        .then_some(DesktopIssue::Uncertain)
    }
    pub(super) fn stop(&mut self) { self.batch = None; }
    pub(super) fn restored(&self, panel: &Panel<'_>, cancelled: impl Fn() -> bool) -> DesktopIssue {
        if !self.comparable() || cancelled() {
            return DesktopIssue::Uncertain;
        }
        let round = self.measure(panel, false).and_then(|b| b.wait(&cancelled));
        if !self.comparable() || cancelled() {
            return DesktopIssue::Uncertain;
        }
        if let Some(round) = round {
            trace::after(round);
        }
        if self.bypass == Some(true) {
            outcome(self.confirmed, round)
        } else {
            DesktopIssue::Uncertain
        }
    }
}
