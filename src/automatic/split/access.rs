// SPDX-License-Identifier: AGPL-3.0-only
//! Compare like-for-like controls, not a handshake with an unrelated HTTP result.
//! Only one repeat, only on a paired regression. The passive safety net never
//! assigns a cause. Packet collection and cancellation stay on the controller.
use super::{DesktopIssue, Panel, Worker, dns, probe};
use crate::{
    automatic::{self, bridge::Change},
    doctor::{self, Https, WindowsDns, comparison::{Auditor, Batch, Path, Round, Scope}, diagnostics, trace},
    routing,
};
use std::{io, net::Ipv4Addr, sync::{Arc, mpsc}, time::{Duration, Instant}};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Loss { Dns, Https }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Regression([Option<Loss>; 2]);

impl Regression {
    fn collect(loss: impl FnMut(usize) -> Option<Loss>) -> Option<Self> {
        let families = std::array::from_fn(loss);
        families.iter().any(Option::is_some).then_some(Self(families))
    }

    fn repeated(self, next: Self) -> Option<Self> {
        Self::collect(|i| self.0[i].filter(|loss| Some(*loss) == next.0[i]))
    }
}

fn healthy(round: &Round, family: usize) -> bool {
    round.pair(family).iter().all(|s| s.verified() && s.path == Path::OutsideSession)
}

fn regression(before: Round, after: Round) -> Option<Regression> {
    if after.rows.iter().any(|s| s.verified()) { return None; }
    Regression::collect(|family| {
        if !healthy(&before, family) { return None; }
        let pair = after.pair(family);
        if pair.iter().all(|s| s.dns.is_some_and(|d| matches!(d.outcome, WindowsDns::NoReply | WindowsDns::Failed))) {
            return Some(Loss::Dns);
        }
        // An HTTP response (including 403/5xx), certificate error, failed
        // challenge, missing peer, or a single timeout is not an outage.
        pair.iter().all(|s| s.resolved() && s.https.is_some_and(|h| matches!(h.outcome, Https::Tcp | Https::NoReply)))
            .then_some(Loss::Https)
    })
}
fn outcome(loss: Option<Regression>, restored: Option<Round>) -> DesktopIssue {
    let (Some(loss), Some(round)) = (loss, restored) else { return DesktopIssue::Uncertain };
    let mut cause = None;
    for (i, family) in loss.0.into_iter().enumerate() {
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
fn physical_servers(servers: &[(u32, Ipv4Addr)], primary: Option<u32>) -> Vec<(u32, Ipv4Addr)> {
    servers.iter().copied().filter(|s| Some(s.0) == primary).collect()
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
    adapter: Arc<[(u32, Ipv4Addr)]>,
    policy: Option<routing::Scope>,
}
impl Check {
    pub(super) fn new() -> Self {
        Self { scope: None, baseline: None, batch: None, loss: None, confirmed: None, physical: None,
            bypass: None, generation: 0, since: Instant::now(), adapter: Arc::from([]), policy: None }
    }

    // Runs before profile and handshake preparation, without changing the
    // Windows resolver or admitting a packet. An unmeasured path stays unknown.
    pub(super) fn start(&mut self, panel: &Panel<'_>, servers: Arc<[(u32, Ipv4Addr)]>) {
        self.scope = Scope::capture(true);
        trace::preparing(self.scope);
        let Some(scope) = self.scope else { return };
        let Ok(policy) = routing::Scope::sample(true) else { return };
        policy.install();
        self.adapter = servers;
        self.batch = Batch::begin(scope, false, |name| eligible(panel, &policy, name));
        self.policy = Some(policy);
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
        self.scope.is_some_and(Scope::current) && self.policy.as_ref().is_some_and(|before| {
            routing::Scope::sample(true).as_ref().is_ok_and(|s| s.same_policy(before))
                && probe::servers().as_slice() == self.adapter.as_ref()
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
    fn physical_check(&mut self) {
        let servers = physical_servers(&self.adapter, automatic::route_state().primary_interface());
        if servers.is_empty() { return; }
        let (tx, rx) = mpsc::sync_channel(1);
        let scope = self.scope;
        self.physical = Some(rx);
        let _ = std::thread::Builder::new().name("routeleap-physical".into()).spawn(move || {
            if scope.is_some_and(Scope::current) {
                let ok = probe::healthy(&servers, Instant::now() + Duration::from_secs(3), &probe::Health::default());
                let _ = tx.send(ok);
            }
        });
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
            diagnostics::publish(self.generation, round);
            trace::active(round, self.loss.is_some());
            let regression = self.baseline.and_then(|pre| regression(pre, round));
            if let Some(first) = self.loss {
                self.confirmed = regression.and_then(|next| first.repeated(next));
            } else if let Some(loss) = regression {
                trace::issue();
                self.loss = Some(loss);
                self.physical_check();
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
        if self.batch.is_some() || self.since.elapsed() > Duration::from_secs(45) { return None; }
        let checks = doctor::network_checks();
        if checks.generation != self.generation { return None; }
        let since = checks.windows_dns.filter(|d| d.outcome == WindowsDns::Resolved && d.at >= self.since)
            .map_or(self.since, |d| d.at);
        // A single bad target or the NCSI icon alone is never decisive.
        (dns::failures_since(since) && (automatic::internet_hint() == Some(false)
            || (checks.problem() && routing::connectivity().direct.is_some_and(|d| {
                d.at >= since && d.at.elapsed() < Duration::from_secs(6) && d.outcome == routing::Outcome::Verified
            })))).then_some(DesktopIssue::Uncertain)
    }
    pub(super) fn comparing(&self) -> bool { self.batch.is_some() || self.physical.is_some() }
    pub(super) fn stop(&mut self) { self.batch = None; }
    pub(super) fn restored(&self, panel: &Panel<'_>, cancelled: impl Fn() -> bool) -> DesktopIssue {
        if self.bypass != Some(true) || self.confirmed.is_none() || !self.comparable() || cancelled() {
            return DesktopIssue::Uncertain;
        }
        let round = self.measure(panel, false).and_then(|b| b.wait(&cancelled));
        if !self.comparable() || cancelled() { return DesktopIssue::Uncertain; }
        if let Some(round) = round { trace::after(round); }
        outcome(self.confirmed, round)
    }
}
