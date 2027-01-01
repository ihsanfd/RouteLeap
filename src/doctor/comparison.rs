// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded Windows-path measurements shared by Doctor and the session guard.
//! A grant lives only in this panel. Neither names, endpoints nor socket IDs
//! are part of a completed sample. The worker observes but never grants a path.
use super::{Https, Timed, WindowsDns, network};
use crate::{automatic, routing};
use std::{
    io,
    net::IpAddr,
    sync::{Arc, Mutex, atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering}, mpsc},
    time::{Duration, Instant},
};

pub(crate) const NAMES: [&str; 2] = ["example.com", "www.iana.org"];
const MAX_ROUND: Duration = Duration::from_secs(5);
const LOOKUP: Duration = Duration::from_secs(3);
static GRANT: AtomicU64 = AtomicU64::new(0);
static EPOCH: AtomicU64 = AtomicU64::new(0);
pub(super) fn cancel() { EPOCH.fetch_add(1, Ordering::AcqRel); }
static MEASURED: AtomicU64 = AtomicU64::new(0);
static BUSY: AtomicBool = AtomicBool::new(false);
static OUTSTANDING: AtomicUsize = AtomicUsize::new(0);

pub(super) fn approve() { GRANT.fetch_or(1, Ordering::AcqRel); }
pub fn revoke_network() {
    GRANT.try_update(Ordering::AcqRel, Ordering::Acquire, |g| Some(g.wrapping_add(2) & !1)).unwrap();
}
pub fn refresh_network() { GRANT.fetch_add(2, Ordering::AcqRel); }

#[derive(Clone, Copy)]
pub(crate) struct Scope {
    grant: u64,
    epoch: u64,
    revision: (u64, u64),
    routes: automatic::Routes,
    policy: u64,
}
impl Scope {
    fn policy(routes: automatic::Routes) -> Option<u64> {
        let policy = routing::Scope::sample(true)
            .or_else(|e| {
                if e.kind() == io::ErrorKind::NotFound {
                    routing::Scope::sample(false)
                } else {
                    Err(e)
                }
            })
            .ok()?;
        let servers =
            crate::tunnel::dns::physical::discover(routes.interface(false), routes.interface(true));
        Some(policy.comparison_key(&servers))
    }
    pub(crate) fn capture(automatic: bool) -> Option<Self> {
        let grant = GRANT.load(Ordering::Acquire);
        if grant & 1 == 0 || (automatic && MEASURED.load(Ordering::Acquire) == grant) { return None; }
        let routes = automatic::route_state();
        Some(Self {
            grant,
            epoch: EPOCH.load(Ordering::Acquire),
            revision: routing::revisions(),
            routes,
            policy: Self::policy(routes)?,
        })
    }
    pub(crate) fn completed(self) { MEASURED.store(self.grant, Ordering::Release); }
    pub(crate) fn same_network(self, other: Self) -> bool {
        // One routing reset is the controller's own session teardown. It
        // increments both revisions. A policy edit changes their difference.
        self.grant == other.grant
            && self.routes == other.routes
            && self.policy == other.policy
            && self.revision.0.wrapping_sub(self.revision.1)
                == other.revision.0.wrapping_sub(other.revision.1)
    }
    pub(crate) fn live(self) -> bool {
        self.grant == GRANT.load(Ordering::Acquire) && self.revision == routing::revisions()
            && self.epoch == EPOCH.load(Ordering::Acquire)
    }
    pub(crate) fn current(self) -> bool {
        self.live()
            && self.routes == automatic::route_state()
            && Self::policy(self.routes) == Some(self.policy)
    }
}

// Only count a question while the corresponding family is being measured.
// Overlap with another request for the same name is not proof of its owner.
static QUESTIONS: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
static OBSERVE: AtomicUsize = AtomicUsize::new(0);
pub(crate) fn question(name: &str, kind: u16) -> bool {
    let mask = OBSERVE.load(Ordering::Acquire);
    if mask == 0 || !matches!(kind, 1 | 28) { return false; }
    let Some(index) = NAMES.iter().position(|&n| name == n) else { return false };
    let i = index + 2 * usize::from(kind == 28);
    if mask & (1 << i) == 0 { return false; }
    QUESTIONS[i].fetch_add(1, Ordering::Relaxed);
    true
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Path { #[default] Unknown, OutsideSession, Direct, Tunnel, Blocked }
impl Path {
    pub(crate) fn from_bits(bits: u32, i: u8) -> Self {
        match (bits >> (8 + i)) & 0x111 {
            1 => Self::Direct, 0x10 => Self::Tunnel, 0x100 => Self::Blocked, _ => Self::Unknown,
        }
    }
}
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub(crate) struct Sample {
    pub dns: Option<Timed<WindowsDns>>,
    pub local: Option<bool>,
    pub https: Option<Timed<Https>>,
    pub path: Path,
}
impl Sample {
    pub fn resolved(self) -> bool { self.dns.is_some_and(|d| d.outcome == WindowsDns::Resolved) }
    pub fn verified(self) -> bool { self.resolved() && self.https.is_some_and(|h| h.outcome.verified()) }
    pub fn total(self) -> Option<Duration> { Some(self.dns?.elapsed + self.https?.elapsed) }
}
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub(crate) struct Round {
    pub rows: [Sample; 4],
    pub elapsed: Duration,
    pub hint: Option<bool>,
}
impl Round {
    pub fn pair(&self, family: usize) -> &[Sample] { &self.rows[family * 2..family * 2 + 2] }
    pub fn measured(&self) -> bool { self.rows.iter().any(|s| s.dns.is_some()) }
    pub fn direct(&self, family: usize) -> bool {
        self.pair(family)
            .iter()
            .all(|s| s.path == Path::Direct && s.verified())
    }
    pub fn dns_loss(&self, family: usize) -> bool {
        self.pair(family)
            .iter()
            .all(|s| s.dns.is_some_and(|d| d.outcome.lookup_failed()))
    }
    pub fn transport_loss(&self, family: usize) -> bool {
        self.pair(family).iter().all(|s| {
            s.resolved()
                && s.https
                    .is_some_and(|h| matches!(h.outcome, Https::Tcp | Https::NoReply))
        })
    }
    pub fn mixed(&self) -> bool {
        // No route means no sample. A negative DNS answer is not a failed
        // transport or a broken resolver, even when another address resolves.
        let resolved = self.rows.iter().any(|s| s.resolved());
        let verified = self.rows.iter().any(|s| s.verified());
        self.rows.iter().any(|s| {
            (resolved && s.dns.is_some_and(|d| d.outcome.lookup_failed()))
                || (verified
                    && (s.dns.is_some_and(|d| {
                        matches!(d.outcome, WindowsDns::Denied | WindowsDns::Unsafe)
                    }) || s.https.is_some_and(|h| !h.outcome.verified())))
        })
    }
}

pub(crate) struct Command {
    pub index: u8,
    pub bind: Option<(IpAddr, u16)>,
    pub answer: mpsc::SyncSender<Path>,
}
static AUDITOR: Mutex<Option<mpsc::SyncSender<Command>>> = Mutex::new(None);
pub(crate) struct Auditor(mpsc::Receiver<Command>);
impl Auditor {
    pub fn open() -> Self {
        let (tx, rx) = mpsc::sync_channel(8);
        *AUDITOR.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
        Self(rx)
    }
    pub fn pending(&self) -> impl Iterator<Item = Command> + '_ { self.0.try_iter() }
}
impl Drop for Auditor {
    fn drop(&mut self) { AUDITOR.lock().unwrap_or_else(|e| e.into_inner()).take(); }
}
fn exchange(tx: &mpsc::SyncSender<Command>, i: usize, bind: Option<(IpAddr, u16)>, end: Instant) -> Option<Path> {
    let (answer, rx) = mpsc::sync_channel(1);
    tx.try_send(Command { index: i as u8, bind, answer }).ok()?;
    rx.recv_timeout(end.saturating_duration_since(Instant::now()).min(Duration::from_millis(600))).ok()
}

struct Permit;
impl Drop for Permit {
    fn drop(&mut self) { OUTSTANDING.fetch_sub(1, Ordering::AcqRel); }
}

enum Update { Dns(usize, Timed<WindowsDns>), Done(usize, Option<Timed<Https>>, Path) }
pub(crate) struct Batch {
    scope: Scope,
    start: Instant,
    stop: Arc<AtomicBool>,
    receiver: mpsc::Receiver<Update>,
    pending: usize,
    counts: [u64; 4],
    round: Round,
    active: bool,
}
impl Drop for Batch {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        OBSERVE.store(0, Ordering::Release);
        BUSY.store(false, Ordering::Release);
    }
}
// Both address families must respect the same destination policy.
fn candidates(eligible: impl Fn(&str) -> bool) -> impl Iterator<Item = (usize, &'static str)> {
    let allowed = NAMES.map(eligible);
    (0..4).filter_map(move |i| allowed[i % 2].then_some((i, NAMES[i % 2])))
}

impl Batch {
    // Manual and post-disconnect checks share the same filter admission.
    pub(super) fn filtered(scope: Scope, active: bool, cancelled: impl Fn() -> bool) -> io::Result<Option<Round>> {
        let filters = crate::tunnel::filters::Rules::load()?;
        if cancelled() { return Err(io::ErrorKind::Interrupted.into()); }
        let batch = Self::begin(scope, active, |name| !filters.blocks(name));
        let round = batch.and_then(|b| b.wait(&cancelled));
        if cancelled() || !scope.current() { return Err(io::ErrorKind::Interrupted.into()); }
        Ok(round)
    }

    pub fn begin(scope: Scope, active: bool, eligible: impl Fn(&str) -> bool) -> Option<Self> {
        if !scope.current() || BUSY.swap(true, Ordering::AcqRel) { return None; }
        let (tx, receiver) = mpsc::channel();
        let start = Instant::now();
        let end = start + MAX_ROUND;
        let mut batch = Self {
            scope, start, stop: Arc::new(AtomicBool::new(false)), receiver, pending: 0,
            counts: std::array::from_fn(|i| QUESTIONS[i].load(Ordering::Acquire)),
            round: Round { hint: automatic::internet_hint(), ..Default::default() }, active,
        };
        let auditor = AUDITOR.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if active != auditor.is_some() { return None; }
        for (i, name) in candidates(|name| eligible(name) && !routing::forced(name)
            && !routing::saved(name) && !super::cooling(name))
        {
            let v6 = i >= 2;
            if !scope.routes.available(v6) { continue; }
            // Bound even non-cancellable OS calls. A saturated pool is missing
            // evidence, never a failed lookup, and cannot drive a rollback.
            if OUTSTANDING.try_update(Ordering::AcqRel, Ordering::Acquire, |n| (n < 12).then_some(n + 1)).is_err() { continue; }
            let permit = Permit;
            let stop = batch.stop.clone();
            let tx = tx.clone();
            let auditor = auditor.clone();
            if active { OBSERVE.fetch_or(1 << i, Ordering::Release); }
            let job = std::thread::Builder::new().name("routeleap-control".into()).spawn(move || {
                let _permit = permit;
                let current = || !stop.load(Ordering::Acquire) && scope.live();
                let at = Instant::now();
                let result = network::lookup(name, v6, start + LOOKUP, &current);
                let now = Instant::now();
                if !current() { return; }
                let outcome = if now >= start + LOOKUP { WindowsDns::NoReply }
                    else { result.map_or_else(|failure| failure, |_| WindowsDns::Resolved) };
                let dns = Timed { at: now, elapsed: now.duration_since(at), outcome };
                if tx.send(Update::Dns(i, dns)).is_err() { return; }
                let mut path = Path::Unknown;
                let mut test = None;
                if let Ok(peer) = result && outcome == WindowsDns::Resolved && current() {
                    let mut bound = false;
                    let mut bind = |port| {
                        if !current() { return false; }
                        if let Some(tx) = &auditor {
                            bound = exchange(tx, i, Some((peer.ip(), port)), end).is_some();
                            return bound && current();
                        }
                        path = Path::OutsideSession;
                        true
                    };
                    let outcome = network::https(name, peer, end, &current, &mut bind);
                    let at = Instant::now();
                    if let Some(tx) = &auditor && bound {
                        path = exchange(tx, i, None, end).unwrap_or_default();
                    }
                    if !active || bound { test = Some(Timed { at, elapsed: at.duration_since(now), outcome }); }
                }
                let _ = tx.send(Update::Done(i, test, path));
            });
            if job.is_ok() { batch.pending |= 1 << i; }
        }
        Some(batch)
    }

    pub fn poll(&mut self) -> Option<Round> {
        if !self.scope.live() { return Some(Round::default()); }
        for update in self.receiver.try_iter() {
            match update {
                Update::Dns(i, dns) => self.round.rows[i].dns = Some(dns),
                Update::Done(i, https, path) => {
                    self.pending &= !(1 << i);
                    self.round.rows[i].https = https;
                    self.round.rows[i].path = path;
                }
            }
        }
        let now = Instant::now();
        let elapsed = now.duration_since(self.start);
        if elapsed >= LOOKUP {
            for (i, row) in self.round.rows.iter_mut().enumerate() {
                if self.pending & (1 << i) != 0 && row.dns.is_none() {
                    row.dns = Some(Timed { at: now, outcome: WindowsDns::NoReply, elapsed });
                    self.pending &= !(1 << i);
                }
            }
        }
        if self.pending != 0 && elapsed < MAX_ROUND { return None; }
        if !self.scope.current() { return Some(Round::default()); }
        for (i, row) in self.round.rows.iter_mut().enumerate() {
            if self.active && row.dns.is_some() {
                row.local = Some(QUESTIONS[i].load(Ordering::Acquire) != self.counts[i]);
            }
            if self.pending & (1 << i) != 0 && row.resolved() {
                row.https = Some(Timed { at: now, outcome: Https::NoReply, elapsed: now.saturating_duration_since(row.dns.unwrap().at) });
            }
        }
        self.round.elapsed = elapsed;
        self.round.hint = automatic::internet_hint();
        Some(self.round)
    }

    pub fn wait(mut self, cancelled: impl Fn() -> bool) -> Option<Round> {
        while !cancelled() {
            if let Some(done) = self.poll() { return done.measured().then_some(done); }
            std::thread::sleep(Duration::from_millis(10));
        }
        None
    }
}
