// SPDX-License-Identifier: AGPL-3.0-only
//! A durable rule is not an IP lease. Revalidate on this network before publishing it.
use super::{Resolve, ResolveAll, Worker, now, probe};
use crate::routing::{self, Route};
use crate::doctor;
use crate::{
    automatic::bridge::{Change, Feedback, SLOTS, Signal},
    tunnel::dns::DnsCheck,
};
use std::{
    collections::{BTreeSet, HashSet},
    hash::{BuildHasher, RandomState},
    io,
    net::Ipv4Addr,
    sync::{Arc, RwLock, atomic::AtomicU64},
    thread,
    time::{Duration, Instant},
};

const BACKOFF: [u64; 3] = [300_000, 900_000, 3_600_000];
const LIFE: u64 = 60_000;
const WIDTH: usize = 4;
const CACHED: u8 = 8; // Local trigger only, never accepted from packet IPC.
const RESTORE_BUDGET: u64 = 2_000;
// One authenticated, controller-only socket. Never authorize this host for other apps.
const CONNECT_CHECK: &str = "www.cloudflare.com";

fn reject_backoff(tier: usize) -> (usize, u64) {
    let tier = tier.min(4);
    ((tier + 1).min(4), (5_000u64 << tier).min(LIFE))
}

// Installation already schedules the first 5-minute check. Subsequent
// failures back off to 15 and 60 minutes. A success restores the short delay.
fn recheck_backoff(tier: usize, success: bool) -> (usize, u64) {
    if success {
        (0, BACKOFF[0])
    } else {
        let next = tier.saturating_add(1).min(BACKOFF.len() - 1);
        (next, BACKOFF[next])
    }
}

#[derive(Default)]
pub(super) struct Routes {
    names: BTreeSet<String>,
}
impl Routes {
    pub fn contains(&self, name: &str, _ip: Ipv4Addr) -> bool {
        self.names.contains(name)
    }
    fn publish(&mut self, entry: &Entry) {
        self.names.insert(entry.signal.name.clone());
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Direct,
    Suspected,
    Verifying,
    Tunneled,
    RecheckingDirect,
}
struct Entry {
    signal: Signal,
    state: State,
    direct_status: &'static str,
    touched: u64,
    last_saved: u64,
    due: u64,
    tier: usize,
    successes: u8,
    refresh_after: u64,
    waiting_ips: Vec<Ipv4Addr>,
    apps: Vec<u64>,
    dns: Option<DnsCheck>,
}
impl Entry {
    fn elapsed(&self) -> u64 {
        now().saturating_sub(self.signal.at)
    }
    fn status(&self) -> &'static str {
        match self.state {
            State::Direct => self.direct_status,
            State::Suspected | State::Verifying => match self.signal.reason {
                1 => "dns-check",
                2 => "reset-check",
                3 => "timeout-check",
                7 => "tls-check",
                CACHED => "cached-check",
                _ => "verifying",
            },
            State::Tunneled | State::RecheckingDirect => match self.signal.reason {
                1 => "dns",
                2 => "rst",
                3 => "timeout",
                7 => "tls-alert",
                CACHED => "cached",
                _ => "verifying",
            },
        }
    }
    fn reject(&mut self, slot: u16, status: &'static str) {
        self.state = State::Direct;
        self.direct_status = status;
        let (next, delay) = if status == "direct-ok" {
            (0, 0)
        } else {
            reject_backoff(self.tier)
        };
        self.due = now().saturating_add(delay);
        self.tier = next;
        println!("slot={slot} state=Direct result={status} backoff_ms={delay} elapsed_ms={}", self.elapsed());
        self.touched = now();
        self.dns = None; // disconnect -> return original DNS response
    }
    fn expired(&self) -> bool {
        self.dns
            .as_ref()
            .is_some_and(|q| Instant::now() >= q.deadline)
    }
}
enum ResultKind {
    ConnectAddress(Option<Ipv4Addr>),
    ConnectTls(bool),
    Preflight(DnsCheck, Option<bool>),
    DoctorAddress(Option<String>, Option<Ipv4Addr>),
    DoctorResult(Option<String>, Ipv4Addr, u16, Option<bool>),
    Direct(Option<(Ipv4Addr, bool)>, Vec<Ipv4Addr>),
    Tunnel(Ipv4Addr, bool, Vec<Ipv4Addr>),
    Refresh(String, Vec<Ipv4Addr>),
}
struct Probe {
    // The connect check shares the four-probe budget, but never occupies a route.
    slot: Option<u16>,
    job: thread::JoinHandle<ResultKind>,
    cancelled: bool,
}

pub(super) struct Learning {
    entries: Vec<Option<Entry>>,
    app_exclusions: BTreeSet<String>,
    saved_apps: HashSet<u64>,
    checking: bool,
    jobs: [Option<Probe>; WIDTH],
    last: Feedback,
    next_poll: u64,
    interval: Option<u64>,
    resolve: Resolve,
    servers: Arc<[(u32, Ipv4Addr)]>,
    healthy_until: Arc<AtomicU64>,
    start: u64,
    peak: usize,
    proofs: u32,
    first_promotion: Option<u64>,
    retired: Vec<String>,
    tags: RandomState,
    resolve_all: Option<ResolveAll>,
    revisions: (u64, u64),
    labels: Vec<(u64, routing::Install)>,
    exact_exclusions: BTreeSet<routing::Digest>,
    last_proof: Option<Instant>,
    view_dirty: bool,
    seeds: std::vec::IntoIter<String>,
    learning: bool,
    manual: BTreeSet<[u8; 32]>,
    explicit: BTreeSet<String>,
    // Short negative cache for healthy physical peers; never persisted.
    healthy: std::collections::HashMap<DnsKey, Instant>,
    dns_inflight: std::collections::HashMap<DnsKey, (Instant, Vec<DnsCheck>)>,
}
fn connect_status(valid_tls: bool, path_proven: bool) -> &'static str {
    match (valid_tls, path_proven) {
        (_, false) => "no-path",
        (false, true) => "tls-failed",
        (true, true) => "verified",
    }
}

fn name_tag(tags: &RandomState, name: &str) -> u64 {
    if name.is_empty() { 0 } else { tags.hash_one(name).max(1) }
}

type DnsKey = (String, Ipv4Addr, (u64, u64));

// Keep the old verification budget independently of the DNS reply timer.
// A slow but valid handshake can help the next request, never answer twice.
fn proof_deadline(check: &DnsCheck) -> Instant {
    check.deadline.min(check.observed + Duration::from_millis(400))
}
fn dns_fresh(check: &DnsCheck, revisions: (u64, u64), time: Instant) -> bool {
    check.revisions == revisions && time < check.deadline
}

fn healthy_expiry(check: &DnsCheck) -> Instant {
    check.observed + Duration::from_secs(u64::from(check.clean[0].1).min(60))
}


fn map(worker: &mut Worker, slot: u16, check: DnsCheck, tags: &RandomState) -> io::Result<()> {
    if !dns_fresh(&check, routing::revisions(), Instant::now()) {
        return Ok(());
    }
    let tag = name_tag(tags, &check.name);
    for &(ip, ttl) in &check.clean {
        if !dns_fresh(&check, routing::revisions(), Instant::now()) {
            return Ok(());
        }
        if worker.policy(Change::Map(slot, ip, ttl.clamp(1, 60), tag))?.conflict {
            let _ = check.reply.try_send(false);
            return Ok(());
        }
    }
    // An abandoned question is not a broken controller pipe.
    let _ = check.reply.try_send(dns_fresh(&check, routing::revisions(), Instant::now()));
    Ok(())
}
fn verified_addresses(lookup: ResolveAll, name: &str) -> Vec<Ipv4Addr> {
    let mut addresses = Vec::new();
    if let Ok(answer) = lookup(name) {
        for addr in answer {
            if let std::net::IpAddr::V4(v4) = addr
                && crate::client_hello::public(addr)
                && !crate::automatic::known_block_page(addr)
                && !addresses.contains(&v4) {
                addresses.push(v4);
            }
        }
    }
    addresses
}
impl Learning {
    pub(super) fn new(
        resolve: Resolve,
        interval: Option<u64>,
        servers: Arc<[(u32, Ipv4Addr)]>,
        resolve_all: Option<ResolveAll>,
    ) -> Self {
        Self {
            entries: Vec::new(),
            app_exclusions: BTreeSet::new(),
            saved_apps: HashSet::new(),
            checking: resolve_all.is_some(),
            learning: true,
            manual: BTreeSet::new(),
            explicit: BTreeSet::new(),
            healthy: Default::default(),
            dns_inflight: Default::default(),
            jobs: std::array::from_fn(|_| None),
            last: Feedback::default(),
            next_poll: 0,
            interval,
            resolve,
            servers,
            healthy_until: Arc::default(),
            start: now(),
            peak: 0,
            proofs: 0,
            first_promotion: None,
            retired: Vec::new(),
            tags: RandomState::new(),
            resolve_all,
            revisions: (u64::MAX, routing::revisions().1),
            labels: Vec::new(),
            exact_exclusions: BTreeSet::new(),
            last_proof: None,
            view_dirty: false,
            // Limit unsolicited refresh traffic; all other rules warm on demand via DNS.
            seeds: if resolve_all.is_some() {
                let mut names = routing::cached_names();
                names.truncate(16);
                names
            } else { Vec::new() }.into_iter(),
        }
    }
    pub(super) fn restoring(&self) -> bool {
        now().saturating_sub(self.start) < RESTORE_BUDGET && (self.seeds.len() > 0 ||
            self.entries.iter().flatten().any(|e| e.signal.reason == CACHED
                && matches!(e.state, State::Suspected | State::Verifying)))
    }

    fn restore(&mut self, worker: &mut Worker, time: u64) -> io::Result<()> {
        if self.seeds.len() == 0 {
            return Ok(());
        }
        if time.saturating_sub(self.start) >= RESTORE_BUDGET {
            self.seeds = Vec::new().into_iter();
            return Ok(());
        }
        // Live signals take priority; never evict a current route to restore a hint.
        let busy = self.entries.iter().flatten()
            .filter(|e| matches!(e.state, State::Suspected | State::Verifying)).count();
        for _ in busy..WIDTH {
            let Some(name) = self.seeds.next() else { break };
            if self.entries.len() >= SLOTS && !self.entries.iter().any(Option::is_none) { break; }
            if routing::direct(&name) || !crate::automatic::bridge::exact(&name)
                || self.entries.iter().flatten().any(|e| e.signal.name == name) {
                continue;
            }
            self.observe(worker, Signal {
                name, ip: Ipv4Addr::UNSPECIFIED, app: 0, reason: CACHED, at: time,
            }, None)?;
        }
        Ok(())
    }

    fn refresh_view(&mut self) {
        if !self.view_dirty {
            return;
        }
        self.view_dirty = false;
        let mut rows = Vec::new();
        let mut associations = std::collections::HashMap::<u64, usize>::new();
        for entry in self.entries.iter().flatten() {
            if matches!(entry.signal.reason, 5 | 6) {
                continue;
            }
            if !matches!(entry.state, State::Tunneled | State::RecheckingDirect) {
                continue;
            }
            rows.push(Route { name: entry.signal.name.clone(), hash: None, reason: entry.status(), app: false, active: true, last_seen: 0 });
            for &id in &entry.apps {
                *associations.entry(id).or_default() += 1;
            }
        }
        for (id, (label, hash, root)) in self.labels.iter().rev()
            .filter(|(id, (label, hash, _))| associations.get(id).copied().unwrap_or(0) >= 2
                && !routing::direct_app(label) && !self.exact_exclusions.contains(hash))
            .take(self.last.promoted as usize) {
            if self.resolve_all.is_some() && !self.saved_apps.contains(id) {
                if routing::remember_app(label, *hash, *root, self.revisions.1).is_ok() {
                    self.saved_apps.insert(*id);
                } else {
                    eprintln!("app_storage_failed=true");
                }
            }
            rows.push(Route { name: label.clone(), hash: Some(*hash), reason: "app", app: true, active: true, last_seen: 0 });
        }
        if !self.manual.is_empty() {
            for (name, key) in routing::selected_apps() {
                if self.manual.contains(&key) && !rows.iter().any(|r| r.hash == Some(key)) {
                    rows.push(Route { name, hash: Some(key), app: true, reason: "manual", active: false, last_seen: 0 });
                }
            }
        }
        routing::publish_current(self.revisions, self.last_proof, rows);
        routing::request_sample();
    }

    fn apply_preferences(&mut self, worker: &mut Worker, routes: &RwLock<Routes>) -> io::Result<()> {
        let revisions = routing::revisions();
        if self.revisions == revisions {
            return Ok(());
        }
        let reset = revisions.1 != self.revisions.1;
        if reset {
            self.last = worker.policy(Change::Reset)?;
            self.invalidate_learned();
            doctor::clear_warnings();
        }
        let excluded: BTreeSet<_> = routing::app_exclusions().into_iter().collect();
        for label in excluded.difference(&self.app_exclusions) {
            worker.policy(Change::AppException(label.clone(), true))?;
        }
        for label in self.app_exclusions.difference(&excluded) {
            worker.policy(Change::AppException(label.clone(), false))?;
        }
        self.app_exclusions = excluded;
        let exact = routing::exact_exclusions();
        for hash in exact.difference(&self.exact_exclusions) {
            worker.policy(Change::ExactException(*hash, true))?;
        }
        for hash in self.exact_exclusions.difference(&exact) {
            worker.policy(Change::ExactException(*hash, false))?;
        }
        self.exact_exclusions = exact;
        self.labels.retain(|(id, (label, hash, _))| {
            if !self.app_exclusions.contains(label) && !self.exact_exclusions.contains(hash) { return true; }
            self.saved_apps.remove(id);
            for entry in self.entries.iter_mut().flatten() {
                entry.apps.retain(|app| app != id);
            }
            false
        });
        let enabled = routing::learning();
        if self.learning != enabled {
            self.learning = enabled;
            worker.policy(Change::Learning(enabled))?;
        }
        let manual: BTreeSet<_> = routing::selected_apps().into_iter().map(|(_, key)| key).collect();
        for key in self.manual.difference(&manual) {
            worker.policy(Change::ManualApp(*key, false))?;
        }
        for key in manual.difference(&self.manual) {
            worker.policy(Change::ManualApp(*key, true))?;
        }
        self.manual = manual;
        let explicit: BTreeSet<_> = routing::manual_sites().into_iter().collect();
        let additions: Vec<_> = explicit.difference(&self.explicit).cloned().collect();
        self.explicit = explicit;
        for (i, item) in self.entries.iter_mut().enumerate() {
            let Some(entry) = item else { continue };
            let cancelled = !enabled && matches!(entry.state, State::Suspected | State::Verifying)
                && !routing::saved(&entry.signal.name) && !routing::forced(&entry.signal.name);
            if !cancelled && !routing::direct(&entry.signal.name) {
                continue;
            }
            if self.last.installed.contains(i) {
                self.last = worker.policy(Change::Exclude(i as u16))?;
            }
            for (index, probe) in self.jobs.iter_mut().enumerate() {
                if let Some(probe) = probe && probe.slot == Some(i as u16) && !probe.cancelled {
                    probe.cancelled = true;
                    worker.policy(Change::Probe(index as u8, None))?;
                }
            }
            *item = None;
        }
        routes.write().map_err(|_| io::ErrorKind::BrokenPipe)?.names
            .retain(|name| !reset && !routing::direct(name));
        self.view_dirty = true;
        self.revisions = revisions;
        if self.resolve_all.is_some() {
            for name in additions {
                self.observe(worker, Signal {name, ip: Ipv4Addr::UNSPECIFIED, app:0, reason:CACHED, at:now()}, None)?;
            }
            routing::acknowledge(revisions.1);
        }
        Ok(())
    }

    fn invalidate_learned(&mut self) {
        // The worker cleared all leases, including unbound probes. Keep the
        // threads in their slots until joined; a late answer cannot own a new slot.
        for job in self.jobs.iter_mut().flatten() {
            job.cancelled = true;
        }
        self.entries.clear();
        self.manual.clear();
        self.explicit.clear();
        self.healthy.clear();
        self.dns_inflight.clear();
        self.retired.clear();
        self.seeds = Vec::new().into_iter();
        self.labels.clear();
        self.saved_apps.clear();
        self.healthy_until = Arc::default();
        self.checking = self.resolve_all.is_some() && self.last_proof.is_none();
    }

    fn concurrency(&self) -> usize {
        self.jobs.iter().flatten().count()
    }
    pub(super) fn active_count(&self) -> usize {
        self.last.installed.count_ones() as usize + self.last.promoted as usize
    }
    pub(super) fn busy(&self) -> bool {
        self.jobs.iter().any(Option::is_some)
    }
    pub(super) fn report(&self) {
        println!(
            "auto_rules={} promoted_apps={} active_rules={} tunnel_proofs={} verifying={} peak_probes={} promotion_ms={}",
            self.last.installed.count_ones(),
            self.last.promoted,
            self.last.active.count_ones(),
            self.proofs,
            self.concurrency(),
            self.peak,
            self.first_promotion.unwrap_or(0)
        );
    }
    pub(super) fn control(&mut self, worker: &mut Worker, recovery: bool) -> io::Result<()> {
        self.observe(
            worker,
            Signal {
                name: if recovery {
                    "example.com"
                } else {
                    "negative-check.routeleap.example.com"
                }
                .into(),
                app: 0,
                ip: Ipv4Addr::UNSPECIFIED,
                reason: if recovery { 6 } else { 5 },
                at: now(),
            },
            None,
        )
    }
    pub(super) fn dns(&mut self, worker: &mut Worker, q: DnsCheck) -> io::Result<()> {
        if !dns_fresh(&q, routing::revisions(), Instant::now())
            || (!q.direct && routing::direct(&q.name)) {
            return Ok(());
        }
        if q.direct {
            let tag = name_tag(&self.tags, &q.name);
            for &(ip, ttl) in &q.clean {
                if !dns_fresh(&q, routing::revisions(), Instant::now()) {
                    return Ok(());
                }
                worker.policy(Change::Direct(ip, ttl.clamp(1, 86_400), tag))?;
            }
            // Never share evidence across names, peers, or policy revisions.
            if self.resolve_all.is_none() || !self.learning || !routing::learning()
                || q.name.is_empty() || routing::direct(&q.name) || q.clean.is_empty() {
                let _ = q.reply.try_send(false);
                return Ok(());
            }
            let ip = q.clean[0].0;
            let key = (q.name.clone(), ip, q.revisions);
            let time = Instant::now();
            self.healthy.retain(|_, until| *until > time);
            self.dns_inflight.retain(|_, (deadline, _)| *deadline > time);
            if healthy_expiry(&q) > time && self.healthy.contains_key(&key) {
                let _ = q.reply.try_send(false);
            } else if let Some((_, waiters)) = self.dns_inflight.get_mut(&key) {
                if waiters.len() < 64 {
                    waiters.push(q);
                } else {
                    let _ = q.reply.try_send(false);
                }
            } else if let Some(free) = self.jobs.iter_mut().find(|job| job.is_none()) {
                let deadline = proof_deadline(&q);
                if deadline <= time { return Ok(()); }
                let job = thread::Builder::new().spawn(move || {
                    let result = probe::first_tls(&q.name, ip, deadline);
                    ResultKind::Preflight(q, result)
                })?;
                self.dns_inflight.insert(key, (deadline, Vec::new()));
                *free = Some(Probe { slot: None, job, cancelled: false });
            } else {
                let _ = q.reply.try_send(false);
            }
            return Ok(());
        }
        let left = q
            .deadline
            .saturating_duration_since(Instant::now())
            .as_millis() as u64;
        if left == 0 || q.clean.is_empty() {
            return Ok(());
        }
        let signal = Signal {
            name: q.name.clone(),
            ip: q.original,
            reason: if crate::automatic::known_block_page(q.original.into()) { 1 } else if routing::saved(&q.name) || routing::forced(&q.name) { CACHED } else { 2 },
            app: 0,
            at: now().saturating_sub(2000u64.saturating_sub(left)),
        };
        self.observe(worker, signal, Some(q))
    }
    fn observe(
        &mut self,
        worker: &mut Worker,
        signal: Signal,
        dns: Option<DnsCheck>,
    ) -> io::Result<()> {
        let time = now();
        if !self.learning && !matches!(signal.reason,5|6) && !routing::saved(&signal.name) && !routing::forced(&signal.name) {
            return Ok(());
        }
        if time.saturating_sub(signal.at) >= LIFE
            || (signal.reason != 6 && routing::direct(&signal.name)) {
            return Ok(());
        }
        let mut tier = 0;
        let i = if let Some(i) = self
            .entries
            .iter()
            .position(|s| s.as_ref().is_some_and(|e| e.signal.name == signal.name))
        {
            let e = self.entries[i].as_mut().unwrap();
            e.touched = time;
            let installed = matches!(e.state, State::Tunneled | State::RecheckingDirect);
            if self.learning && signal.app != 0 && !e.apps.contains(&signal.app) {
                if e.apps.len() == 16 {
                    e.apps.remove(0);
                }
                e.apps.push(signal.app);
                if installed {
                    self.last = worker.policy(Change::Associate(i as u16, signal.app))?;
                    self.view_dirty = true;
                }
            }
            if installed {
                if let Some(check) = dns {
                    map(worker, i as u16, check, &self.tags)?;
                } else if signal.reason == 4 && time >= e.refresh_after
                    && let Some(resolve) = self.resolve_all
                    && let Some(free) = self.jobs.iter_mut().find(|p| p.is_none()) {
                    // An independent browser DNS cache may outlive a mapping.
                    // A visible SNI alone must not authorize its destination.
                    e.refresh_after = time + 15_000;
                    let job = thread::Builder::new().spawn(move || {
                        let addresses = verified_addresses(resolve, &signal.name);
                        ResultKind::Refresh(signal.name, addresses)
                    })?;
                    *free = Some(Probe { slot: Some(i as u16), job, cancelled: false });
                }
                return Ok(());
            }
            if e.state != State::Direct {
                if e.dns.is_none() {
                    e.dns = dns;
                }
                return Ok(());
            }
            if time < e.due || signal.reason == 4 {
                return Ok(());
            }
            tier = e.tier;
            i
        } else {
            if signal.reason == 4 {
                return Ok(());
            }
            let free = self.entries.iter().position(Option::is_none).or_else(|| {
                if self.entries.len() < SLOTS {
                    self.entries.push(None);
                    return Some(self.entries.len() - 1);
                }
                self.entries
                    .iter()
                    .enumerate()
                    .filter_map(|(i, opt)| {
                        let e = opt.as_ref()?;
                        (e.state == State::Direct && time >= e.due).then_some((e.touched, i))
                    })
                    .min()
                    .map(|(_, i)| i)
            });
            if let Some(slot) = free {
                slot
            } else {
                // Removal itself atomically refuses to retire an active flow.
                let candidate = self
                    .entries
                    .iter()
                    .enumerate()
                    .filter_map(|(i, opt)| {
                        let e = opt.as_ref()?;
                        (e.state == State::Tunneled && !self.last.active.contains(i))
                            .then_some((e.touched, i))
                    })
                    .min()
                    .map(|(_, i)| i);
                let Some(slot) = candidate else { return Ok(()) };
                self.last = worker.policy(Change::Remove(slot as u16))?;
                if self.last.installed.contains(slot) {
                    return Ok(());
                }
                self.view_dirty = true;
                self.retired
                    .push(self.entries[slot].as_ref().unwrap().signal.name.clone());
                slot
            }
        };
        let reason = match signal.reason {
            1 => "dns",
            2 => "rst",
            3 => "timeout",
            5 => "negative-control",
            6 => "recovery-control",
            7 => "tls-alert",
            CACHED => "cached",
            _ => return Ok(()),
        };
        let apps = if self.learning && signal.app > 0 {
            vec![signal.app]
        } else {
            Vec::new()
        };
        println!(
            "slot={i} state=Suspected trigger={reason} detected_ms={} elapsed_ms={}",
            signal.at.saturating_sub(self.start),
            time.saturating_sub(signal.at)
        );
        self.view_dirty = true;
        self.entries[i] = Some(Entry {
            signal,
            state: State::Suspected,
            direct_status: "unverified",
            touched: time,
            last_saved: time,
            due: time,
            tier,
            successes: 0,
            refresh_after: 0,
            waiting_ips: Vec::new(),
            apps,
            dns,
        });
        Ok(())
    }
    fn finish_connect(&mut self, index: usize, result: ResultKind, worker: &mut Worker) -> io::Result<()> {
        let status = match result {
            ResultKind::Preflight(q, outcome) => {
                let time = Instant::now();
                let key = (q.name.clone(), q.clean[0].0, q.revisions);
                let expected = proof_deadline(&q);
                // Entries may have expired and been replaced while a job was running.
                let waiters = if self.dns_inflight.get(&key).is_some_and(|(deadline, _)| *deadline == expected) {
                    self.dns_inflight.remove(&key).map(|(_, waiters)| waiters).unwrap_or_default()
                } else {
                    Vec::new()
                };
                let current = q.revisions == routing::revisions() && self.learning
                    && routing::learning() && !routing::direct(&q.name);
                if current && outcome == Some(true) && time < expected && self.healthy.len() < SLOTS {
                    let expiry = healthy_expiry(&q);
                    if expiry > time {
                        self.healthy.insert(key, expiry);
                    }
                }
                let failed = current && outcome == Some(false) && time < expected;
                let _ = q.reply.try_send(failed && time < q.deadline);
                for waiter in waiters {
                    let _ = waiter.reply.try_send(failed && time < waiter.deadline);
                }
                return Ok(());
            }
            ResultKind::DoctorAddress(target, Some(ip)) => {
                let name = target.as_deref().unwrap_or(CONNECT_CHECK).to_owned();
                if routing::direct(&name) {doctor::cancel(); return Ok(());}
                let socket=probe::Bound::new()?;
                worker.policy(Change::Probe(index as u8, Some((ip,socket.port))))?;
                let job=thread::Builder::new().spawn(move || {
                    let aaaa=Some(doctor::nodata(&name));
                    let deadline=Instant::now()+Duration::from_secs(4);
                    let code=socket.inspect(&name,ip,deadline);
                    ResultKind::DoctorResult(target,ip,code,aaaa)
                })?;
                self.jobs[index]=Some(Probe{slot:None,job,cancelled:false});
                return Ok(());
            }
            ResultKind::DoctorAddress(_,None)=>{doctor::unresolved();return Ok(());}
            ResultKind::DoctorResult(target,ip,code,aaaa)=>{
                let proof=worker.policy(Change::Probe(index as u8,None))?.probes & (1<<index) != 0;
                let mut conflict=false;
                if proof && code!=0 {
                    if target.is_none() {
                        self.last_proof=Some(Instant::now());
                        routing::set_internet("verified");
                        self.view_dirty=true;
                    }
                    if let Some(name)=&target && !routing::direct(name)
                        && let Some(slot)=self.entries.iter().position(|e|e.as_ref().is_some_and(|e| e.signal.name==*name && matches!(e.state,State::Tunneled|State::RecheckingDirect))) {
                        conflict=worker.policy(Change::Map(slot as u16,ip,60,name_tag(&self.tags,name)))?.conflict;
                    }
                } else if target.is_none() {
                    self.last_proof=None;
                    routing::set_internet(connect_status(false,proof));
                    self.view_dirty=true;
                    doctor::health_failed();
                }
                doctor::finish(target.as_deref(),code,proof,aaaa,conflict);
                return Ok(());
            }
            ResultKind::ConnectAddress(Some(ip)) => {
                let socket = probe::Bound::new()?;
                worker.policy(Change::Probe(index as u8, Some((ip, socket.port))))?;
                let deadline = Instant::now() + Duration::from_secs(3);
                let job = thread::Builder::new().spawn(move || {
                    ResultKind::ConnectTls(socket.verify(CONNECT_CHECK, ip, deadline))
                })?;
                self.jobs[index] = Some(Probe { slot: None, job, cancelled: false });
                return Ok(());
            }
            ResultKind::ConnectAddress(None) => "dns-failed",
            ResultKind::ConnectTls(valid) => {
                let inbound = worker.policy(Change::Probe(index as u8, None))?.probes;
                connect_status(valid, inbound & (1 << index) != 0)
            }
            _ => unreachable!(),
        };
        println!("startup_tls={status} elapsed_ms={}", now().saturating_sub(self.start));
        if status == "verified" {
            self.last_proof = Some(Instant::now());
        }
        // A concurrently verified route is also valid proof of tunnel reachability.
        routing::set_internet(if self.last_proof.is_some() { "verified" } else { status });
        self.view_dirty = true;
        Ok(())
    }

    fn finish(
        &mut self,
        index: usize,
        worker: &mut Worker,
        routes: &RwLock<Routes>,
    ) -> io::Result<()> {
        let Probe { slot, job, cancelled } = self.jobs[index].take().unwrap();
        let result = job.join().map_err(|_| io::Error::other("probe thread failed"))?;
        if cancelled || self.revisions.1 != routing::revisions().1 {
            return Ok(());
        }
        let Some(slot) = slot else {
            return self.finish_connect(index, result, worker);
        };
        let i = slot as usize;
        if let ResultKind::Refresh(name, addresses) = result {
            if let Some(e) = &self.entries[i]
                && e.signal.name == name
                && matches!(e.state, State::Tunneled | State::RecheckingDirect)
                && !routing::direct(&e.signal.name) {
                let tag = name_tag(&self.tags, &e.signal.name);
                for address in addresses {
                    worker.policy(Change::Map(slot, address, 60, tag))?;
                }
            }
            return Ok(());
        }
        self.view_dirty = true;
        let e = self.entries[i].as_mut().unwrap();
        if e.signal.reason != 6 && routing::direct(&e.signal.name) {
            // A user exclusion can race the TLS completion by one tick.
            if matches!(result, ResultKind::Tunnel(..)) {
                worker.policy(Change::Probe(index as u8, None))?;
            }
            return Ok(());
        }
        match result {
            ResultKind::Refresh(..) | ResultKind::ConnectAddress(_) | ResultKind::ConnectTls(_)
                | ResultKind::Preflight(..) | ResultKind::DoctorAddress(..) | ResultKind::DoctorResult(..) => unreachable!(),
            ResultKind::Direct(value, _) if e.state == State::RecheckingDirect => {
                let success = matches!(value, Some((_, false)));
                e.successes = if success { (e.successes + 1).min(2) } else { 0 };
                let (tier, delay) = recheck_backoff(e.tier, success);
                e.tier = tier;
                let active = self.last.active.contains(i);
                println!(
                    "slot={slot} recheck_ok={success} consecutive={} active={active}",
                    e.successes
                );
                if e.successes == 2 && !active {
                    self.last = worker.policy(Change::Remove(slot))?;
                    if !self.last.installed.contains(i) {
                        // Release only the network lease; the user's saved rule survives.
                        routes.write().map_err(|_| io::ErrorKind::BrokenPipe)?.names.remove(&e.signal.name);
                        println!(
                            "slot={slot} state=Direct checks=2 active=0 bridge=removed elapsed_ms={}",
                            e.elapsed()
                        );
                        self.view_dirty = true;
                        self.entries[i] = None;
                        return Ok(());
                    }
                }
                e.state = State::Tunneled;
                e.due = now().saturating_add(self.interval.unwrap_or(delay));
            }
            ResultKind::Direct(Some((ip, true)), addresses) if !e.expired() => {
                let socket = probe::Bound::new()?;
                let deadline = e
                    .dns
                    .as_ref()
                    .map_or_else(|| Instant::now() + Duration::from_secs(3), |d| d.deadline);
                worker.policy(Change::Probe(index as u8, Some((ip, socket.port))))?;
                println!("slot={slot} direct_failed=true elapsed_ms={}", e.elapsed());
                let name = e.signal.name.clone();
                let job = thread::Builder::new()
                    .spawn(move || ResultKind::Tunnel(ip, socket.verify(&name, ip, deadline), addresses))?;
                self.jobs[index] = Some(Probe { slot: Some(slot), job, cancelled: false });
            }
            ResultKind::Direct(Some((_, false)), _) => {
                e.reject(slot, "direct-ok");
            }
            ResultKind::Direct(..) => e.reject(slot, "unverified"),
            ResultKind::Tunnel(ip, valid, addresses) => {
                let proof =
                    worker.policy(Change::Probe(index as u8, None))?.probes & (1 << index) != 0;
                println!(
                    "slot={slot} tunnel_tls={valid} inbound_proof={proof} elapsed_ms={}",
                    e.elapsed()
                );
                if !valid || !proof || e.expired() {
                    e.reject(slot, if valid { "unverified" } else { "both-failed" });
                    return Ok(());
                }
                self.proofs += 1;
                self.last_proof = Some(Instant::now());
                routing::set_internet("verified");
                self.view_dirty = true;
                self.last = worker.policy(Change::Add(slot, e.signal.name.clone(), 0))?;
                let mut released = Vec::new();
                if let Some(check) = e.dns.take() {
                    map(worker, slot, check, &self.tags)?;
                } else if e.signal.reason != 6 {
                    let tag = name_tag(&self.tags, &e.signal.name);
                    for address in std::iter::once(ip).chain(addresses.into_iter().filter(|&other| other != ip)) {
                        if worker.policy(Change::Map(slot, address, 60, tag))?.conflict {
                            e.waiting_ips.push(address);
                        } else {
                            released.push(address);
                        }
                    }
                    if released.is_empty() {
                        // Another name on this CDN is still direct. Wait only for
                        // an independent positive proof, never a timer-based grant.
                        self.last = worker.policy(Change::Exclude(slot))?;
                        e.state = State::Direct;
                        e.direct_status = "shared";
                        e.touched = now();
                        e.due = now() + 5000;
                        e.refresh_after = now() + 15_000;
                        println!("slot={slot} state=Direct shared_ip_pending=true");
                        return Ok(());
                    }
                }
                self.activate(slot, worker, routes)?;
                if !released.is_empty() {
                    self.release_peers(worker, routes, &released)?;
                }
            }
        }
        Ok(())
    }
    fn activate(&mut self, slot: u16, worker: &mut Worker, routes: &RwLock<Routes>) -> io::Result<()> {
        let e = self.entries[slot as usize].as_mut().unwrap();
        for &app in &e.apps {
            self.last = worker.policy(Change::Associate(slot, app))?;
        }
        routes.write().map_err(|_| io::ErrorKind::BrokenPipe)?.publish(e);
        e.waiting_ips.clear();
        e.state = State::Tunneled;
        if self.resolve_all.is_some() && self.learning && routing::learning() && !matches!(e.signal.reason, CACHED | 5 | 6)
            && routing::remember_verified(&e.signal.name, e.status(), self.revisions.1).is_err() {
            eprintln!("hint_storage_failed=true");
        }
        e.refresh_after = now() + 15_000;
        e.tier = 0;
        e.due = now().saturating_add(self.interval.unwrap_or(BACKOFF[0]));
        self.view_dirty = true;
        println!("slot={slot} state=Tunneled elapsed_ms={} associated_apps={} bridge_ms={}",
            e.elapsed(), e.apps.len(), now() - self.start);
        Ok(())
    }

    fn release_peers(&mut self, worker: &mut Worker, routes: &RwLock<Routes>, released: &[Ipv4Addr]) -> io::Result<()> {
        for i in 0..self.entries.len() {
            let Some(e) = &self.entries[i] else { continue };
            if e.state != State::Direct || e.waiting_ips.is_empty() || now() >= e.refresh_after
                || routing::direct(&e.signal.name) || !e.waiting_ips.iter().any(|ip| released.contains(ip)) {
                continue;
            }
            let slot = i as u16;
            worker.policy(Change::Add(slot, e.signal.name.clone(), 0))?;
            let tag = name_tag(&self.tags, &e.signal.name);
            let mut accepted = false;
            for &ip in &e.waiting_ips {
                if released.contains(&ip) {
                    accepted |= !worker.policy(Change::Map(slot, ip, 45, tag))?.conflict;
                }
            }
            if accepted {
                self.activate(slot, worker, routes)?;
            } else {
                self.last = worker.policy(Change::Exclude(slot))?;
            }
        }
        Ok(())
    }

    pub(super) fn tick(&mut self, worker: &mut Worker, routes: &RwLock<Routes>) -> io::Result<()> {
        self.apply_preferences(worker, routes)?;
        if self.checking && let Some(index) = self.jobs.iter().position(Option::is_none) {
            self.checking = false;
            let resolve = self.resolve;
            let job = thread::Builder::new().spawn(move || {
                let ip = (!routing::direct(CONNECT_CHECK))
                    .then(|| resolve(CONNECT_CHECK).ok()).flatten()
                    .filter(|ip| crate::client_hello::public((*ip).into())
                        && !crate::automatic::known_block_page((*ip).into())
                        && !crate::automatic::DOH_V4.contains(ip));
                ResultKind::ConnectAddress(ip)
            })?;
            self.jobs[index] = Some(Probe { slot: None, job, cancelled: false });
        }
        if self.resolve_all.is_some()
            && let Some(index)=self.jobs.iter().position(Option::is_none)
            && let Some(target)=doctor::next()
        {
            if let Some(name) = &target {
                if let Some(slot) = self.entries.iter().position(|e| e.as_ref().is_some_and(|e| &e.signal.name == name)) {
                    worker.policy(Change::Repair(Some(slot as u16)))?;
                }
            } else {
                worker.policy(Change::Repair(None))?;
                self.healthy.clear();
            }
            let resolve=self.resolve;
            let job=thread::Builder::new().spawn(move || {
                let name = target.as_deref().unwrap_or(CONNECT_CHECK);
                let address=(!routing::direct(name)).then(||resolve(name).ok()).flatten()
                    .filter(|ip|crate::client_hello::public((*ip).into()) && !crate::automatic::known_block_page((*ip).into()) && !crate::automatic::DOH_V4.contains(ip));
                ResultKind::DoctorAddress(target,address)
            })?;
            self.jobs[index]=Some(Probe{slot:None,job,cancelled:false});
        }
        if !self.retired.is_empty() {
            let mut table = routes.write().map_err(|_| io::ErrorKind::BrokenPipe)?;
            table.names.retain(|name| !self.retired.contains(name));
            self.retired.clear();
        }
        let t = now();
        if t >= self.next_poll {
            self.next_poll = t + 30;
            let previous = self.last.promoted;
            if let Some(cmd) = doctor::observation_command() { worker.policy(cmd)?; }
            self.last = worker.policy(Change::Poll)?;
            if let Some(sample) = self.last.observation { doctor::sample(sample); }
            self.view_dirty |= previous != self.last.promoted;
            for (i, entry) in self.entries.iter_mut().enumerate() {
                if self.last.active.contains(i) && let Some(entry) = entry {
                    entry.touched = t;
                    if self.resolve_all.is_some() && self.learning
                        && t.saturating_sub(entry.last_saved) >= LIFE
                        && !routing::forced(&entry.signal.name) {
                        entry.last_saved = t;
                        if routing::remember_verified(&entry.signal.name, "cached", self.revisions.1).is_err() {
                            eprintln!("hint_storage_failed=true");
                        }
                    }
                }
            }
            if let Some(s) = self.last.signal.take_if(|s| matches!(s.reason,9..=11)) {
                if !s.name.is_empty() {
                    doctor::failure(routing::Key { name: s.name, app: false, hash: None });
                }
                if let (Some(name), Some(hash)) = (self.last.app_label.take(), self.last.app_hash) {
                    doctor::failure(routing::Key { name, app: true, hash: Some(hash) });
                }
            } else if let Some(s) = self.last.signal.take() {
                if let (Some(label), Some(hash)) = (self.last.app_label.take(), self.last.app_hash)
                    && !self.labels.iter().any(|(id, _)| *id == s.app) {
                    if self.labels.len() == SLOTS {
                        self.labels.remove(0);
                    }
                    self.labels.push((s.app, (label, hash, self.last.app_root)));
                }
                self.observe(worker, s, None)?;
            }
            for entry in &mut self.entries {
                if entry.as_ref().is_some_and(|e| {
                    matches!(e.state, State::Direct | State::Suspected)
                        && t.saturating_sub(e.touched) >= LIFE
                }) {
                    *entry = None;
                    self.view_dirty = true;
                }
            }
            self.restore(worker, t)?;
        }
        for index in 0..WIDTH {
            if self.jobs[index]
                .as_ref()
                .is_some_and(|p| p.job.is_finished())
            {
                self.finish(index, worker, routes)?;
            }
        }
        self.refresh_view();
        if self.last.promoted > 0 && self.first_promotion.is_none() {
            let ms = now() - self.start;
            self.first_promotion = Some(ms);
            println!("application_promoted_ms={ms}");
        }
        for index in 0..WIDTH {
            if self.jobs[index].is_some() {
                continue;
            }
            let concurrent = self.concurrency() + 1;
            let next = self
                .entries
                .iter_mut()
                .enumerate()
                .filter_map(|(i, opt)| opt.as_mut().map(|e| (i, e)))
                .filter(|(_, e)| {
                    t >= e.due && (e.state==State::Suspected || (e.state==State::Tunneled && !routing::forced(&e.signal.name)))
                })
                .min_by_key(|(_, e)| (e.dns.is_none(), e.due));
            let Some((slot, e)) = next else { break };
            if e.expired() {
                e.reject(slot as u16, "unverified");
                self.view_dirty = true;
                continue;
            }
            let recheck = e.state == State::Tunneled;
            e.state = if recheck {
                State::RecheckingDirect
            } else {
                State::Verifying
            };
            let state = if recheck {
                "RecheckingDirect"
            } else {
                "Verifying"
            };
            self.peak = self.peak.max(concurrent);
            println!(
                "slot={slot} state={state} elapsed_ms={} parallel={concurrent}",
                e.elapsed()
            );
            let name = e.signal.name.clone();
            let ip = e.signal.ip;
            let resolve = self.resolve;
            let resolve_all = self.resolve_all;
            let reason = e.signal.reason;
            let candidate = e.dns.as_ref().map(|q| q.clean[0].0);
            let held = candidate.is_some();
            let servers = self.servers.clone();
            let healthy_until = self.healthy_until.clone();
            let job = thread::Builder::new().spawn(move || {
                // A resolver can rotate the first address even while the client
                // still has the previous answer cached. Prefer the observed peer
                // only when authenticated DNS independently includes it.
                let mut addresses = Vec::new();
                let mut candidate = candidate;
                if !recheck && candidate.is_none() && !matches!(reason, 5 | 6)
                    && let Some(lookup) = resolve_all {
                    addresses = verified_addresses(lookup, &name);
                    candidate = if addresses.contains(&ip) { Some(ip) } else { addresses.first().copied() };
                    println!("slot={slot} resolver_answers={} observed_match={}", addresses.len(), addresses.contains(&ip));
                    if candidate.is_none() {
                        return ResultKind::Direct(None, addresses);
                    }
                }
                let result = if !recheck && (routing::forced(&name) || (reason==CACHED && !routing::learning())) {
                    candidate.map(|ip|(ip,true))
                } else if !recheck && reason == CACHED && !held {
                    probe::cached(&name, &addresses, &servers)
                } else if !recheck && matches!(reason, 5 | 6) {
                    probe::control(&name, reason == 6, resolve)
                } else {
                    probe::direct(
                        &name,
                        ip,
                        recheck,
                        resolve,
                        candidate,
                        &servers,
                        &healthy_until,
                    )
                };
                ResultKind::Direct(result, addresses)
            })?;
            self.jobs[index] = Some(Probe {
                slot: Some(slot as u16),
                job,
                cancelled: false,
            });
        }
        Ok(())
    }
}
