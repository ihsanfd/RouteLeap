// SPDX-License-Identifier: AGPL-3.0-only
//! A durable rule is not an IP lease. Revalidate on this network before publishing it.
use super::{Resolve, ResolveAll, Worker, now, probe, decision, race};
use crate::routing::{self, AppRule, Check, Connectivity, Outcome, Route};
use crate::doctor;
use crate::{
    automatic::bridge::{Change, Feedback, FlowEvent, SLOTS, Signal},
    tunnel::dns::{DirectFailure, DnsCheck, DnsCheck6, DnsDecision, Fallback, Renew},
};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    hash::{BuildHasher, RandomState},
    io,
    net::{IpAddr, Ipv4Addr},
    sync::{Arc, RwLock},
    thread,
    time::{Duration, Instant},
};

// Keep per-probe timings for development without formatting or locking
// stdout on the shipping desktop's decision path.
macro_rules! trace {
    ($($arg:tt)*) => {
        if cfg!(any(debug_assertions, not(feature = "desktop"))) {
            println!($($arg)*);
        }
    };
}

const BACKOFF: [u64; 3] = [300_000, 900_000, 3_600_000];
const LIFE: u64 = 60_000;
const WIDTH: usize = 4;
const CACHED: u8 = 8; // Local trigger only, never accepted from packet IPC.
const RESTORE_BUDGET: u64 = 2_000;
const CERT_REJECTED: &str = "certificate-rejected";
// Health probes share the four controller-only sockets, never a site or app lease.
const CONNECT_CHECK: &str = "www.cloudflare.com";
#[path = "health.rs"]
mod health;

fn reject_backoff(tier: usize) -> (usize, u64) {
    // One quick retry after a fresh user attempt, then back off as before.
    const DELAYS: [u64; 6] = [1_000, 5_000, 10_000, 20_000, 40_000, LIFE];
    let last = DELAYS.len() - 1;
    ((tier + 1).min(last), DELAYS[tier.min(last)])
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
    names: BTreeMap<String, (u64, u64)>,
}
impl Routes {
    pub fn contains(&self, name: &str) -> bool {
        self.names
            .get(name)
            .is_some_and(|&epoch| epoch == routing::target_revisions(name))
    }
    fn publish(&mut self, entry: &Entry) {
        self.names.insert(entry.signal.name.clone(), entry.epoch);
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

// History and live messages have distinct HTTPS endpoints. A working voice
// socket, updater, CDN or another tenant on the same edge says nothing about them.
fn discord_chat(name: &str) -> bool {
    matches!(name, "discord.com" | "gateway.discord.gg")
}

#[derive(Default)]
struct ChatPath {
    peer: Option<IpAddr>,
    opening: Option<u64>,
    failed: bool,
    retry_at: u64,
}

impl ChatPath {
    fn failed_open(&mut self, event: &FlowEvent, tick: u64) -> bool {
        if self.peer.is_none() { return false; }
        // Only the latest opener can request work. The detail includes the
        // worker's owner/flow tokens; a late reset on a used socket is normal.
        if event.code == FlowEvent::NEW {
            self.opening = Some(event.detail);
        } else if self.opening == Some(event.detail) {
            match event.code {
                FlowEvent::RESPONSE | FlowEvent::REUSED => {
                    self.opening = None;
                    self.failed = false;
                }
                FlowEvent::RESET | FlowEvent::UNVERIFIED => {
                    self.opening = None;
                    if tick >= self.retry_at {
                        self.failed = true;
                        self.retry_at = tick.saturating_add(15_000);
                        return true;
                    }
                }
                _ => {}
            }
        }
        false
    }
}

struct Entry {
    signal: Signal,
    epoch: (u64, u64),
    state: State,
    direct_status: &'static str,
    touched: u64,
    evidence: decision::Evidence,
    // A passive TLS proof can be reused for verification, but is not an
    // issued DNS answer. Each family has its own replaceable worker lease.
    verified: Option<(Ipv4Addr, Instant)>,
    alias4_until: Option<Instant>,
    alias6_until: Option<Instant>,
    chat: Option<Box<[ChatPath; 2]>>,
    map_until: Option<Instant>,
    scoped: bool,
    // A negative A answer must not turn an AAAA lease into a site-wide rule.
    only6: Option<(std::net::Ipv6Addr, std::net::Ipv6Addr)>,
    due: u64,
    tier: usize,
    successes: u8,
    refresh_after: u64,
    waiting_ips: Vec<(Ipv4Addr, u64)>,
    apps: Vec<u64>,
    dns: Option<DnsCheck>,
    followers: Vec<DnsCheck>,
    pending: Option<Signal>,
}
impl Entry {
    fn new(signal: Signal, tier: usize, apps: Vec<u64>, dns: Option<DnsCheck>) -> Self {
        let time = now();
        let epoch = dns
            .as_ref()
            .map_or_else(|| routing::target_revisions(&signal.name), |q| q.revisions);
        Self {
            signal, epoch, state: State::Suspected, direct_status: "unverified", touched: time,
            alias4_until: None, alias6_until: None, chat: None,
            evidence: decision::Evidence::default(), verified: None, only6: None, due: time, tier,
            successes: 0, refresh_after: 0, waiting_ips: Vec::new(), apps, dns,
            map_until: None, scoped: false,
            followers: Vec::new(), pending: None,
        }
    }
    fn current(&self) -> bool {
        self.epoch == routing::target_revisions(&self.signal.name)
    }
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
                7 | CLOSED => "tls-check",
                CACHED => "cached-check",
                _ => "verifying",
            },
            State::Tunneled | State::RecheckingDirect => match self.signal.reason {
                1 => "dns",
                2 => "rst",
                3 => "timeout",
                7 => "tls-alert",
                CLOSED => "early-close",
                CACHED => "cached",
                _ => "verifying",
            },
        }
    }
    fn reject(&mut self, slot: u16, status: &'static str) {
        let missed_dns = self.expired()
            && matches!(self.signal.reason, 1 | 2 | 7 | CACHED)
            && !matches!(status, "direct-ok" | CERT_REJECTED);
        self.state = State::Direct;
        self.direct_status = status;
        let (next, delay) = match status {
            "direct-ok" => (0, 0),
            CERT_REJECTED => {
                // The same navigation can emit a DNS failure, a browser RST
                // and a later stall. None repairs a rejected trust chain.
                self.pending = self.pending.take().filter(|s| s.ip != self.signal.ip);
                (self.tier, 10_000)
            }
            _ => reject_backoff(self.tier),
        };
        self.due = now().saturating_add(delay);
        self.tier = next;
        trace!("slot={slot} state=Direct result={status} backoff_ms={delay} elapsed_ms={}", self.elapsed());
        self.touched = now();
        self.release_dns();
        if missed_dns {
            // The DNS deadline is not the learning deadline. Retry once with
            // a fresh lookup and without a DNS sender, never a stale IP grant.
            self.state = State::Suspected;
            self.due = self.touched;
            self.pending = None;
        }
    }
    // Never retain a DNS reply channel across backoff. One fresh attempt can
    // survive a busy verifier; it must obtain its own authenticated addresses.
    fn defer(&mut self, signal: Signal) {
        if self.state == State::Direct
            && self.direct_status == CERT_REJECTED
            && self.signal.ip == signal.ip
        {
            return;
        }
        if matches!(signal.reason, 1..=3 | 7 | CACHED | CLOSED) && signal.at >= self.signal.at {
            self.pending = Some(signal);
        }
    }
    fn resume(&mut self, time: u64) {
        if self.state == State::Direct && time >= self.due
            && let Some(signal) = self.pending.take()
            && time.saturating_sub(signal.at) < LIFE
        {
            self.signal = signal;
            self.state = State::Suspected;
            self.waiting_ips.clear();
            self.touched = time;
        }
    }
    // Prepare a scoped answer for a native DNS fallback. A public TCP tuple
    // cannot be moved after SYN, and its observed peer is never a DNS grant.
    fn refresh_after_reset(
        &mut self,
        tx: Option<&std::sync::mpsc::SyncSender<Renew>>,
        revisions: (u64, u64),
        tick: u64,
        at: Instant,
    ) {
        if self.only6.is_some()
            || self.dns.is_some()
            || tick < self.refresh_after
            || self.alias4_until.is_some_and(|end| end > at)
        {
            return;
        }
        if let Some(tx) = tx && tx.try_send(Renew {
            name: self.signal.name.clone(), six: false, revisions,
        }).is_ok() {
            self.refresh_after = tick.saturating_add(15_000);
        }
    }

    fn chat_grant(&mut self, peer: IpAddr) {
        if !discord_chat(&self.signal.name) {
            return;
        }
        let path = &mut self.chat.get_or_insert_with(Default::default)[usize::from(peer.is_ipv6())];
        if path.peer != Some(peer) {
            path.peer = Some(peer);
            path.opening = None;
            path.failed = false;
        }
    }

    fn chat_feedback(&mut self, event: &FlowEvent, tx: Option<&std::sync::mpsc::SyncSender<Renew>>, tick: u64) {
        let Some(paths) = &mut self.chat else { return };
        let (six, until) = match (event.detail >> 8) & 255 {
            4 => (false, self.alias4_until),
            6 => (true, self.alias6_until),
            _ => return,
        };
        if paths[usize::from(six)].failed_open(event, tick)
            && until.is_some_and(|end| end > Instant::now())
            && (six || self.dns.is_none())
            && let Some(tx) = tx
        {
            // Keep the current alias usable. Only a fresh DNS answer, TLS
            // proof and worker acknowledgement can change its next opener.
            let _ = tx.try_send(Renew { name: self.signal.name.clone(), six, revisions: self.epoch });
        }
    }

    fn prefer_chat_alternate<A: Copy + Into<IpAddr>>(
        &self, answers: &mut [(A, u32)], observed: Instant, tick: u64,
    ) -> bool {
        let Some(paths) = &self.chat else { return false };
        let Some(&(first, _)) = answers.first() else { return false };
        let path = &paths[usize::from(first.into().is_ipv6())];
        let Some(failed) = path.peer.filter(|_| path.failed && tick < path.retry_at) else {
            return false;
        };
        let age = observed.elapsed().as_secs();
        let Some(index) = answers.iter().position(|&(ip, ttl)| ip.into() != failed && u64::from(ttl) > age) else {
            return false;
        };
        answers.swap(0, index);
        true
    }

    fn before_removal(&self) {
        if self
            .alias4_until
            .max(self.alias6_until)
            .is_some_and(|end| end > Instant::now())
            && discord_name(&self.signal.name)
        {
            routing::invalidate_discord_alias();
        }
    }

    fn cancel_pending(&mut self, installed: bool) {
        self.release_dns();
        self.pending = None;
        self.map_until = None;
        self.verified = None;
        self.alias4_until = None;
        self.alias6_until = None;
        self.chat = None;
        self.waiting_ips.clear();
        if installed {
            self.evidence.cancel_comparison();
            self.state = State::Tunneled;
        } else {
            self.evidence = decision::Evidence::default();
            self.state = State::Direct;
        }
    }

    fn release_dns(&mut self) {
        self.dns = None;
        self.followers.clear();
    }
    fn attach_dns(&mut self, check: DnsCheck) {
        if self.dns.is_some() {
            if self.followers.len() < 64 {
                self.followers.push(check);
            }
            return;
        }
        // A startup seed has no observed peer. A real query can arrive before
        // its worker starts, or while its earlier resolver request is in flight.
        if self.state == State::Suspected && self.signal.reason == CACHED {
            self.signal.ip = check.original;
            if crate::automatic::known_block_page(check.original.into()) {
                self.signal.reason = 1;
            } else if let Some(failure) = check.failure {
                self.signal.reason = failure_reason(failure);
            }
        }
        self.dns = Some(check);
    }
    // Only answer after the worker acknowledges the exact peer. A shared-IP
    // conflict leaves the transaction intact for a different, verified peer.
    fn answer_peer(
        &mut self,
        ip: Ipv4Addr,
        admit: impl FnOnce(u32) -> io::Result<Option<(Ipv4Addr, Instant)>>,
    ) -> io::Result<bool> {
        let Some(check) = self.dns.as_ref() else { return Ok(false) };
        let Some(ttl) = peer_ttl(check, ip) else { return Ok(false) };
        replace_alias(&check.name, &mut self.alias4_until);
        let Some((alias, end)) = admit(ttl)? else {
            return Ok(false);
        };
        self.alias4_until = Some(end);
        self.publish_peer(ip, alias, ttl);
        Ok(true)
    }
    fn publish_peer(&mut self, ip: Ipv4Addr, alias: Ipv4Addr, ttl: u32) {
        self.scoped = true;
        self.chat_grant(ip.into());
        for q in self.dns.iter().chain(&self.followers) {
            if let Some(left) = peer_ttl(q, ip) {
                q.respond(DnsDecision::Mapped(vec![(alias, left.min(ttl))]));
            }
        }
        self.release_dns();
    }
    fn refresh_query(&mut self, proof: Option<Ipv4Addr>) -> bool {
        let Some(check) = &self.dns else { return false };
        if self.expired() || (proof.is_none() && check.original.is_unspecified())
            || proof.is_some_and(|ip| check.clean.iter().any(|&(addr, _)| addr == ip))
        {
            return false;
        }
        // A DNS client joined an in-flight probe for an earlier answer.
        // Verify the new peer once; do not publish the previous one.
        self.state = State::Suspected;
        self.due = now();
        let check = self.dns.take().unwrap();
        self.attach_dns(check);
        true
    }
    fn expired(&self) -> bool {
        self.dns
            .as_ref()
            .is_some_and(|q| Instant::now() >= q.deadline)
    }
}
struct DoctorCheck {
    ticket: u64,
    epoch: (u64, u64),
    destination: String,
    targeted: bool,
}

impl DoctorCheck {
    fn select(ticket: u64, target: Option<String>, eligible: impl Fn(&str) -> bool) -> Option<Self> {
        let targeted = target.is_some();
        let destination = match target {
            Some(name) => eligible(&name).then_some(name)?,
            None => health::Monitor::default().due(0, |name| !eligible(name))?.to_owned(),
        };
        Some(Self {
            ticket,
            epoch: routing::target_revisions(&destination),
            destination,
            targeted,
        })
    }

    fn target(&self) -> Option<&str> {
        self.targeted.then_some(self.destination.as_str())
    }

    fn eligible(name: &str) -> bool {
        !routing::direct(name) && routing::external_allowed(name) && !doctor::cooling(name)
    }

    fn current(&self) -> bool {
        self.epoch == routing::target_revisions(&self.destination)
            && doctor::current(self.ticket)
            && Self::eligible(&self.destination)
    }
}

enum ResultKind {
    ConnectSkipped,
    ConnectAddress(Option<Ipv4Addr>, (u64, u64)),
    ConnectTls(bool, (u64, u64)),
    Physical(Option<bool>),
    Preflight(DnsCheck, (Option<std::net::IpAddr>, probe::Tls)),
    Direct6(DnsCheck6, Instant),
    Family(DnsCheck6, std::net::Ipv6Addr, bool, Instant),
    DoctorSkipped(u64),
    DoctorAddress(DoctorCheck, Option<Ipv4Addr>, Option<Instant>),
    DoctorResult(DoctorCheck, Ipv4Addr, Option<(doctor::Inspection, bool)>, Option<Instant>),
    Direct(Option<(Ipv4Addr, bool)>, Vec<Ipv4Addr>, Instant, Option<Instant>),
    Tunnel(Ipv4Addr, probe::Verification, Vec<Ipv4Addr>, Instant),
    Refresh(String, Vec<Ipv4Addr>, Option<Instant>),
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
    discord_excluded: Option<bool>,
    saved_apps: HashSet<u64>,
    monitor: health::Monitor,
    jobs: [Option<Probe>; WIDTH],
    last: Feedback,
    next_poll: u64,
    interval: Option<u64>,
    resolve: Resolve,
    servers: Arc<[crate::tunnel::dns::physical::Server]>,
    healthy_until: Arc<probe::Health>,
    start: u64,
    peak: usize,
    proofs: u32,
    first_promotion: Option<u64>,
    retired: Vec<String>,
    tags: RandomState,
    resolve_all: Option<ResolveAll>,
    lookup: Option<Fallback>,
    renew: Option<std::sync::mpsc::SyncSender<Renew>>,
    waiting6: std::collections::VecDeque<DnsCheck6>,
    revisions: (u64, u64),
    labels: Vec<(u64, routing::Install)>,
    exact_exclusions: BTreeSet<routing::Digest>,
    health: Connectivity,
    view_dirty: bool,
    seeds: std::vec::IntoIter<String>,
    learning: bool,
    app_rules: BTreeMap<routing::Digest, AppRule>,
    explicit: BTreeSet<String>,
    // Physical answers have no installed slot to revoke on a site edit.
    direct_grants: std::collections::HashMap<String, DirectGrant>,
    // Short negative cache for healthy physical peers; never persisted.
    healthy: std::collections::HashMap<String, HealthyPeer>,
    sweep_after: Option<Instant>,
    dns_inflight: std::collections::HashMap<PendingKey, Flight>,
    // Physical handshakes need no worker probe index. Startup, rechecks
    // and the four IPC slots must not starve a burst of first navigations.
    preflights: [Option<thread::JoinHandle<ResultKind>>; WIDTH],
    completion: Arc<PreflightEvents>,
    waiting: std::collections::VecDeque<DnsCheck>,
    parked: std::collections::VecDeque<DnsCheck>,
    stagger: Duration,
}
fn connect_status(valid_tls: bool, path_proven: bool) -> Outcome {
    match (valid_tls, path_proven) {
        (_, false) => Outcome::NoPath,
        (false, true) => Outcome::Tls,
        (true, true) => Outcome::Verified,
    }
}

fn name_tag(tags: &RandomState, name: &str) -> u64 {
    if name.is_empty() { 0 } else { tags.hash_one(name).max(1) }
}

struct DirectGrant {
    epoch: (u64, u64),
    until: u64,
}

struct HealthyPeer {
    ip: Ipv4Addr,
    revisions: (u64, u64),
    until: Instant,
}

impl HealthyPeer {
    fn matches(&self, query: &DnsCheck, time: Instant) -> bool {
        self.revisions == query.revisions && time < self.until
            && query.clean.iter().any(|&(ip, ttl)| ip == self.ip && ttl != 0)
    }
}
// A notification may arrive just before the thread returns. Publish the
// completed slot first so the controller never sleeps through the result.
#[derive(Default)]
struct PreflightEvents {
    ready: [std::sync::atomic::AtomicBool; WIDTH],
    connected: [std::sync::atomic::AtomicBool; WIDTH],
    notify: Option<Box<dyn Fn() + Send + Sync>>,
}
type PendingKey = (String, Vec<Ipv4Addr>, (u64, u64));

const CLOSED: u8 = 12; // Pre-certificate EOF: temporary comparison only.

struct Flight {
    deadline: Instant,
    started: Instant,
    slot: usize,
    waiters: Vec<DnsCheck>,
    notified: usize,
}

impl Flight {
    // Separate DNS clients can share one TLS handshake. Signal each once,
    // whether it joined before or after connect, without extending the proof.
    fn share_progress(&mut self, events: &PreflightEvents) {
        if self.notified == self.waiters.len()
            || !events.connected[self.slot].load(std::sync::atomic::Ordering::Acquire)
        {
            return;
        }
        for q in &self.waiters[self.notified..] {
            if !q.recovered && q.clean.len() == 1 {
                q.respond(DnsDecision::TlsPending(self.deadline));
            }
        }
        self.notified = self.waiters.len();
    }
}

fn pending_key(check: &DnsCheck) -> PendingKey {
    let mut peers: Vec<_> = check.clean.iter().take(race::LIMIT).map(|v| v.0).collect();
    peers.sort_unstable();
    (check.name.clone(), peers, check.revisions)
}

fn peer_ttl(q: &DnsCheck, ip: Ipv4Addr) -> Option<u32> {
    let time = Instant::now();
    if !dns_fresh(q, routing::target_revisions(&q.name), time) {
        return None;
    }
    let ttl = q.clean.iter().find(|v| v.0 == ip)?.1.min(60);
    ttl.checked_sub(time.saturating_duration_since(q.observed).as_secs() as u32)
        .filter(|v| *v > 0)
}
fn prefer(q: &DnsCheck, ip: Ipv4Addr) {
    if q.clean.first().is_some_and(|v| v.0 != ip)
        && q.clean.iter().any(|(address, ttl)| *address == ip && *ttl > 0)
    {
        q.respond(DnsDecision::Preferred(ip));
    }
}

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


fn failure_reason(failure: DirectFailure) -> u8 {
    match failure {
        DirectFailure::Reset => 2,
        DirectFailure::Closed => CLOSED,
        DirectFailure::InvalidTls => 7,
        DirectFailure::Silent => 3,
    }
}

// A physical DNS answer is held for less time than the TLS probe. If every
// waiter has already left, continue verification without a second DNS answer.
fn dispatch_failure(q: DnsCheck, waiters: Vec<DnsCheck>, failure: DirectFailure, time: Instant) -> Option<Signal> {
    if time >= proof_deadline(&q) {
        return None;
    }
    let mut requested = q.request_verification(failure, time, race::LIMIT);
    for waiter in waiters {
        requested |= waiter.request_verification(failure, time, race::LIMIT);
    }
    (!requested && failure != DirectFailure::Silent).then(|| Signal {
        name: q.name, ip: q.clean[0].0, app: 0, reason: failure_reason(failure), at: now(),
    })
}

fn dns_candidate(q: &DnsCheck) -> (Ipv4Addr, Option<DirectFailure>) {
    if q.failure.is_some() && q.clean.iter().any(|&(ip, ttl)| ttl > 0 && ip == q.original) {
        (q.original, q.failure)
    } else {
        (q.clean.iter().find(|v| v.1 > 0).map_or(q.original, |v| v.0), None)
    }
}

#[derive(Default)]
struct Mappings {
    released: Vec<Ipv4Addr>,
    waiting: Vec<(Ipv4Addr, u64)>,
}

fn verified_addresses(lookup: Fallback, name: &str, deadline: Instant) -> (Vec<Ipv4Addr>, Option<Instant>) {
    let mut addresses = Vec::new();
    let mut until = None;
    if let Ok(answer) = lookup(name, deadline) {
        let at = Instant::now();
        for (ip, ttl) in answer {
            if ttl > 0 && crate::client_hello::public(ip.into())
                && !crate::automatic::known_block_page(ip.into()) {
                let expiry = at + Duration::from_secs(u64::from(ttl.min(60)));
                until = Some(expiry.min(until.unwrap_or(expiry)));
                if !addresses.contains(&ip) { addresses.push(ip); }
            }
        }
    }
    (addresses, until)
}

fn grant_end(expiry: Instant, at: Instant, tick: u64) -> Option<u64> {
    let left = expiry.saturating_duration_since(at).as_millis().min(60_000) as u64;
    (left != 0).then(|| tick.saturating_add(left))
}

// Fence the last heartbeat before IPC. Even a late acknowledgement can
// replace a longer worker lease after the DNS subscriber has gone away.
fn replace_alias(name: &str, previous: &mut Option<Instant>) {
    if previous.take().is_some() && discord_name(name) {
        routing::invalidate_discord_alias();
    }
}

fn grant(
    worker: &mut Worker,
    slot: u16,
    ip: std::net::IpAddr,
    expiry: Instant,
    tag: u64,
    source: u8,
    target: (&str, (u64, u64)),
) -> io::Result<Option<(std::net::IpAddr, Instant)>> {
    let (name, revisions) = target;
    let at = Instant::now();
    let tick = now();
    let Some(until) = grant_end(expiry, Instant::now(), tick) else {
        return Ok(None);
    };
    if revisions != routing::target_revisions(name) {
        return Ok(None);
    }
    let reply = worker.policy(Change::Answer(slot, ip, until, tag, source))?;
    Ok(reply
        .alias
        .filter(|alias| {
            alias.is_ipv4() == ip.is_ipv4()
                && !reply.conflict
                && reply.installed.contains(usize::from(slot))
                && revisions == routing::target_revisions(name)
                && now() < until
        })
        .map(|alias| (alias, at + Duration::from_millis(until - tick))))
}

fn discord_name(name: &str) -> bool {
    ["discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media"]
        .iter().any(|suffix| name.eq_ignore_ascii_case(suffix)
            || name.len() > suffix.len()
                && name.as_bytes()[name.len() - suffix.len() - 1] == b'.'
                && name.get(name.len() - suffix.len()..).is_some_and(|tail| tail.eq_ignore_ascii_case(suffix)))
}

fn discord_app(name: &str) -> bool {
    ["discord", "discord.exe", "update.exe"]
        .iter()
        .any(|s| name.eq_ignore_ascii_case(s))
}

fn discord_status(
    worker: &Learning,
    options: &crate::automatic::bridge::Routing,
    current: bool,
    installation: Option<(routing::Digest, routing::Digest)>,
    tick: u64,
    at: Instant,
) -> crate::automatic::split::DiscordPolicy {
    use crate::automatic::split::DiscordPolicy;
    if !current {
        return DiscordPolicy::Pending;
    }
    let Some((app, updater)) = installation else {
        return DiscordPolicy::Pending;
    };
    if worker.discord_excluded == Some(true)
        || options.direct.iter().any(|name| discord_app(name))
        || worker.exact_exclusions.contains(&app)
        || worker.exact_exclusions.contains(&updater)
    {
        return DiscordPolicy::Exception;
    }
    if worker.discord_excluded.is_none() || options.game || !worker.learning {
        return DiscordPolicy::Unavailable;
    }
    if (tick.saturating_sub(worker.start) < RESTORE_BUDGET
        && worker
            .seeds
            .as_slice()
            .iter()
            .any(|name| discord_name(name)))
        || worker.dns_inflight.keys().any(|key| discord_name(&key.0))
        || worker
            .waiting
            .iter()
            .chain(worker.parked.iter())
            .any(|q| discord_name(&q.name))
        || worker.waiting6.iter().any(|q| discord_name(&q.name))
    {
        return DiscordPolicy::Pending;
    }

    // A manual rule was acknowledged for this exact image. Otherwise require
    // an installed target with a live grant, not a saved name, activity on
    // another slot, or the absence of outstanding work. No app flow is needed.
    let by_app = worker.app_rules.get(&app) == Some(&AppRule::Manual);
    let mut until = None;
    for (slot, item) in worker.entries.iter().enumerate() {
        let Some(entry) = item else { continue };
        if !discord_name(&entry.signal.name) {
            continue;
        }
        match entry.state {
            State::Suspected | State::Verifying | State::RecheckingDirect => {
                return DiscordPolicy::Pending;
            }
            State::Tunneled if !by_app && worker.last.installed.contains(slot) => {
                until = until.max(entry.alias4_until).max(entry.alias6_until);
            }
            _ => {}
        }
    }
    if by_app {
        DiscordPolicy::Applied
    } else if let Some(end) = until.filter(|end| *end > at) {
        DiscordPolicy::TargetUntil(end)
    } else {
        DiscordPolicy::Pending
    }
}

fn keep_route(entry: &Entry, active: bool, required: bool) -> bool {
    // TLS to a physical edge does not demonstrate that the target's content
    // is available there. It cannot revoke an issued alias or a saved choice.
    active || required || entry.scoped || entry.dns.is_some()
}
impl Learning {
    pub(super) fn new(
        resolve: Resolve,
        interval: Option<u64>,
        servers: Arc<[crate::tunnel::dns::physical::Server]>,
        resolve_all: Option<ResolveAll>,
    ) -> Self {
        Self {
            entries: Vec::new(),
            app_exclusions: BTreeSet::new(),
            saved_apps: HashSet::new(),
            monitor: health::Monitor::default(),
            learning: true,
            app_rules: BTreeMap::new(),
            explicit: BTreeSet::new(),
            direct_grants: Default::default(),
            healthy: Default::default(),
            sweep_after: None,
            dns_inflight: Default::default(),
            preflights: Default::default(),
            completion: Default::default(),
            waiting: Default::default(),
            parked: Default::default(),
            stagger: Duration::from_millis(85),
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
            lookup: None,
            renew: None,
            waiting6: Default::default(),
            revisions: (u64::MAX, routing::revisions().1),
            labels: Vec::new(),
            exact_exclusions: BTreeSet::new(),
            health: Connectivity::default(),
            discord_excluded: None,
            view_dirty: false,
            // Limit unsolicited refresh traffic; all other rules warm on demand via DNS.
            seeds: if resolve_all.is_some() {
                routing::cached_names()
            } else { Vec::new() }.into_iter(),
        }
    }
    pub(super) fn on_lookup(&mut self, lookup: Option<Fallback>, control_blocked: bool) {
        self.lookup = lookup;
        if control_blocked {
            self.healthy_until = Arc::new(probe::Health::configured(true));
        }
    }

    pub(super) fn on_renew(&mut self, tx: std::sync::mpsc::SyncSender<Renew>) {
        self.renew = Some(tx);
    }

    fn flow(&mut self, event: FlowEvent) {
        if event.anonymous() {
            #[cfg(feature = "desktop")]
            crate::tunnel::events::flow(event.code, event.tag, event.detail);
            return;
        }
        let Some(Some(entry)) = self.entries.get_mut(usize::from(event.slot)) else { return };
        let name = &entry.signal.name;
        if name_tag(&self.tags, name) != event.tag
            || !entry.current()
            || routing::direct(name)
            || !routing::route_allowed(name)
        {
            return;
        }
        entry.touched = now();
        if self.last.installed.contains(usize::from(event.slot)) {
            entry.chat_feedback(&event, self.renew.as_ref(), entry.touched);
        }
        let status = match event.code {
            FlowEvent::NEW => "pending",
            FlowEvent::RESPONSE | FlowEvent::REUSED => "tunnel",
            FlowEvent::DIRECT => "direct",
            // The temporary IPv6-only comparison also requires a live physical
            // negative A answer. Never convert it to a persistent route.
            FlowEvent::RENEW if entry.only6.is_some() => "unverified",
            FlowEvent::RENEW => {
                let request = Renew {
                    name: entry.signal.name.clone(),
                    six: (event.detail >> 8) & 255 == 6,
                    revisions: entry.epoch,
                };
                if self.renew.as_ref().is_some_and(|tx| tx.try_send(request).is_ok()) {
                    "pending"
                } else { "unverified" }
            }
            FlowEvent::PUBLIC_ADDRESS => "public-address",
            FlowEvent::PUBLIC_RESET => {
                entry.refresh_after_reset(
                    self.renew.as_ref(),
                    entry.epoch,
                    entry.touched,
                    Instant::now(),
                );
                "public-reset"
            }
            FlowEvent::AMBIGUOUS => "ambiguous",
            _ => "unverified",
        };
        let name = &entry.signal.name;
        routing::observe_flow(entry.epoch, name, status);
        #[cfg(feature = "desktop")]
        {
            let kind = if routing::forced(name) { 1 } else if routing::saved(name) { 2 } else { 3 };
            crate::tunnel::events::flow(event.code, event.tag, event.detail | (kind << 28));
        }
    }

    pub(super) fn discord_policy(&self, options: &crate::automatic::bridge::Routing)
        -> crate::automatic::split::DiscordPolicy {
        let installation = routing::discord_installation();
        discord_status(
            self,
            options,
            self.revisions == routing::revisions(),
            installation,
            now(),
            Instant::now(),
        )
    }

    pub(super) fn policy_revision(&self) -> (u64, u64, u64) {
        (
            self.revisions.0,
            self.revisions.1,
            routing::discord_revisions().2,
        )
    }

    fn restore(&mut self, worker: &mut Worker, time: u64) -> io::Result<()> {
        if self.seeds.len() == 0 {
            return Ok(());
        }
        if time.saturating_sub(self.start) >= RESTORE_BUDGET {
            self.seeds = Vec::new().into_iter();
            return Ok(());
        }
        // Restore at most one idle hint at a time, without evicting a live route.
        if self.entries.iter().flatten()
            .any(|e| matches!(e.state, State::Suspected | State::Verifying)) {
            return Ok(());
        }
        for name in self.seeds.by_ref() {
            if self.entries.len() >= SLOTS && !self.entries.iter().any(Option::is_none) { break; }
            if !routing::saved(&name) || !routing::external_allowed(&name) || !crate::automatic::bridge::exact(&name)
                || self.entries.iter().flatten().any(|e| e.signal.name == name) {
                continue;
            }
            self.observe(worker, Signal {
                name, ip: Ipv4Addr::UNSPECIFIED, app: 0, reason: CACHED, at: time,
            }, None)?;
            break;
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
            if matches!(entry.signal.reason, 5 | 6) || !entry.current() {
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
                match routing::remember_app(label, *hash, *root, self.revisions) {
                    Ok(()) => { self.saved_apps.insert(*id); }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => return,
                    Err(_) => eprintln!("app_storage_failed=true"),
                }
            }
            rows.push(Route { name: label.clone(), hash: Some(*hash), reason: "app", app: true, active: true, last_seen: 0 });
        }
        routing::publish_current(self.revisions, self.health.proof, rows);
        routing::request_sample();
    }

    fn applied(&self, epoch: (u64, u64)) -> bool {
        self.revisions.0 != u64::MAX && self.revisions.1 == epoch.1 && self.revisions.0 >= epoch.0
    }

    fn retain_dns(&mut self, current: impl Fn(&str) -> (u64, u64)) {
        self.healthy
            .retain(|name, peer| peer.revisions == current(name));
        self.dns_inflight
            .retain(|(name, _, epoch), _| *epoch == current(name));
        self.waiting.retain(|q| q.revisions == current(&q.name));
        self.parked.retain(|q| q.revisions == current(&q.name));
        self.waiting6.retain(|q| q.revisions == current(&q.name));
    }

    fn direct_exception(
        &mut self,
        name: &str,
        epoch: (u64, u64),
        observed: Instant,
        ttl: u32,
    ) -> Option<u64> {
        if !routing::direct(name) {
            return None;
        }
        let tick = now();
        let expiry = observed + Duration::from_secs(u64::from(ttl));
        let left = expiry.saturating_duration_since(Instant::now()).as_millis() as u64;
        if left == 0 {
            return None;
        }
        let until = tick.saturating_add(left);
        if let Some(grant) = self.direct_grants.get_mut(name) {
            if grant.epoch != epoch {
                return None;
            }
            // Track the last possible expiry across both families and all
            // peers. The worker revalidates each individual answer separately.
            grant.until = grant.until.max(until);
        } else {
            if self.direct_grants.len() >= SLOTS {
                self.direct_grants.retain(|_, grant| grant.until > tick);
                if self.direct_grants.len() >= SLOTS {
                    return None;
                }
            }
            self.direct_grants
                .insert(name.to_owned(), DirectGrant { epoch, until });
        }
        Some(until)
    }

    fn apply_preferences(&mut self, worker: &mut Worker, routes: &RwLock<Routes>) -> io::Result<()> {
        if self.revisions == routing::revisions() { return Ok(()); }
        let (revisions, retired) = routing::take_retirements();
        let reset = revisions.1 != self.revisions.1;
        let edited = !reset && self.revisions.0 != u64::MAX;
        if reset {
            self.last = worker.policy(Change::Reset)?;
            self.direct_grants.clear();
            self.invalidate_learned();
            routes.write().map_err(|_| io::ErrorKind::BrokenPipe)?.names.clear();
            doctor::cancel_current();
            doctor::clear_warnings();
        } else if edited {
            self.retain_dns(routing::target_revisions);
            let tick = now();
            for (name, grant) in self.direct_grants.extract_if(|name, grant| {
                grant.until <= tick || grant.epoch != routing::target_revisions(name)
            }) {
                if grant.until > tick {
                    worker.policy(Change::RevokeDirect(name_tag(&self.tags, &name)))?;
                }
            }
        }
        let excluded: BTreeSet<_> = routing::app_exclusions().into_iter().collect();
        // A block followed by unblock before the next tick must also retire
        // identities that were promoted without a persistent app row.
        for label in &retired.labels {
            if edited && !excluded.contains(label) && !self.app_exclusions.contains(label) {
                worker.policy(Change::AppException(label.clone(), true))?;
                worker.policy(Change::AppException(label.clone(), false))?;
            }
        }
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
            if !self.app_exclusions.contains(label)
                && !self.exact_exclusions.contains(hash)
                && !retired.apps.contains(hash)
                && !retired.labels.contains(label)
                && routing::app_current(self.revisions, label, hash)
            {
                return true;
            }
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
        let rules = routing::selected_apps();
        // A promoted app may not yet be in the last policy snapshot.
        if edited {
            for key in &retired.apps {
                self.app_rules.remove(key);
                worker.policy(Change::Application(*key, None))?;
            }
        }
        for key in self.app_rules.keys() {
            if !rules.contains_key(key) {
                worker.policy(Change::Application(*key, None))?;
            }
        }
        for (&key, &rule) in &rules {
            if self.app_rules.get(&key) != Some(&rule) {
                worker.policy(Change::Application(key, Some(rule)))?;
            }
        }
        self.app_rules = rules;
        self.revisions = revisions;
        // A re-add after take_retirements belongs to the next batch. Do not
        // mark its startup seed consumed while observe() still rejects it.
        let explicit: BTreeSet<_> = routing::manual_sites()
            .into_iter()
            .filter(|name| self.applied(routing::target_revisions(name)))
            .collect();
        let additions: Vec<_> = explicit
            .iter()
            .filter(|name| !self.explicit.contains(*name) || retired.removed_site(name))
            .cloned()
            .collect();
        self.explicit = explicit;
        if edited {
            self.reconcile_entries(
                routes,
                |name| {
                    (
                        routing::target_revisions(name),
                        retired.allows_site(name) && routing::route_allowed(name),
                    )
                },
                |change| worker.policy(change),
            )?;
        }
        self.view_dirty = true;
        // Cache the read-only verdict at the worker acknowledgment boundary,
        // not on every heartbeat. Never change a route for the launcher.
        self.discord_excluded = routing::exceptions().ok().map(|items| {
            items.iter().any(|(key, _)| {
                if key.app {
                    key.hash.is_none() && discord_app(&key.name)
                } else {
                    discord_name(&key.name)
                }
            })
        });
        if self.resolve_all.is_some() {
            for name in additions {
                self.observe(worker, Signal {name, ip: Ipv4Addr::UNSPECIFIED, app:0, reason:CACHED, at:now()}, None)?;
            }
            routing::acknowledge(revisions.1);
        }
        Ok(())
    }

    fn reconcile_entries(
        &mut self,
        routes: &RwLock<Routes>,
        decision: impl Fn(&str) -> ((u64, u64), bool),
        mut policy: impl FnMut(Change) -> io::Result<Feedback>,
    ) -> io::Result<()> {
        for (i, item) in self.entries.iter_mut().enumerate() {
            let Some(entry) = item else { continue };
            let installed = self.last.installed.contains(i);
            let (current, keep) = decision(&entry.signal.name);
            // Never carry a revoked slot through a concurrent re-add. Defer
            // only positive decisions that belong to a newer batch.
            if keep
                && (current == entry.epoch
                    || current.1 != self.revisions.1
                    || current.0 > self.revisions.0)
            {
                continue;
            }
            // Detach before clearing or reusing the slot. The old thread keeps
            // its probe index until joined and cannot finish into a new entry.
            for (index, probe) in self.jobs.iter_mut().enumerate() {
                if let Some(probe) = probe
                    && !probe.cancelled
                    && probe.slot == Some(i as u16)
                {
                    probe.cancelled = true;
                    policy(Change::Probe(index as u8, None))?;
                }
            }
            if keep
                && installed
                && entry.only6.is_none()
                && matches!(entry.state, State::Tunneled | State::RecheckingDirect)
            {
                entry.cancel_pending(true);
                entry.epoch = current;
                routes
                    .write()
                    .map_err(|_| io::ErrorKind::BrokenPipe)?
                    .publish(entry);
                continue;
            }
            if installed {
                entry.before_removal();
                self.last = policy(Change::Exclude(i as u16))?;
            }
            routes.write().map_err(|_| io::ErrorKind::BrokenPipe)?.names.remove(&entry.signal.name);
            *item = None;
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
        self.app_rules.clear();
        self.explicit.clear();
        self.healthy.clear();
        self.dns_inflight.clear();
        self.waiting.clear();
        // A new-epoch query can wake the controller before the reset tick.
        self.parked
            .retain(|q| q.revisions == routing::target_revisions(&q.name));
        self.waiting6
            .retain(|q| q.revisions == routing::target_revisions(&q.name));
        self.retired.clear();
        self.seeds = Vec::new().into_iter();
        self.labels.clear();
        self.saved_apps.clear();
        self.healthy_until = Arc::new(self.healthy_until.fresh());
        self.health = Connectivity::default();
        self.stagger = Duration::from_millis(85);
        self.monitor = health::Monitor::default();
    }

    fn concurrency(&self) -> usize {
        self.jobs.iter().flatten().count()
    }
    pub(super) fn heartbeat(&mut self, bytes: [u64; 2]) -> Connectivity {
        self.health.network = self.revisions.1;
        if let Some(check) = self.healthy_until.latest() && self.health.direct != Some(check) {
            self.health.observe(check, true);
        }
        self.monitor.sample(now(), bytes, self.health.proof);
        self.health
    }
    pub(super) fn active_count(&self) -> usize {
        self.last.installed.count_ones() as usize + self.last.promoted as usize
    }
    pub(super) fn busy(&self) -> bool {
        self.next_poll == 0 || self.jobs.iter().any(Option::is_some)
            || self.preflights.iter().any(Option::is_some) || !self.parked.is_empty()
            || !self.waiting6.is_empty()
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
    pub(super) fn dns6(&mut self, worker: &mut Worker, mut q: DnsCheck6) -> io::Result<()> {
        if q.revisions != routing::target_revisions(&q.name) || Instant::now() >= q.deadline {
            return Ok(());
        }
        if !self.applied(q.revisions) {
            if self.waiting6.len() < 64 { self.waiting6.push_back(q); }
            return Ok(());
        }
        let tag = name_tag(&self.tags, &q.name);
        q.clean.retain(|(ip, ttl)| *ttl != 0 && crate::client_hello::public((*ip).into()));
        if q.direct {
            for &(ip, ttl) in &q.clean {
                let ttl = ttl.min(86_400);
                let exception = self.direct_exception(&q.name, q.revisions, q.observed, ttl);
                if q.revisions != routing::target_revisions(&q.name) || Instant::now() >= q.deadline
                {
                    return Ok(());
                }
                worker.policy(Change::Direct6(ip, ttl, tag, exception))?;
            }
            if let Some(end) = q.no_v4_until
                && self.learning && routing::learning() && self.resolve_all.is_some()
                && routing::external_allowed(&q.name) && !routing::direct(&q.name)
                && !q.clean.is_empty()
            {
                let start = Instant::now();
                q.deadline = q.deadline.min(end);
                if let Some(e) = self.entries.iter().flatten().find(|e| e.signal.name == q.name) {
                    if let Some((ip, alias)) = e.only6 && let Some((_, ttl)) = q.clean.iter().find(|v| v.0 == ip) {
                        let remaining = (e.due.saturating_sub(now()) / 1000) as u32;
                        if remaining > 0 && e.epoch == q.revisions && e.current() {
                            let _ = q.reply.try_send(vec![(alias, remaining.min(*ttl))]);
                        }
                    }
                    return Ok(());
                }
                let Some(index) = self.jobs.iter().position(Option::is_none) else { return Ok(()) };
                q.clean.truncate(race::LIMIT);
                let stagger = self.stagger;
                let servers = self.servers.clone();
                let health = self.healthy_until.clone();
                let job = thread::Builder::new().spawn(move || {
                    let addresses: Vec<_> = q.clean.iter().map(|v| v.0.into()).collect();
                    let end = q.direct_deadline(start);
                    let result = probe::first_available(&q.name, &addresses, end, stagger, || {});
                    match result {
                        (Some(std::net::IpAddr::V6(ip)), probe::Tls::Verified) => {
                            if q.revisions == routing::target_revisions(&q.name)
                                && Instant::now() < end
                                && let Some((_, ttl)) = q.clean.iter().find(|v| v.0 == ip)
                            {
                                let _ = q.reply.try_send(vec![(ip, *ttl)]);
                            }
                        }
                        (_, probe::Tls::Failed(failure)) if probe::healthy(&servers, q.deadline, &health) => {
                            q.failure = Some(failure);
                        }
                        _ => {}
                    }
                    ResultKind::Direct6(q, start)
                })?;
                self.jobs[index] = Some(Probe {slot:None, job, cancelled:false});
                return Ok(());
            }
            let _ = q.reply.try_send(Vec::new());
            return Ok(());
        }
        if !routing::route_allowed(&q.name) || routing::direct(&q.name) {
            return Ok(());
        }
        if discord_chat(&q.name)
            && let Some(e) = self.entries.iter().flatten().find(|e| e.signal.name == q.name && e.epoch == q.revisions)
        {
            e.prefer_chat_alternate(&mut q.clean, q.observed, now());
        }
        q.clean.truncate(race::LIMIT);
        let Some(index) = self.jobs.iter().position(Option::is_none) else {
            if self.waiting6.len() < 64 { self.waiting6.push_back(q); }
            return Ok(());
        };
        let observed = q.observed;
        self.start_family(index, worker, q, observed)
    }
    fn start_family(&mut self, index: usize, worker: &mut Worker, q: DnsCheck6, observed: Instant) -> io::Result<()> {
        let Some(&(ip, _)) = q.clean.first() else { return Ok(()) };
        let Some(left) = q.deadline.checked_duration_since(Instant::now()) else { return Ok(()) };
        let Ok(socket) = probe::Bound::new_v6() else { return Ok(()) };
        worker.policy(Change::Probe6(index as u8, Some((ip, socket.port))))?;
        let deadline = q.deadline.min(Instant::now() + left / q.clean.len() as u32);
        let job = thread::Builder::new().spawn(move || {
            let valid = socket.verify(&q.name, ip, deadline).verified();
            ResultKind::Family(q, ip, valid, observed)
        })?;
        self.jobs[index] = Some(Probe { slot: None, job, cancelled: false });
        Ok(())
    }
    fn finish_family(&mut self, index: usize, worker: &mut Worker, mut q: DnsCheck6,
        ip: std::net::Ipv6Addr, valid: bool, observed: Instant) -> io::Result<()> {
        let proof = worker.policy(Change::Probe6(index as u8, None))?.probes & (1 << index) != 0;
        if q.revisions != routing::target_revisions(&q.name)
            || Instant::now() >= q.deadline
            || routing::direct(&q.name)
            || !routing::route_allowed(&q.name)
        {
            return Ok(());
        }
        let (_, original_ttl) = q.clean.remove(0);
        let mut ttl = original_ttl.min(60).saturating_sub(q.observed.elapsed().as_secs() as u32);
        if let Some(end) = q.no_v4_until {
            if !self.learning || !routing::learning() || q.failure.is_none() { return Ok(()); }
            ttl = ttl.min(end.saturating_duration_since(Instant::now()).as_secs() as u32);
        }
        if valid && proof && ttl > 0 {
            let existing = self.entries.iter().position(|v| v.as_ref().is_some_and(|e| e.signal.name == q.name));
            if q.direct && existing.is_some() { return Ok(()); }
            let installed = existing.filter(|&i| self.last.installed.contains(i));
            let slot = if let Some(i) = installed {
                Some(i)
            } else if q.failure.is_some() || routing::forced(&q.name) || routing::saved(&q.name) {
                let i = existing.or_else(|| self.entries.iter().position(Option::is_none)).unwrap_or(self.entries.len());
                if i >= SLOTS {return Ok(());}
                if i == self.entries.len() { self.entries.push(None); }
                if self.entries[i].is_none() {
                    let mut entry = Entry::new(
                        Signal {
                            name: q.name.clone(),
                            ip: Ipv4Addr::UNSPECIFIED,
                            reason: q.failure.map_or(CACHED, failure_reason),
                            at: now(),
                            app: 0,
                        },
                        0,
                        Vec::new(),
                        None,
                    );
                    entry.epoch = q.revisions;
                    self.entries[i] = Some(entry);
                }
                self.last = worker.policy(Change::Add(i as u16, q.name.clone(), 0))?;
                Some(i)
            } else { None };
            if let Some(i) = slot {
                let tag = name_tag(&self.tags, &q.name);
                let expiry = q.observed + Duration::from_secs(u64::from(original_ttl.min(60)));
                let expiry = q.no_v4_until.map_or(expiry, |end| end.min(expiry));
                let e = self.entries[i].as_mut().unwrap();
                replace_alias(&q.name, &mut e.alias6_until);
                if let Some((std::net::IpAddr::V6(answer), end)) = grant(
                    worker,
                    i as u16,
                    ip.into(),
                    expiry,
                    tag,
                    if q.direct { 5 } else { 1 },
                    (&q.name, q.revisions),
                )? {
                    e.alias6_until = Some(end);
                    if !q.direct {
                        e.chat_grant(ip.into());
                        e.scoped = true;
                        e.touched = now();
                    }
                    if installed.is_none() && (e.dns.is_none() || e.state == State::Verifying) {
                        e.state = State::Tunneled;
                        if q.direct {
                            e.only6 = Some((ip, answer));
                            e.due = now()
                                + end.saturating_duration_since(Instant::now()).as_millis() as u64;
                        } else {
                            e.due = now() + BACKOFF[0];
                        }
                    }
                    self.view_dirty = true;
                    if Instant::now() < q.deadline
                        && q.revisions == routing::target_revisions(&q.name)
                    {
                        let _ = q.reply.try_send(vec![(answer, ttl)]);
                    }
                    return Ok(());
                }
                if !q.direct {
                    routing::observe_flow(q.revisions, &q.name, "ambiguous");
                }
                if installed.is_none() {
                    self.last=worker.policy(Change::Exclude(i as u16))?;
                    if existing.is_none() { self.entries[i]=None; }
                }
            }
        }
        self.start_family(index, worker, q, observed)
    }

    pub(super) fn dns(&mut self, worker: &mut Worker, mut q: DnsCheck) -> io::Result<()> {
        q.clean.retain(|(_,ttl)| *ttl > 0);
        if !dns_fresh(&q, routing::target_revisions(&q.name), Instant::now())
            || (!q.direct && routing::direct(&q.name)) {
            return Ok(());
        }
        if !self.applied(q.revisions) {
            if self.parked.len() < 64 { self.parked.push_back(q); }
            return Ok(());
        }
        if q.direct {
            let tag = name_tag(&self.tags, &q.name);
            for &(ip, ttl) in &q.clean {
                let ttl = ttl.min(86_400);
                let exception = self.direct_exception(&q.name, q.revisions, q.observed, ttl);
                if !dns_fresh(&q, routing::target_revisions(&q.name), Instant::now()) {
                    return Ok(());
                }
                worker.policy(Change::Direct(ip, ttl, tag, exception))?;
            }
            // Never share evidence across names, peers, or policy revisions.
            if self.resolve_all.is_none() || !routing::external_allowed(&q.name) || q.clean.is_empty() {
                return Ok(());
            }
            return self.preflight(q);
        }
        self.verified_dns(worker, q)
    }

    pub(super) fn on_preflight(&mut self, notify: impl Fn() + Send + Sync + 'static) {
        self.completion = Arc::new(PreflightEvents {
            notify: Some(Box::new(notify)),
            ..Default::default()
        });
    }

    fn preflight_ready(&self, index: usize) -> bool {
        self.preflights[index].as_ref().is_some_and(|job| {
            self.completion.ready[index].load(std::sync::atomic::Ordering::Acquire) || job.is_finished()
        })
    }
    fn preflight(&mut self, q: DnsCheck) -> io::Result<()> {
        let time = Instant::now();
        let deadline = proof_deadline(&q);
        if q.revisions != routing::target_revisions(&q.name)
            || deadline <= time
            || !self.learning
            || !routing::learning()
            || routing::direct(&q.name)
        {
            return Ok(());
        }
        if let Some(peer) = self.healthy.get(&q.name).filter(|peer| peer.matches(&q, time)) {
            prefer(&q, peer.ip);
            return Ok(());
        }
        self.dns_inflight.retain(|_, flight| flight.deadline > time);
        let key = pending_key(&q);
        if let Some(flight) = self.dns_inflight.get_mut(&key) {
            if flight.waiters.len() < 64 {
                if !q.recovered && q.clean.len() > 1 {
                    q.respond(DnsDecision::Hold);
                }
                flight.waiters.push(q);
                flight.share_progress(&self.completion);
            }
        } else if let Some(index) = self.preflights.iter().position(Option::is_none) {
            let stagger = self.stagger;
            let completion = self.completion.clone();
            completion.ready[index].store(false, std::sync::atomic::Ordering::Relaxed);
            completion.connected[index].store(false, std::sync::atomic::Ordering::Relaxed);
            let job = thread::Builder::new().spawn(move || {
                let peers: Vec<std::net::IpAddr> = q
                    .clean
                    .iter()
                    .take(race::LIMIT)
                    .map(|v| v.0.into())
                    .collect();
                let result = probe::race_peers(
                    &q.name,
                    &peers,
                    deadline,
                    stagger,
                    q.clean.len() <= race::LIMIT,
                    || {
                        if peers.len() == 1 {
                            completion.connected[index]
                                .store(true, std::sync::atomic::Ordering::Release);
                        }
                        if !q.recovered {
                            q.respond(if peers.len() == 1 {
                                DnsDecision::TlsPending(deadline)
                            } else {
                                DnsDecision::Hold
                            });
                        }
                    },
                );
                completion.ready[index].store(true, std::sync::atomic::Ordering::Release);
                if let Some(notify) = &completion.notify {
                    notify();
                }
                ResultKind::Preflight(q, result)
            })?;
            self.dns_inflight.insert(
                key,
                Flight {
                    deadline,
                    started: time,
                    slot: index,
                    waiters: Vec::new(),
                    notified: 0,
                },
            );
            self.preflights[index] = Some(job);
        } else if self.waiting.len() < 64 {
            self.waiting.push_back(q);
        }
        Ok(())
    }

    fn admit_waiters(&mut self) -> io::Result<()> {
        for flight in self.dns_inflight.values_mut() {
            flight.share_progress(&self.completion);
        }
        while self.preflights.iter().any(Option::is_none) {
            let Some(q) = self.waiting.pop_front() else { return Ok(()) };
            self.preflight(q)?;
        }
        if !self.waiting.is_empty() {
            let now = Instant::now();
            let interval = self.stagger.clamp(Duration::from_millis(40), Duration::from_millis(110));
            for (index, q) in self.waiting.iter_mut().enumerate() {
                let waves = 2 + index / WIDTH;
                q.release_overflow(now + interval * waves as u32);
            }
        }
        Ok(())
    }

    fn verified_dns(&mut self, worker: &mut Worker, q: DnsCheck) -> io::Result<()> {
        if !dns_fresh(&q, routing::target_revisions(&q.name), Instant::now())
            || routing::direct(&q.name)
        {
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
            reason: if crate::automatic::known_block_page(q.original.into()) { 1 }
                else if let Some(failure) = q.failure { failure_reason(failure) }
                else { CACHED },
            app: 0,
            at: now().saturating_sub(2000u64.saturating_sub(left)),
        };
        if routing::flow_status(&q.name).is_none() {
            routing::observe_flow(q.revisions, &q.name, "pending");
        }
        self.observe(worker, signal, Some(q))
    }
    fn observe(
        &mut self,
        worker: &mut Worker,
        signal: Signal,
        mut dns: Option<DnsCheck>,
    ) -> io::Result<()> {
        let time = now();
        let epoch = routing::target_revisions(&signal.name);
        if !matches!(signal.reason, 5 | 6) && (!self.applied(epoch)
            || dns.as_ref().is_some_and(|q| q.revisions != epoch)) { return Ok(()); }
        if !self.learning && !matches!(signal.reason,5|6) && !routing::saved(&signal.name) && !routing::forced(&signal.name) {
            return Ok(());
        }
        if time.saturating_sub(signal.at) >= LIFE
            || (signal.reason != 6
                && (routing::direct(&signal.name) || !routing::route_allowed(&signal.name)))
        {
            return Ok(());
        }
        // A visible name on a public socket is only a hint. Do not let a
        // delayed observation create a new rule or associate an application.
        if signal.reason == Signal::PUBLIC_RESET || (signal.reason == 4 && signal.app == 0) {
            if signal.app == 0 && crate::client_hello::public(signal.ip.into())
                && let Some(i) = self.entries.iter().position(|item| item.as_ref().is_some_and(|e|
                    e.signal.name == signal.name && matches!(e.state, State::Tunneled | State::RecheckingDirect)))
                && self.last.installed.contains(i) {
                let code = if signal.reason == Signal::PUBLIC_RESET {
                    FlowEvent::PUBLIC_RESET
                } else { FlowEvent::PUBLIC_ADDRESS };
                self.flow(FlowEvent { code, slot: i as u16,
                    tag: name_tag(&self.tags, &signal.name), detail: 6 | (4 << 8) | (4 << 24) });
            }
            return Ok(());
        }
        let mut tier = 0;
        let i = if let Some(i) = self
            .entries
            .iter()
            .position(|s| s.as_ref().is_some_and(|e| e.signal.name == signal.name))
        {
            let e = self.entries[i].as_mut().unwrap();
            if e.only6.is_some() || e.epoch != epoch {
                return Ok(());
            }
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
            if let Some(first) = &e.dns && let Some(other) = dns.take() {
                if pending_key(first) == pending_key(&other) && !e.expired() {
                    e.attach_dns(other);
                } else if self.parked.len() < 64 {
                    // Rotated answer: never attach it to an unrelated proof.
                    self.parked.push_back(other);
                }
                return Ok(());
            }
            if installed {
                if let Some(mut check) = dns {
                    let alternate = e.prefer_chat_alternate(&mut check.clean, check.observed, time);
                    if !alternate && !check.original.is_unspecified() && let Some((ip, until)) = e.verified
                        && let Some(v) = check.clean.iter_mut().find(|v| v.0 == ip) {
                        let left = until.saturating_duration_since(Instant::now()).as_secs() as u32;
                        if left > 0 {
                            v.1 = v.1.min(left);
                            let tag = name_tag(&self.tags, &check.name);
                            let source = if check.recovered { 2 } else { 1 };
                            let expiry = until.min(check.observed + Duration::from_secs(v.1.into()));
                            e.attach_dns(check);
                            if e.answer_peer(ip, |_| {
                                Ok(
                                    match grant(
                                        worker,
                                        i as u16,
                                        ip.into(),
                                        expiry,
                                        tag,
                                        source,
                                        (&signal.name, epoch),
                                    )? {
                                        Some((std::net::IpAddr::V4(alias), end)) => {
                                            Some((alias, end))
                                        }
                                        _ => None,
                                    },
                                )
                            })? {
                                return Ok(());
                            }
                            // A previously usable peer can become ambiguous.
                            // Preserve the waiter and authenticate another address.
                            check = e.dns.take().unwrap();
                            check.clean.retain(|v| v.0 != ip);
                            if check.clean.is_empty() { return Ok(()); }
                        }
                    }
                    // Even a familiar name can rotate to a new tenant or CDN.
                    if let Some(index) = self.jobs.iter().position(Option::is_none)
                        && !self.jobs.iter().flatten().any(|p| p.slot == Some(i as u16)) {
                        let ip = if alternate { check.clean[0].0 } else { dns_candidate(&check).0 };
                        let others = check.clean.iter().map(|v|v.0).collect();
                        let end = check.deadline;
                        e.attach_dns(check);
                        self.verify_peer(worker, index, i as u16, ip, others, end)?;
                    } else if self.parked.len() < 64 {
                        self.parked.push_back(check);
                    }
                } else if self.learning && self.resolve_all.is_some() && signal.reason == 4
                    && crate::client_hello::public(signal.ip.into()) {
                    // The browser may still have an independent DNS cache. Queue
                    // one lookup even when all four verification slots are busy.
                    e.pending = Some(signal);
                }
                return Ok(());
            }
            if signal.reason == 4 {
                return Ok(());
            }
            if e.state != State::Direct {
                if e.state == State::Verifying && dns.is_none() {
                    e.defer(signal);
                } else if time >= e.due && (e.dns.is_none() || e.expired())
                    && let Some(check) = dns
                {
                    e.attach_dns(check);
                }
                return Ok(());
            }
            let rotated = e.direct_status == CERT_REJECTED
                && dns.as_ref().is_some_and(|q| {
                    q.clean.iter().any(|&(ip, ttl)| ip != e.signal.ip && ttl > 0)
                });
            let demand = dns.is_some() && e.direct_status != CERT_REJECTED
                && (routing::saved(&signal.name) || routing::forced(&signal.name));
            if time < e.due && !rotated && !demand {
                e.defer(signal);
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
                        (e.state == State::Tunneled && !self.last.active.contains(i)
                            && e.dns.is_none() && !self.jobs.iter().flatten().any(|p| p.slot == Some(i as u16)))
                            .then_some((e.touched, i))
                    })
                    .min()
                    .map(|(_, i)| i);
                let Some(slot) = candidate else { return Ok(()) };
                self.entries[slot].as_ref().unwrap().before_removal();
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
            CLOSED => "early-close",
            CACHED => "cached",
            _ => return Ok(()),
        };
        let apps = if self.learning && signal.app > 0 {
            vec![signal.app]
        } else {
            Vec::new()
        };
        trace!(
            "slot={i} state=Suspected trigger={reason} detected_ms={} elapsed_ms={}",
            signal.at.saturating_sub(self.start),
            time.saturating_sub(signal.at)
        );
        self.view_dirty = true;
        let mut entry = Entry::new(signal, tier, apps, dns);
        entry.epoch = epoch;
        self.entries[i] = Some(entry);
        Ok(())
    }
    fn finish_connect(&mut self, index: usize, result: ResultKind, worker: &mut Worker) -> io::Result<()> {
        let status = match result {
            ResultKind::Preflight(q, outcome) => {
                let time = Instant::now();
                let key = pending_key(&q);
                let expected = proof_deadline(&q);
                // Entries may have expired and been replaced while a job was running.
                if self
                    .dns_inflight
                    .get(&key)
                    .is_none_or(|f| f.deadline != expected)
                {
                    return Ok(());
                }
                let Flight {
                    started, waiters, ..
                } = self.dns_inflight.remove(&key).unwrap();
                let current = q.revisions == routing::target_revisions(&q.name)
                    && self.learning
                    && routing::learning()
                    && !routing::direct(&q.name);
                if !current || time >= expected {
                    return Ok(());
                }
                if let (Some(std::net::IpAddr::V4(ip)), probe::Tls::Verified) = outcome {
                    if !q.recovered {
                        self.healthy_until.direct_observed();
                    }
                    let mut q = q;
                    prefer(&q, ip);
                    for other in &waiters {
                        if dns_fresh(other, q.revisions, time) { prefer(other, ip); }
                    }
                    // Don't feed queue delay or a silent predecessor into the estimate.
                    if q.clean.first().is_some_and(|v| v.0 == ip) {
                        self.stagger = (self.stagger * 3 + time.duration_since(started)) / 4;
                    }
                    q.clean.retain(|v| v.0 == ip);
                    if !q.clean.is_empty() {
                        let until = healthy_expiry(&q);
                        if self.healthy.len() >= SLOTS && self.sweep_after.is_none_or(|next| time >= next) {
                            self.healthy.retain(|_, peer| peer.until > time);
                            self.sweep_after = Some(time + Duration::from_secs(1));
                        }
                        if until > time && (self.healthy.len() < SLOTS || self.healthy.contains_key(&q.name)) {
                            self.healthy.insert(q.name, HealthyPeer { ip, revisions: q.revisions, until });
                        }
                    }
                } else if let (_, probe::Tls::Failed(failure)) = outcome
                    && let Some(signal) = dispatch_failure(q, waiters, failure, time)
                {
                    self.observe(worker, signal, None)?;
                }
                return Ok(());
            }
            ResultKind::Direct6(q, observed) => {
                if q.failure.is_some()
                    && q.revisions == routing::target_revisions(&q.name)
                    && self.learning
                    && routing::learning()
                    && !routing::direct(&q.name)
                    && routing::external_allowed(&q.name)
                {
                    return self.start_family(index, worker, q, observed);
                }
                return Ok(());
            }
            ResultKind::Family(q, ip, valid, observed) => {
                return self.finish_family(index, worker, q, ip, valid, observed);
            }
            ResultKind::DoctorSkipped(ticket) => {
                doctor::skipped(ticket);
                return Ok(());
            }
            ResultKind::DoctorAddress(check, address, until) => {
                if !check.current() {
                    doctor::skipped(check.ticket);
                    return Ok(());
                }
                let Some(ip) = address else {
                    if !check.targeted {
                        self.health.observe(Check { at: Instant::now(), outcome: Outcome::Dns }, false);
                    }
                    doctor::unresolved(check.ticket);
                    return Ok(());
                };
                let socket = probe::Bound::new()?;
                worker.policy(Change::Probe(index as u8, Some((ip, socket.port))))?;
                let job = thread::Builder::new().spawn(move || {
                    let result = check.current().then(|| doctor::nodata(&check.destination))
                        .filter(|_| check.current()).map(|aaaa| {
                            let deadline = Instant::now() + Duration::from_secs(4);
                            (socket.inspect(&check.destination, ip, deadline), aaaa)
                        });
                    ResultKind::DoctorResult(check, ip, result, until)
                })?;
                self.jobs[index] = Some(Probe { slot: None, job, cancelled: false });
                return Ok(());
            }
            ResultKind::DoctorResult(check, ip, result, until) => {
                let proof = worker.policy(Change::Probe(index as u8, None))?.probes & (1 << index) != 0;
                let Some((code, aaaa)) = result.filter(|_| check.current()) else {
                    doctor::skipped(check.ticket);
                    return Ok(());
                };
                let mut conflict = false;
                if !check.targeted {
                    let outcome = connect_status(code.tls_ok(), proof);
                    self.health.observe(Check { at: Instant::now(), outcome }, false);
                    self.view_dirty = true;
                }
                if proof
                    && code.tls_ok()
                    && let Some(name) = check.target()
                    && let Some(slot) = self.entries.iter().position(|e| {
                        e.as_ref().is_some_and(|e| {
                            e.signal.name == name
                                && matches!(e.state, State::Tunneled | State::RecheckingDirect)
                        })
                    })
                {
                    let left = until.map_or(0, |end| {
                        end.saturating_duration_since(Instant::now()).as_secs() as u32
                    });
                    if left > 0 {
                        conflict = worker
                            .policy(Change::Map(
                                slot as u16,
                                ip,
                                left,
                                name_tag(&self.tags, name),
                            ))?
                            .conflict;
                    }
                }
                doctor::finish(check.ticket, check.target(), &check.destination, code, proof, Some(aaaa), conflict);
                return Ok(());
            }
            ResultKind::Physical(healthy) => {
                return match self.monitor.physical(now(), healthy, self.health.proof) {
                    health::Verdict::Continue => Ok(()),
                    health::Verdict::Unverified => Err(io::ErrorKind::TimedOut.into()),
                    health::Verdict::Offline => Err(io::ErrorKind::NetworkUnreachable.into()),
                    health::Verdict::Tunnel => {
                        #[cfg(feature = "desktop")]
                        crate::tunnel::events::current(crate::tunnel::events::Event::Stalled, 1);
                        Err(io::Error::new(io::ErrorKind::TimedOut, super::PortReconnect))
                    }
                };
            }
            ResultKind::ConnectSkipped => {
                self.monitor = health::Monitor::default();
                return Ok(());
            }
            ResultKind::ConnectAddress(_, epoch)
                if epoch != routing::target_revisions(self.monitor.name()) =>
            {
                self.monitor = health::Monitor::default();
                return Ok(());
            }
            ResultKind::ConnectAddress(Some(ip), epoch) => {
                let name = self.monitor.name();
                let socket = probe::Bound::new()?;
                worker.policy(Change::Probe(index as u8, Some((ip, socket.port))))?;
                let deadline = Instant::now() + Duration::from_secs(3);
                let job = thread::Builder::new().spawn(move || {
                    ResultKind::ConnectTls(socket.verify(name, ip, deadline).verified(), epoch)
                })?;
                self.jobs[index] = Some(Probe { slot: None, job, cancelled: false });
                return Ok(());
            }
            ResultKind::ConnectAddress(None, _) => Outcome::Dns,
            ResultKind::ConnectTls(valid, epoch) => {
                let inbound = worker.policy(Change::Probe(index as u8, None))?.probes;
                if epoch != routing::target_revisions(self.monitor.name()) {
                    self.monitor = health::Monitor::default();
                    return Ok(());
                }
                connect_status(valid, inbound & (1 << index) != 0)
            }
            _ => unreachable!(),
        };
        trace!("startup_tls={status:?} elapsed_ms={}", now().saturating_sub(self.start));
        self.health.observe(Check { at: Instant::now(), outcome: status }, false);
        if self.monitor.result(now(), status, self.health.proof) {
            let servers = self.servers.clone();
            let health = self.healthy_until.clone();
            let job = thread::Builder::new().spawn(move || {
                ResultKind::Physical(probe::adapter_health(
                    &servers,
                    Instant::now() + Duration::from_secs(3),
                    &health,
                ))
            })?;
            self.jobs[index] = Some(Probe { slot: None, job, cancelled: false });
        }
        self.view_dirty = true;
        Ok(())
    }

    fn verify_peer(&mut self, worker: &mut Worker, index: usize, slot: u16, ip: Ipv4Addr,
        mut others: Vec<Ipv4Addr>, end: Instant) -> io::Result<()> {
        others.retain(|addr| *addr != ip);
        others.truncate(race::LIMIT - 1);
        let name = self.entries[slot as usize].as_ref().unwrap().signal.name.clone();
        let socket = probe::Bound::new()?;
        worker.policy(Change::Probe(index as u8, Some((ip, socket.port))))?;
        let left = end.saturating_duration_since(Instant::now());
        let attempt = end.min(Instant::now() + left / (1 + others.len() as u32));
        let job = thread::Builder::new().spawn(move || {
            ResultKind::Tunnel(ip, socket.verify(&name, ip, attempt), others, end)
        })?;
        self.jobs[index] = Some(Probe { slot: Some(slot), job, cancelled: false });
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
        if cancelled { return Ok(()); }
        if self.revisions.1 != routing::revisions().1 || slot.is_some_and(|slot|
            self.entries[usize::from(slot)].as_ref().is_none_or(|e| !e.current())) {
            // The slot has already been taken out of jobs, so the next
            // preference pass cannot clear its worker-side probe.
            worker.policy(Change::Probe(index as u8, None))?;
            worker.policy(Change::Probe6(index as u8, None))?;
            return Ok(());
        }
        let Some(slot) = slot else {
            return self.finish_connect(index, result, worker);
        };
        let i = slot as usize;
        if let ResultKind::Refresh(name, addresses, until) = result {
            if let Some(e) = &mut self.entries[i]
                && e.signal.name == name && e.state == State::Tunneled
                && !routing::direct(&e.signal.name) && let Some(&ip) = addresses.first() {
                e.map_until = until;
                self.verify_peer(worker, index, slot, ip, addresses, Instant::now() + Duration::from_secs(2))?;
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
            ResultKind::Direct6(..)
            | ResultKind::Family(..)
            | ResultKind::Refresh(..)
            | ResultKind::ConnectSkipped
            | ResultKind::ConnectAddress(..)
            | ResultKind::ConnectTls(..)
            | ResultKind::Physical(_)
            | ResultKind::Preflight(..)
            | ResultKind::DoctorSkipped(_)
            | ResultKind::DoctorAddress(..)
            | ResultKind::DoctorResult(..) => unreachable!(),
            ResultKind::Direct(value, _, deadline, until) if e.state == State::RecheckingDirect => {
                let success = matches!(value, Some((_, false)));
                e.successes = if success { (e.successes + 1).min(2) } else { 0 };
                let (tier, delay) = recheck_backoff(e.tier, success);
                e.tier = tier;
                let active = self.last.active.contains(i);
                trace!(
                    "slot={slot} recheck_ok={success} consecutive={} active={active}",
                    e.successes
                );
                if success {e.evidence.direct(false);}
                if e.successes == 2 && !keep_route(e, active,
                    routing::saved(&e.signal.name) || routing::forced(&e.signal.name)) {
                    e.before_removal();
                    self.last = worker.policy(Change::Remove(slot))?;
                    if !self.last.installed.contains(i) {
                        // Release only the network lease; the user's saved rule survives.
                        routes.write().map_err(|_| io::ErrorKind::BrokenPipe)?.names.remove(&e.signal.name);
                        trace!(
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
                if let Some((ip,true)) = value && self.learning && routing::learning()
                    && !routing::saved(&e.signal.name) && matches!(e.signal.reason,1|2|7) {
                    e.evidence.direct(true);
                    e.map_until = until;
                    return self.verify_peer(worker,index,slot,ip,Vec::new(),deadline);
                }
            }
            ResultKind::Direct(..) if e.signal.reason == CACHED && e.signal.ip.is_unspecified()
                && e.refresh_query(None) => {}
            ResultKind::Direct(Some((ip, true)), addresses, end, until) if !e.expired() && Instant::now() < end => {
                e.map_until = until;
                let deadline = e.dns.as_ref().map_or(end, |q| q.deadline.min(end));
                e.evidence.direct(matches!(e.signal.reason, 1 | 2 | 7));
                trace!("slot={slot} direct_failed=true elapsed_ms={}", e.elapsed());
                self.verify_peer(worker, index, slot, ip, addresses, deadline)?;
            }
            // The AAAA proof can finish while the A candidate is still in a
            // worker. Its failure is not a verdict on the installed family.
            ResultKind::Direct(..) if e.scoped && self.last.installed.contains(i) => {
                e.release_dns();
                e.state = State::Tunneled;
                e.due = now().saturating_add(BACKOFF[0]);
            }
            ResultKind::Direct(Some((direct, false)), _, _, _) => {
                if let Some(q) = &e.dns
                    && !e.expired()
                    && q.revisions == routing::target_revisions(&q.name)
                    && !routing::forced(&q.name)
                    && !routing::saved(&q.name)
                    && !routing::direct(&q.name)
                    && let Some((_, ttl)) = q.clean.iter().find(|v| v.0 == direct)
                {
                    let left = ttl.saturating_sub(q.observed.elapsed().as_secs() as u32);
                    if left > 0 {
                        worker.policy(Change::Direct(
                            direct,
                            left.min(86_400),
                            name_tag(&self.tags, &q.name),
                            None,
                        ))?;
                        for client in e.dns.iter().chain(&e.followers) {
                            client.respond_direct(direct, left);
                        }
                    }
                }
                e.reject(slot, "direct-ok");
            }
            ResultKind::Direct(..) => e.reject(slot, "unverified"),
            ResultKind::Tunnel(ip, verification, mut addresses, deadline) => {
                let valid = verification.verified();
                let proof =
                    worker.policy(Change::Probe(index as u8, None))?.probes & (1 << index) != 0;
                if !e.current() {
                    return Ok(());
                }
                trace!(
                    "slot={slot} tunnel_tls={valid} inbound_proof={proof} phase={} elapsed_ms={}",
                    verification.stage(),
                    e.elapsed()
                );
                if e.refresh_query(Some(ip)) {
                    return Ok(());
                }
                let installed = self.last.installed.contains(i);
                let expired = e.expired() || Instant::now() >= deadline;
                if !expired && (!valid || !proof) && !addresses.is_empty() {
                    let next = addresses.remove(0);
                    return self.verify_peer(worker, index, slot, next, addresses, deadline);
                }
                if !valid || !proof || expired {
                    if e.dns.is_some() {
                        routing::observe_flow(e.epoch, &e.signal.name, "unverified");
                    }
                    if installed {
                        e.release_dns();
                        if e.state == State::Verifying {
                            e.state = State::Tunneled;
                            e.due = now().saturating_add(BACKOFF[0]);
                        }
                    } else if proof
                        && !expired
                        && ip == e.signal.ip
                        && matches!(verification, probe::Verification::Certificate(_))
                    {
                        e.reject(slot, CERT_REJECTED);
                    } else {
                        e.reject(slot, if valid { "unverified" } else { "both-failed" });
                    }
                    return Ok(());
                }
                let policy = decision::Policy {
                    managed: !routing::route_allowed(&e.signal.name),
                    learning: self.learning && routing::learning(),
                    excluded: routing::direct(&e.signal.name),
                    required: routing::forced(&e.signal.name) || routing::saved(&e.signal.name),
                    available: proof,
                };
                let healthy = self.healthy_until.valid();
                let was_saved = e.evidence.saved();
                if policy.managed || policy.excluded {
                    e.release_dns();
                    if !installed {e.reject(slot,"unverified");}
                    return Ok(());
                }
                if !policy.required && !matches!(e.signal.reason, 5 | 6)
                    && !e.evidence.compare(policy, healthy || installed, valid, proof) {
                    if !installed { e.reject(slot, "unverified"); } else { e.release_dns(); }
                    return Ok(());
                }
                self.proofs += 1;
                // A valid route proves transport, not DNS or general internet access.
                self.health.proof = Some(Instant::now());
                self.view_dirty = true;
                if !installed {
                    self.last = worker.policy(Change::Add(slot, e.signal.name.clone(), 0))?;
                }
                if !e.current() {
                    return Ok(());
                }
                let mut mapped = Mappings::default();
                let mut publish = None;
                let until = if let Some(check) = &e.dns {
                    let tag = name_tag(&self.tags, &check.name);
                    let expiry = check.clean.iter().find(|v| v.0 == ip)
                        .map(|v| check.observed + Duration::from_secs(u64::from(v.1.min(60))));
                    replace_alias(&check.name, &mut e.alias4_until);
                    if let Some(ttl) = peer_ttl(check, ip)
                        && let Some(end) = expiry
                        && let Some((std::net::IpAddr::V4(alias), applied)) = grant(
                            worker,
                            slot,
                            ip.into(),
                            end,
                            tag,
                            if check.recovered { 2 } else { 1 },
                            (&check.name, check.revisions),
                        )?
                    {
                        e.alias4_until = Some(applied);
                        publish = Some((alias, ttl));
                        mapped.released.push(ip);
                    } else if !addresses.is_empty() && !e.expired() && Instant::now() < deadline {
                        if !installed { self.last = worker.policy(Change::Exclude(slot))?; }
                        let next = addresses.remove(0);
                        return self.verify_peer(worker, index, slot, next, addresses, deadline);
                    } else {
                        routing::observe_flow(e.epoch, &e.signal.name, "ambiguous");
                        e.release_dns();
                    }
                    expiry
                } else if e.signal.reason != 6 {
                    let tag = name_tag(&self.tags, &e.signal.name);
                    let remaining = e.map_until.map_or_else(|| if self.lookup.is_none() { 60 } else { 0 },
                        |until| until.saturating_duration_since(Instant::now()).as_secs() as u32);
                    if remaining > 0 {
                        if worker.policy(Change::Map(slot, ip, remaining, tag))?.conflict {
                            mapped.waiting.push((ip, now() + u64::from(remaining) * 1000));
                        } else {
                            mapped.released.push(ip);
                        }
                    }
                    e.map_until
                } else {
                    None
                };
                if !e.current() {
                    return Ok(());
                }
                if !mapped.released.is_empty() {
                    e.verified = until.map(|end|(ip,end));
                }
                if installed {
                    if e.state != State::Tunneled {
                        e.state = State::Tunneled;
                        e.due = now().saturating_add(self.interval.unwrap_or(BACKOFF[0]));
                        routes.write().map_err(|_| io::ErrorKind::BrokenPipe)?.publish(e);
                    }
                    if let Some((alias, ttl)) = publish {
                        e.publish_peer(ip, alias, ttl);
                    }
                    if was_saved == 0
                        && e.evidence.saved() > 0
                        && !mapped.released.is_empty()
                        && routing::remember_verified(&e.signal.name, e.status(), e.epoch).is_err()
                    {
                        eprintln!("hint_storage_failed=true");
                    }
                    return Ok(());
                }
                if mapped.released.is_empty() && e.signal.reason != 6 {
                    // No usable address means no active or persisted route.
                    self.last = worker.policy(Change::Exclude(slot))?;
                    e.waiting_ips = mapped.waiting;
                    e.reject(slot, if e.waiting_ips.is_empty() { "unverified" } else { "shared" });
                    e.refresh_after = now() + 15_000;
                    return Ok(());
                }
                self.activate(slot, worker, routes)?;
                // A DNS reply can immediately start a client SYN or trigger a
                // second family query. Publish both routing views before it.
                if let Some((alias, ttl)) = publish {
                    self.entries[i].as_mut().unwrap().publish_peer(ip, alias, ttl);
                }
                if !mapped.released.is_empty() {
                    self.release_peers(worker, routes, &mapped.released)?;
                }
            }
        }
        Ok(())
    }
    fn activate(&mut self, slot: u16, worker: &mut Worker, routes: &RwLock<Routes>) -> io::Result<()> {
        let e = self.entries[slot as usize].as_mut().unwrap();
        if !e.current() {
            return Ok(());
        }
        for &app in &e.apps {
            if self.labels.iter().any(|(id, (name, hash, _))| {
                *id == app && routing::app_current(self.revisions, name, hash)
            }) {
                self.last = worker.policy(Change::Associate(slot, app))?;
            }
        }
        routes.write().map_err(|_| io::ErrorKind::BrokenPipe)?.publish(e);
        e.waiting_ips.clear();
        e.state = State::Tunneled;
        if e.evidence.saved() != 0
            && self.resolve_all.is_some()
            && self.learning
            && routing::learning()
            && !matches!(e.signal.reason, CACHED | CLOSED | 3 | 5 | 6)
            && routing::remember_verified(&e.signal.name, e.status(), e.epoch).is_err()
        {
            eprintln!("hint_storage_failed=true");
        }
        e.pending = None;
        e.refresh_after = 0;
        e.tier = 0;
        e.due = now().saturating_add(self.interval.unwrap_or(BACKOFF[0]));
        self.view_dirty = true;
        trace!("slot={slot} state=Tunneled elapsed_ms={} associated_apps={} bridge_ms={}",
            e.elapsed(), e.apps.len(), now() - self.start);
        Ok(())
    }

    fn release_peers(&mut self, worker: &mut Worker, routes: &RwLock<Routes>, released: &[Ipv4Addr]) -> io::Result<()> {
        for i in 0..self.entries.len() {
            let Some(e) = &self.entries[i] else { continue };
            let time = now();
            if e.state != State::Direct
                || e.waiting_ips.is_empty()
                || time >= e.refresh_after
                || !e.current()
                || routing::direct(&e.signal.name)
                || !e
                    .waiting_ips
                    .iter()
                    .any(|(ip, until)| time < *until && released.contains(ip))
            {
                continue;
            }
            let slot = i as u16;
            worker.policy(Change::Add(slot, e.signal.name.clone(), 0))?;
            let tag = name_tag(&self.tags, &e.signal.name);
            let mut accepted = false;
            for &(ip, until) in &e.waiting_ips {
                let remaining = until.saturating_sub(now()) / 1000;
                if remaining > 0 && released.contains(&ip) {
                    accepted |= !worker.policy(Change::Map(slot, ip, remaining.min(45) as u32, tag))?.conflict;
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

    fn start_doctor(&mut self, worker: &mut Worker, index: usize, ticket: u64, target: Option<String>) -> io::Result<()> {
        let Some(check) = DoctorCheck::select(ticket, target, DoctorCheck::eligible) else {
            doctor::skipped(ticket);
            return Ok(());
        };
        if let Some(name) = check.target() {
            if let Some(slot) = self.entries.iter().position(|e| e.as_ref().is_some_and(|e| e.signal.name == name)) {
                worker.policy(Change::Repair(Some(slot as u16)))?;
            }
        } else {
            worker.policy(Change::Repair(None))?;
            self.healthy.clear();
        }
        let resolve = self.resolve;
        let lookup = self.lookup;
        let job = thread::Builder::new().spawn(move || {
            if !check.current() { return ResultKind::DoctorSkipped(check.ticket); }
            let name = &check.destination;
            let (address, until) = if let Some(lookup) = lookup {
                let (ips, until) = verified_addresses(lookup, name, Instant::now() + Duration::from_secs(5));
                (ips.into_iter().find(|ip| !crate::automatic::DOH_V4.contains(ip)), until)
            } else {
                (resolve(name).ok().filter(|ip| crate::client_hello::public((*ip).into())
                    && !crate::automatic::known_block_page((*ip).into()) && !crate::automatic::DOH_V4.contains(ip)), None)
            };
            ResultKind::DoctorAddress(check, address, until)
        })?;
        self.jobs[index] = Some(Probe { slot: None, job, cancelled: false });
        Ok(())
    }

    pub(super) fn tick(&mut self, worker: &mut Worker, routes: &RwLock<Routes>) -> io::Result<()> {
        self.apply_preferences(worker, routes)?;
        if self.resolve_all.is_some()
            && let Some(index) = self.jobs.iter().position(Option::is_none)
            && let Some(name) = self.monitor.due(now(), routing::direct)
        {
            let resolve = self.resolve;
            let generation = routing::target_revisions(name);
            let job = thread::Builder::new().spawn(move || {
                if generation != routing::target_revisions(name) || routing::direct(name) {
                    return ResultKind::ConnectSkipped;
                }
                let ip = resolve(name).ok()
                    .filter(|ip| crate::client_hello::public((*ip).into())
                        && !crate::automatic::known_block_page((*ip).into())
                        && !crate::automatic::DOH_V4.contains(ip));
                ResultKind::ConnectAddress(ip, generation)
            })?;
            self.jobs[index] = Some(Probe { slot: None, job, cancelled: false });
        }
        if self.resolve_all.is_some()
            && let Some(index)=self.jobs.iter().position(Option::is_none)
            && let Some((generation,target))=doctor::next()
        {
            self.start_doctor(worker, index, generation, target)?;
        }
        if !self.retired.is_empty() {
            let mut table = routes.write().map_err(|_| io::ErrorKind::BrokenPipe)?;
            for name in self.retired.drain(..) {
                table.names.remove(&name);
            }
        }
        let t = now();
        if t >= self.next_poll {
            let previous = self.last.promoted;
            if let Some(cmd) = doctor::observation_command() { worker.policy(cmd)?; }
            self.last = worker.policy(Change::Poll)?;
            // One event fits per reply. Drain bursts on the busy cadence,
            // then return to the normal idle interval after one empty poll.
            self.next_poll = if self.last.signal.is_some() || self.last.flow.is_some() { 0 } else { t + 30 };
            if let Some(event) = self.last.flow.take() { self.flow(event); }
            if let Some(sample) = self.last.observation { doctor::sample(sample); }
            self.view_dirty |= previous != self.last.promoted;
            for (i, entry) in self.entries.iter_mut().enumerate() {
                if self.last.active.contains(i) && let Some(entry) = entry {
                    entry.touched = t;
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
                let mut s = s;
                if let (Some(label), Some(hash)) = (self.last.app_label.take(), self.last.app_hash)
                {
                    if !routing::app_current(self.revisions, &label, &hash)
                        || self.app_exclusions.contains(&label)
                        || self.exact_exclusions.contains(&hash)
                    {
                        s.app = 0;
                    } else if !self.labels.iter().any(|(id, _)| *id == s.app) {
                        if self.labels.len() == SLOTS {
                            let (old, _) = self.labels.remove(0);
                            self.saved_apps.remove(&old);
                        }
                        self.labels.push((s.app, (label, hash, self.last.app_root)));
                    }
                }
                self.observe(worker, s, None)?;
            }
            for (index, entry) in self.entries.iter_mut().enumerate() {
                if let Some(e) = entry.as_ref()
                    && e.only6.is_some()
                    && t >= e.due
                {
                    if !self.last.active.contains(index) {
                        e.before_removal();
                        self.last = worker.policy(Change::Remove(index as u16))?;
                        if !self.last.installed.contains(index) {
                            *entry = None;
                            self.view_dirty = true;
                        }
                    }
                    continue;
                }
                if let Some(e) = entry {
                    e.resume(t);
                }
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
        for index in 0..WIDTH {
            if self.preflight_ready(index) {
                let result = self.preflights[index].take().unwrap().join()
                    .map_err(|_| io::Error::other("preflight thread failed"))?;
                self.finish_connect(index, result, worker)?;
            }
        }
        self.admit_waiters()?;
        for _ in 0..self.waiting6.len() {
            if self.jobs.iter().all(Option::is_some) { break; }
            let Some(q) = self.waiting6.pop_front() else { break };
            self.dns6(worker, q)?;
        }
        // One FIFO pass. A name awaiting another RRset must not block
        // an unrelated name, or repeatedly resubmit itself in this tick.
        for _ in 0..self.parked.len() {
            if self.jobs.iter().all(Option::is_some) { break; }
            let q = self.parked.pop_front().unwrap();
            self.dns(worker, q)?;
        }
        self.refresh_view();
        if self.last.promoted > 0 && self.first_promotion.is_none() {
            let ms = now() - self.start;
            self.first_promotion = Some(ms);
            trace!("application_promoted_ms={ms}");
        }
        for index in 0..WIDTH {
            if self.jobs[index].is_some() {
                continue;
            }
            let concurrent = self.concurrency() + 1;
            let free = |i: usize| !self.jobs.iter().flatten().any(|job| job.slot == Some(i as u16));
            let next = self
                .entries
                .iter_mut()
                .enumerate()
                .filter_map(|(i, opt)| opt.as_mut().map(|e| (i, e)))
                .filter(|(i, e)| {
                    e.only6.is_none() && free(*i) && t >= e.due && (e.state == State::Suspected
                        || (e.state == State::Tunneled && self.learning && !routing::forced(&e.signal.name)
                            && !routing::saved(&e.signal.name)))
                })
                .min_by_key(|(_, e)| (e.dns.is_none(), e.due));
            let Some((slot, e)) = next else {
                let Some(resolve) = self.lookup else { break };
                let Some((slot, e)) = self.entries.iter_mut().enumerate().find_map(|(slot, item)| {
                    let e = item.as_mut()?;
                    (free(slot) && e.state == State::Tunneled && e.pending.is_some() && t >= e.refresh_after)
                        .then_some((slot, e))
                }) else { break };
                let signal = e.pending.take().unwrap();
                if !self.learning || !routing::learning() || routing::direct(&signal.name)
                    || t.saturating_sub(signal.at) >= LIFE {
                    continue;
                }
                // Visible SNI is not authority to map the peer it came from.
                e.refresh_after = t + 15_000;
                let job = thread::Builder::new().spawn(move || {
                    let (addresses, until) = verified_addresses(resolve, &signal.name, Instant::now() + Duration::from_secs(2));
                    ResultKind::Refresh(signal.name, addresses, until)
                })?;
                self.jobs[index] = Some(Probe { slot: Some(slot as u16), job, cancelled: false });
                continue;
            };
            if e.expired() {
                // A saturated queue must not kill learning. Re-resolve the
                // candidate without reusing an expired DNS answer or sender.
                e.release_dns();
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
            trace!(
                "slot={slot} state={state} elapsed_ms={} parallel={concurrent}",
                e.elapsed()
            );
            let name = e.signal.name.clone();
            let ip = e.signal.ip;
            let resolve = self.resolve;
            let lookup = self.lookup;
            let reason = e.signal.reason;
            let held = e.dns.as_ref().map(dns_candidate);
            let candidate = held.map(|(ip, _)| ip);
            let failure = held.and_then(|(_, failure)| failure);
            let tested = e.dns.as_mut().map(|q| std::mem::take(&mut q.tested)).unwrap_or_default();
            let peers: Vec<_> = e.dns.as_ref().map_or_else(Vec::new, |q| q.clean.iter()
                .filter(|v| v.1 > 0).take(race::LIMIT).map(|v| v.0).collect());
            let deadline = e.dns.as_ref().map_or_else(||Instant::now() + Duration::from_secs(3), |q|q.deadline);
            let stagger = self.stagger;
            let servers = self.servers.clone();
            let healthy_until = self.healthy_until.clone();
            let job = thread::Builder::new().spawn(move || {
                // A resolver can rotate the first address even while the client
                // still has the previous answer cached. Prefer the observed peer
                // only when authenticated DNS independently includes it.
                let mut addresses = peers;
                let mut candidate = candidate;
                let mut until = None;
                if candidate.is_none() && !matches!(reason, 5 | 6) && let Some(lookup) = lookup {
                    (addresses, until) = verified_addresses(lookup, &name, deadline);
                    candidate = if addresses.contains(&ip) { Some(ip) } else { addresses.first().copied() };
                    trace!("slot={slot} resolver_answers={} observed_match={}", addresses.len(), addresses.contains(&ip));
                    if candidate.is_none() {
                        return ResultKind::Direct(None, addresses, deadline, until);
                    }
                }
                let result = if !recheck && (routing::forced(&name) || routing::saved(&name)) {
                    candidate.map(|ip|(ip,true))
                } else if !recheck && reason == CACHED && held.is_none() {
                    probe::cached(&name, &addresses, &servers, deadline, stagger)
                        .filter(|&(_, failed)| !failed || probe::healthy(&servers, deadline, &healthy_until))
                } else if !recheck && matches!(reason, 5 | 6) {
                    probe::control(&name, reason == 6, resolve)
                } else {
                    probe::direct(
                        &name,
                        ip,
                        if recheck { probe::DirectMode::Recheck }
                        else if reason == 3 { probe::DirectMode::Stalled }
                        else { probe::DirectMode::Verify },
                        resolve,
                        probe::DirectPeers { candidate: candidate.map(|ip| (ip, failure)), others: &addresses, tested: &tested, deadline, stagger },
                        &servers,
                        &healthy_until,
                    )
                };
                // A stall is peer-specific. Spend the remaining tunnel budget on
                // the observed, independently checked peer, not arbitrary siblings.
                if reason == 3 && !recheck {
                    addresses.clear();
                }
                ResultKind::Direct(result, addresses, deadline, until)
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
