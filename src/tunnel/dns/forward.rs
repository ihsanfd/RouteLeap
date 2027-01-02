// SPDX-License-Identifier: AGPL-3.0-only
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    os::windows::io::AsRawSocket,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU16, Ordering},
        mpsc::{self, Receiver, SyncSender, TryRecvError},
    },
    time::{Duration, Instant},
};
use windows_sys::Win32::Networking::WinSock::{POLLRDNORM, WSAGetLastError, WSAPOLLFD, WSAPoll};

use super::{MAX_PACKET, name, parse_answers, physical::{Server, Servers}, response, u16_at};
use super::book::{Book, can_fallback, family_allowed, same_identity, subscribe};

const LIMIT: usize = 256;
const DEADLINE: Duration = Duration::from_secs(2);
// Only for speculative TLS classification of an otherwise normal A reply.
// Known block-page and already-routed answers keep the full verification budget.
const DIRECT_HOLD: Duration = Duration::from_millis(135);
const RETRY_AFTER: Duration = Duration::from_millis(160);
const ENCRYPTED_AFTER: Duration = Duration::from_millis(340);
const RECOVERY_HOLD: Duration = Duration::from_millis(400);
type Addresses = Vec<(Ipv4Addr, u32)>;
pub(crate) type Fallback = fn(&str, Instant) -> io::Result<Addresses>;

// Keep both physical DNS and the packet pump independent of Schannel. At
// most four outstanding HTTPS requests; never queue unbounded names or let
// an abandoned lookup answer a future query with the same DNS transaction ID.
#[derive(Default)]
struct Lookups(Vec<std::thread::JoinHandle<()>>);

impl Lookups {
    fn start(&mut self, resolve: Fallback, name: &str, deadline: Instant) -> Recovery {
        self.0.retain(|job| !job.is_finished());
        let now = Instant::now();
        if now >= deadline {
            return Recovery::Off;
        }
        if self.0.len() >= 4 {
            // Use the existing bounded pending table as the queue.
            return Recovery::Due(now + Duration::from_millis(10));
        }
        let (tx, rx) = mpsc::sync_channel(1);
        let name = name.to_owned();
        let Ok(job) = std::thread::Builder::new().name("dns-fallback".into()).spawn(move || {
            if let Ok(mut ips) = resolve(&name, deadline) {
                ips.retain(|&(ip, _)| crate::client_hello::public(ip.into())
                    && !crate::automatic::known_block_page(ip.into()));
                if !ips.is_empty() && Instant::now() < deadline {
                    let _ = tx.try_send(ips);
                }
            }
        }) else {
            return Recovery::Off;
        };
        self.0.push(job);
        Recovery::Waiting(rx)
    }
}
impl Drop for Lookups {
    fn drop(&mut self) {
        for job in self.0.drain(..) {
            let _ = job.join();
        }
    }
}

enum Recovery {
    Off,
    Due(Instant),
    Waiting(Receiver<Addresses>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DirectFailure {
    Reset,
    Closed,
    InvalidTls,
    // All contacted peers accepted TCP but returned no TLS bytes. This
    // requests an independent comparison, not a grant or a cached failure.
    Silent,
}

pub(crate) enum DnsDecision {
    Verify(DirectFailure, Vec<(Ipv4Addr, Instant)>),
    Mapped(Vec<(Ipv4Addr, u32)>),
    Preferred(Ipv4Addr),
    VerifiedDirect(Ipv4Addr, Instant),
    TlsPending(Instant),
    Hold,
}

// WSAPoll cannot wait for a Rust channel. Use one connected, loopback-only
// doorbell per resolver. It carries no queries, addresses or decisions.
struct Bell {
    socket: UdpSocket,
    pending: AtomicBool,
}

impl Bell {
    fn open() -> io::Result<Self> {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        socket.connect(socket.local_addr()?)?;
        socket.set_nonblocking(true)?;
        Ok(Self { socket, pending: AtomicBool::new(false) })
    }

    fn ring(&self) {
        if !self.pending.swap(true, Ordering::AcqRel) && self.socket.send(&[1]).is_err() {
            self.pending.store(false, Ordering::Release);
        }
    }
}

#[derive(Default)]
pub(crate) struct Notify(Option<Arc<Bell>>);

impl Drop for Notify {
    fn drop(&mut self) {
        if let Some(bell) = &self.0 {
            bell.ring();
        }
    }
}
/// The receiver falls back to the original response on disconnect or expiry.
/// Only a fresh, authenticated lookup can supply addresses for `Mapped`.
pub(crate) struct DnsCheck {
    pub direct: bool,
    pub recovered: bool,
    pub name: String,
    pub original: Ipv4Addr,
    pub failure: Option<DirectFailure>,
    // Exact failed direct peers belonging to this question only, not an IP blacklist.
    pub tested: Vec<(Ipv4Addr, Instant)>,
    pub clean: Vec<(Ipv4Addr, u32)>,
    pub deadline: Instant,
    pub observed: Instant,
    pub revisions: (u64, u64),
    pub reply: Option<SyncSender<DnsDecision>>,
    // Rust drops fields in order: publish disconnect before waking the poller.
    pub notify: Notify,
}

// Never send the browser's packet or a cached public address to the resolver.
// The controller resolves the worker's epoch-scoped tag back to an exact name.
pub(crate) struct Renew {
    pub name: String,
    pub six: bool,
    pub revisions: (u64, u64),
}

pub(crate) struct DnsCheck6 {
    pub name: String,
    pub clean: Vec<(Ipv6Addr, u32)>,
    pub direct: bool,
    pub observed: Instant,
    pub no_v4_until: Option<Instant>,
    pub failure: Option<DirectFailure>,
    pub deadline: Instant,
    pub revisions: (u64, u64),
    pub reply: SyncSender<Vec<(Ipv6Addr, u32)>>,
}

impl DnsCheck6 {
    pub(crate) fn direct_deadline(&self, observed: Instant) -> Instant {
        self.deadline.min(observed + DIRECT_HOLD)
    }
}

impl DnsCheck {
    pub(crate) fn respond(&self, decision: DnsDecision) -> bool {
        let hold = matches!(decision, DnsDecision::Hold);
        let sent = self.reply.as_ref().is_some_and(|tx| tx.try_send(decision).is_ok());
        // The single-peer hint is consumed at the existing release deadline.
        // No extra socket wake on every successful TCP connect.
        if sent && hold && let Some(bell) = &self.notify.0 {
            bell.ring();
        }
        sent
    }
    // Under sustained pressure the normal physical answer should not wait
    // behind an entire wave of unrelated handshakes. Keep the proof job,
    // but drop its sole reply channel: a late failure can only signal.
    pub(crate) fn release_overflow(&mut self, estimated_finish: Instant) {
        if self.direct && !self.recovered && self.failure.is_none() && self.clean.len() == 1
            && estimated_finish >= self.observed + DIRECT_HOLD {
            self.reply = None;
            self.notify = Notify::default();
        }
    }
    // A direct TLS winner in a second, authenticated RRset need not occur
    // in the failed physical answer. Bind it to this subscriber's own TTL.
    pub(crate) fn respond_direct(&self, ip: Ipv4Addr, lease: u32) {
        let now = Instant::now();
        if self.direct
            || now >= self.deadline
            || self.revisions != crate::routing::target_revisions(&self.name)
        {
            return;
        }
        if let Some(&(_, ttl)) = self.clean.iter().find(|v| v.0 == ip) {
            let expiry = (self.observed + Duration::from_secs(u64::from(ttl.min(60))))
                .min(now + Duration::from_secs(u64::from(lease)));
            if expiry > now {
                self.respond(DnsDecision::VerifiedDirect(ip, expiry));
            }
        }
    }

    pub(crate) fn request_verification(&self, failure: DirectFailure, now: Instant, limit: usize) -> bool {
        if self.reply.is_none() || now >= self.deadline || now >= self.observed + RECOVERY_HOLD {
            return false;
        }
        let tested = self.clean.iter().take(limit).map(|&(ip, ttl)| {
            (ip, self.deadline.min(self.observed + Duration::from_secs(ttl.into())))
        }).collect();
        self.respond(DnsDecision::Verify(failure, tested))
    }
}

struct Client {
    addr: SocketAddr,
    id: [u8; 2],
    limit: usize,
}
struct Continuation {
    server: usize,
    reply: Receiver<io::Result<Vec<u8>>>,
}
enum Stage {
    Physical(UdpSocket),
    Unavailable(Vec<u8>),
    Direct {
        original: Vec<u8>,
        release: Instant,
        hold_until: Instant,
        observed: Instant,
        revisions: (u64, u64),
        reply: Receiver<DnsDecision>,
    },
    // No current UDP peer. Earlier datagrams and any TCP continuations
    // still compete under the original question's deadline.
    Outstanding {
        original: Vec<u8>,
        attempts: Vec<Continuation>,
    },
    Tunnel {
        id: u16,
        original: Vec<u8>,
        ip: Ipv4Addr,
        failure: Option<DirectFailure>,
    },
    Decision {
        original: Vec<u8>,
        revisions: (u64, u64),
        reply: Receiver<DnsDecision>,
    },
    Tunnel6 { id: u16 },
    Observe6 { original: Vec<u8>, reply: Receiver<Vec<(Ipv6Addr, u32)>> },
    Await6 { clean: Vec<(Ipv6Addr, u32)>, observed: Instant },
    Decision6 { reply: Receiver<Vec<(Ipv6Addr, u32)>> },
}
struct Pending {
    tested: Vec<(Ipv4Addr, Instant)>,
    query: Vec<u8>,
    wire: Vec<u8>,
    kind: u16,
    domain: Option<String>,
    clients: Vec<Client>,
    deadline: Instant,
    revisions: (u64, u64),
    retry_at: Instant,
    next_server: usize,
    // Only allocated on silence. At most seven previously contacted peers
    // per question, never carried into another policy or network epoch.
    earlier: Vec<(usize, UdpSocket)>,
    // Some(false) means local queueing, not contact with a resolver.
    tcp: Option<Arc<AtomicBool>>,
    recovery: Recovery,
    recovered: bool,
    strict: bool,
    diagnostic: bool,
    observation6: Option<Receiver<Vec<(Ipv6Addr, u32)>>>,
    // Index in this iteration's WSAPoll result; moves with swap_remove.
    poll_slot: usize,
    stage: Stage,
}

fn domain(wire: &[u8]) -> Option<String> {
    let mut labels = Vec::new();
    let mut pos = 0;
    while *wire.get(pos)? != 0 {
        let len = wire[pos] as usize;
        pos += 1;
        let label = std::str::from_utf8(wire.get(pos..pos + len)?).ok()?;
        if label.is_empty()
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
        labels.push(label);
        pos += len;
    }
    if labels.len() < 2
        || labels.last().is_some_and(|s| {
            matches!(
                *s,
                "local"
                    | "localhost"
                    | "localdomain"
                    | "home"
                    | "internal"
                    | "intranet"
                    | "corp"
                    | "lan"
                    | "arpa"
                    | "test"
                    | "invalid"
                    | "example"
            )
        })
    {
        return None;
    }
    let name = labels.join(".");
    (crate::automatic::bridge::exact(&name)
        && crate::client_hello::valid_name(name.as_bytes()))
        .then_some(name)
}

fn identity(domain: Option<&str>) -> (u64, u64) {
    domain.map_or_else(crate::routing::revisions, crate::routing::target_revisions)
}

// Only records which may publish an address/endpoint need a mapping.
// Metadata (TXT, MX, SRV, etc.) stays on the configured namespace, never DoH.
fn constrained(kind: u16) -> bool {
    matches!(kind, 1 | 28 | 64 | 65 | 255)
}

fn required(domain: Option<&str>, kind: u16, routed: &impl Fn(&str) -> bool) -> bool {
    constrained(kind) && domain.is_some_and(|name| !crate::routing::direct(name) && routed(name))
}

fn physical(servers: &[Server], query: &[u8]) -> io::Result<(UdpSocket, usize)> {
    let mut last = None;
    for (position, server) in servers.iter().enumerate() {
        let result = (|| {
            let socket = server.udp()?;
            socket.set_nonblocking(true)?;
            socket.send(query)?;
            Ok(socket)
        })();
        match result {
            Ok(socket) => return Ok((socket, position + 1)),
            Err(error) => last = Some(error),
        }
    }
    Err(last.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no physical DNS server")))
}

fn any_question(packet: &[u8]) -> Option<(Vec<u8>, u16, u16)> {
    if packet.len() < 12 || u16_at(packet, 4)? != 1 {
        return None;
    }
    let (wire, end) = name(packet, 12)?;
    Some((wire, u16_at(packet, end)?, u16_at(packet, end + 2)?))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Data {
    Address,
    Absent(u32),
    Other,
}

pub(super) fn valid_reply(packet: &[u8], query: &[u8], wire: &[u8], kind: u16) -> bool {
    reply_data(packet, query, wire, kind).is_some()
}

fn reply_data(packet: &[u8], query: &[u8], wire: &[u8], kind: u16) -> Option<Data> {
    if packet.len() < 12
        || packet.get(..2)? != query.get(..2)?
        || packet[2] & 0xf8 != 0x80
        || u16_at(packet, 4)? != 1
    {
        return None;
    }
    let (q, end) = name(packet, 12)?;
    if q != wire
        || u16_at(packet, end)? != kind
        || u16_at(packet, end + 2)? != any_question(query)?.2
    {
        return None;
    }
    // TC can interrupt an RR. Only a complete, matching TCP reply is publishable.
    if packet[2] & 2 != 0 {
        return Some(Data::Other);
    }
    let an = usize::from(u16_at(packet, 6)?);
    let rest = usize::from(u16_at(packet, 8)?) + usize::from(u16_at(packet, 10)?);
    if an + rest > 256 {
        return None;
    }
    let (answers, pos) = super::records(packet, end + 4, an)?;
    if super::records(packet, pos, rest)?.1 != packet.len() {
        return None;
    }
    if !matches!(kind, 1 | 28) || packet[3] & 15 != 0 {
        return Some(Data::Other);
    }
    // ANCOUNT includes aliases. Only the requested RRset at the end of the
    // chain can clear physical loss. An authoritative negative belongs to
    // the canonical name's zone, not necessarily the original name's zone.
    let mut owner = wire;
    for _ in 0..=answers.len().min(32) {
        let mut records = answers
            .iter()
            .filter(|r| r.owner == owner && (r.kind == kind || r.kind == 5));
        let Some(first) = records.next() else {
            return Some(match super::negative_ttl(packet, owner) {
                Some(ttl) => Data::Absent(ttl),
                None if an == 0 => Data::Absent(0),
                None => Data::Other,
            });
        };
        if first.kind == kind {
            return (!records.any(|r| r.kind == 5)).then_some(Data::Address);
        }
        if records.next().is_some() {
            return None;
        }
        owner = &first.value;
    }
    None
}

fn deliver(local: &UdpSocket, clients: &[Client], packet: &[u8]) {
    let truncated = if packet.len() > 512 {
        let Some((wire, kind, class)) = any_question(packet) else {
            return;
        };
        let mut truncated = packet[..12].to_vec();
        truncated[2] |= 0x02;
        truncated[6..12].fill(0);
        truncated.extend_from_slice(&wire);
        truncated.extend_from_slice(&kind.to_be_bytes());
        truncated.extend_from_slice(&class.to_be_bytes());
        Some(truncated)
    } else {
        None
    };
    if let [client] = clients
        && packet.len() <= client.limit
        && packet[..2] == client.id
    {
        if local.send_to(packet, client.addr).is_ok() {
            #[cfg(feature = "desktop")]
            super::diagnostic::delivered(packet);
        }
        return;
    }
    let mut full = packet.to_vec();
    let mut truncated = truncated;
    for client in clients {
        let packet = if full.len() > client.limit {
            let Some(packet) = truncated.as_mut() else {
                continue;
            };
            packet
        } else {
            &mut full
        };
        packet[..2].copy_from_slice(&client.id);
        if local.send_to(packet, client.addr).is_ok() {
            #[cfg(feature = "desktop")]
            super::diagnostic::delivered(packet);
        }
    }
}

// A direct answer is publishable only under the identity that started it.
fn deliver_direct(
    local: &UdpSocket, clients: &[Client], packet: &[u8],
    (query, wire, kind): (&[u8], &[u8], u16),
    domain: Option<&str>, revisions: (u64, u64), routed: &impl Fn(&str) -> bool,
) {
    let strict = required(domain, kind, routed);
    if same_identity(revisions, false, identity(domain), strict) {
        deliver(local, clients, packet);
    } else {
        let retry = response(query, wire, kind, 2, &[]);
        deliver(local, clients, &retry);
    }
}

fn direct_reply(
    reply: &Receiver<DnsDecision>, release: &mut Instant, hold_until: Instant,
) -> Result<DnsDecision, TryRecvError> {
    // A connected single peer already owns a bounded TLS proof. The address
    // race stagger is not its deadline. Completion wakes us immediately; a
    // lost SYN never sends this hint and retains the short release timer.
    match reply.try_recv() {
        Ok(DnsDecision::Hold) => *release = hold_until,
        Ok(DnsDecision::TlsPending(deadline)) => *release = deadline.min(hold_until),
        other => return other,
    }
    reply.try_recv()
}

// Complete the observation before giving Windows an address that may also
// belong to a routed name. Other sockets continue while the worker replies.
fn direct_stage(p: &Pending, packet: &[u8], decide: &impl Fn(DnsCheck) -> bool) -> Option<Receiver<DnsDecision>> {
    // An adapter-managed suffix also needs a local overlap guard. The
    // controller checks permission separately before any external preflight.
    if p.kind != 1 || p.domain.is_none() {
        return None;
    }
    let (0, mut ips) = parse_answers(packet, &p.query, &p.wire, 1, true)? else {
        return None;
    };
    ips.retain(|(ip, _)| !crate::automatic::known_block_page((*ip).into()));
    if ips.is_empty() {
        return None;
    }
    let (reply, rx) = mpsc::sync_channel(2);
    decide(DnsCheck {
        direct: true,
        recovered: p.recovered,
        name: p.domain.clone().unwrap_or_default(),
        original: Ipv4Addr::UNSPECIFIED,
        failure: None,
        tested: Vec::new(),
        clean: ips,
        deadline: p.deadline,
        observed: Instant::now(),
        revisions: p.revisions,
        reply: Some(reply),
        notify: Notify::default(),
    }).then_some(rx)
}

fn decide_clean(p: &mut Pending, original: Vec<u8>, ip: Ipv4Addr, failure: Option<DirectFailure>,
                clean: Addresses, decide: &impl Fn(DnsCheck) -> bool) {
    let (tx, reply) = mpsc::sync_channel(2);
    let check = DnsCheck {
        direct: false,
        recovered: p.recovered,
        name: p.domain.clone().unwrap(),
        original: ip,
        failure,
        tested: std::mem::take(&mut p.tested),
        clean,
        deadline: p.deadline,
        observed: Instant::now(),
        revisions: p.revisions,
        reply: Some(tx),
        notify: Notify::default(),
    };
    // The controller must have committed the mapping before publication.
    // Refusal drops the sender and releases the original reply.
    let _ = decide(check);
    p.recovery = Recovery::Off;
    p.stage = Stage::Decision { original, revisions: p.revisions, reply };
}

fn can_recover(p: &Pending, routed: &impl Fn(&str) -> bool) -> bool {
    !p.diagnostic
        && p.kind == 1
        && p.revisions == identity(p.domain.as_deref())
        && p.domain.as_deref().is_some_and(|name| {
            !crate::routing::direct(name)
                && if p.strict {
                    crate::routing::route_allowed(name) && routed(name)
                } else {
                    crate::routing::external_allowed(name)
                        && (crate::routing::learning() || routed(name))
                }
        })
}

// A failed direct preflight is only evidence. It may ask the authenticated
// resolver for a second opinion, never authorize an arbitrary physical A record.
fn tunnel_question(
    p: &mut Pending,
    original: Vec<u8>,
    ip: Ipv4Addr,
    failure: Option<DirectFailure>,
    used: &mut Vec<u16>,
    next: &mut u16,
    upstream: &UdpSocket,
) -> Result<(), Vec<u8>> {
    if !p.domain.as_deref().is_some_and(|name| {
        if p.strict {
            crate::routing::route_allowed(name)
        } else {
            crate::routing::external_allowed(name)
        }
    }) {
        return Err(original);
    }
    send_question(p, original, ip, failure, used, next, upstream)
}

fn send_question(p: &mut Pending, original: Vec<u8>, ip: Ipv4Addr, failure: Option<DirectFailure>,
                 used: &mut Vec<u16>, next: &mut u16, upstream: &UdpSocket) -> Result<(),Vec<u8>> {
    let mut id=*next;
    while used.contains(&id) { id=id.wrapping_add(1); }
    *next=id.wrapping_add(1);
    let mut query=p.query.clone();
    query[..2].copy_from_slice(&id.to_be_bytes());
    if upstream.send(&query).is_err() { return Err(original); }
    used.push(id);
    p.stage = Stage::Tunnel { id, original, ip, failure };
    Ok(())
}

fn recovery_timer(
    stage: &Stage, started: Instant, kind: u16, public: bool, strict: bool, doh: bool,
) -> Recovery {
    if !can_fallback(strict || doh, public, kind) {
        return Recovery::Off;
    }
    Recovery::Due(if matches!(stage, Stage::Unavailable(_)) { started } else { started + ENCRYPTED_AFTER })
}

fn retry_at(now: Instant, deadline: Instant, left: usize, strict_v6: bool) -> Instant {
    if left == 0 && !strict_v6 {
        return deadline;
    }
    let share = deadline.saturating_duration_since(now) / (left as u32 + 1);
    now + share.min(RETRY_AFTER)
}

// Include queue residence in the attempt. Reserve time for the remaining
// resolver(s) and for a selected target's independent verification path.
fn continuation_until(p: &Pending, now: Instant, left: usize) -> Instant {
    if left != 0 {
        return retry_at(now, p.deadline, left, false);
    }
    if p.strict || matches!(p.recovery, Recovery::Due(_)) {
        now + (p.deadline.saturating_duration_since(now) / 2).min(ENCRYPTED_AFTER)
    } else {
        p.deadline
    }
}

// Only silence and non-truncated SERVFAIL may advance the recovery timer.
// A real physical answer, including NXDOMAIN or NODATA, keeps its normal path.
fn retry_resolution(
    p: &mut Pending,
    packet: &mut Option<Vec<u8>>,
    now: Instant,
    servers: &[Server],
    (fallback, lookups): (Option<Fallback>, &mut Lookups),
    (used_ids, next_id, upstream): (&mut Vec<u16>, &mut u16, &UdpSocket),
    permitted: impl Fn(&Pending) -> bool,
) {
    let servfail = packet
        .as_ref()
        .is_some_and(|bytes| bytes[2] & 2 == 0 && bytes[3] & 15 == 2);
    let silent = packet.is_none()
        && matches!(p.stage, Stage::Physical(_))
        && now >= p.retry_at
        && p.next_server < servers.len();
    if now >= p.deadline {
        return;
    }
    if silent || servfail {
        if p.next_server < servers.len()
            && let Ok((socket, used)) = physical(&servers[p.next_server..], &p.query)
        {
            *packet = None;
            let old = std::mem::replace(&mut p.stage, Stage::Physical(socket));
            if silent && let Stage::Physical(prior) = old {
                p.earlier.push((p.next_server - 1, prior));
            }
            p.next_server += used;
            p.poll_slot = usize::MAX;
            p.tcp = None;
            p.retry_at = retry_at(
                now,
                p.deadline,
                servers.len() - p.next_server,
                p.strict && p.kind == 28,
            );
            if let Recovery::Due(at) = &mut p.recovery {
                *at = (*at).max(now + RETRY_AFTER);
            }
        } else {
            if let Some(failure) = packet.take() {
                // SERVFAIL retires this resolver, not a slower peer on the
                // other family. Leave time for independent verification.
                if matches!(p.stage, Stage::Physical(_)) && !p.earlier.is_empty() {
                    p.next_server = servers.len();
                    p.poll_slot = usize::MAX;
                    p.retry_at = continuation_until(p, now, 0);
                    p.stage = Stage::Outstanding { original: failure, attempts: Vec::new() };
                    return;
                }
                p.stage = Stage::Unavailable(failure);
            }
            // If opening the remaining candidates failed locally, keep the
            // connected peer's identity: a later TC still belongs to it.
            p.retry_at = if p.strict && p.kind == 28 { now } else { p.deadline };
            if let Recovery::Due(at) = &mut p.recovery {
                *at = now;
            }
        }
    }
    if packet.is_some()
        || matches!(p.stage, Stage::Outstanding { .. })
        || !matches!(p.recovery, Recovery::Due(at) if now >= at)
    {
        return;
    }
    p.recovery = Recovery::Off;
    if !permitted(p) {
        return;
    }
    // A required A lookup must not depend on a response from either the
    // physical resolver or public DoH. Reuse its original verification budget
    // and transaction table. Once in Tunnel, DoH retries cannot send it again.
    if p.strict && matches!(p.stage, Stage::Physical(_) | Stage::Unavailable(_)) {
        let _ = send_question(p, Vec::new(), Ipv4Addr::UNSPECIFIED, None, used_ids, next_id, upstream);
    }
    // The non-strict admission above already requires external permission.
    // A saved tunnel route, however, can outlive permission for public DoH.
    if let (Some(resolve), Some(name)) = (fallback, p.domain.as_deref())
        && (!p.strict || crate::routing::external_allowed(name)) {
        let deadline = p.deadline.min(now + Duration::from_millis(1250));
        p.recovery = lookups.start(resolve, name, deadline);
    }
}

fn recovered_answers(p: &mut Pending, permitted: impl FnOnce(&Pending) -> bool) -> Option<Addresses> {
    let Recovery::Waiting(rx) = &p.recovery else { return None };
    let result = match rx.try_recv() {
        Ok(ips) if permitted(p) => Some(ips),
        Err(TryRecvError::Empty) => return None,
        _ => None,
    };
    p.recovery = Recovery::Off;
    if result.is_some() {
        p.recovered = true;
    }
    result
}

// Each connected peer yields at most one TCP continuation. A late TC must
// not retire the other UDP sockets. All continuations share one attempt
// cutoff and only a completed exchange may win the question.
fn read_physical(
    p: &mut Pending,
    buf: &mut [u8],
    ready: &impl Fn(usize) -> bool,
    now: Instant,
) -> Option<(usize, Data, Vec<u8>)> {
    if !matches!(p.stage, Stage::Physical(_) | Stage::Outstanding { .. }) {
        return None;
    }
    if p.poll_slot != usize::MAX {
        let primary = if let Stage::Physical(socket) = &p.stage {
            Some((p.next_server - 1, socket))
        } else {
            None
        };
        let peers = primary
            .into_iter()
            .chain(p.earlier.iter().map(|(i, s)| (*i, s)));
        for (offset, (index, socket)) in peers.enumerate() {
            if !ready(p.poll_slot + offset) {
                continue;
            }
            let Ok(n) = socket.recv(buf) else { continue };
            let Some(data) = reply_data(&buf[..n], &p.query, &p.wire, p.kind) else {
                continue;
            };
            if buf[2] & 2 == 0 {
                if buf[3] & 15 == 2 && !primary.is_some_and(|(i, _)| i == index) {
                    // Poll offsets change on removal. Rebuild them next pass.
                    p.earlier.swap_remove(offset - usize::from(primary.is_some()));
                    break;
                }
                p.tcp = None;
            }
            return Some((index, data, buf[..n].to_vec()));
        }
    }
    let Stage::Outstanding { attempts, .. } = &mut p.stage else {
        return None;
    };
    let mut slot = 0;
    while slot < attempts.len() {
        match attempts[slot].reply.try_recv() {
            Ok(Ok(packet))
                if packet.get(2).is_some_and(|flags| flags & 2 == 0)
                    && let Some(data) = reply_data(&packet, &p.query, &p.wire, p.kind)
                    && packet[3] & 15 != 2 =>
            {
                return Some((attempts[slot].server, data, packet));
            }
            Err(TryRecvError::Empty) => slot += 1,
            _ => {
                attempts.swap_remove(slot);
            }
        }
    }
    if now < p.retry_at && (!attempts.is_empty() || !p.earlier.is_empty()) {
        return None;
    }
    Some((0, Data::Other, response(&p.query, &p.wire, p.kind, 2, &[])))
}

fn continue_tcp(
    p: &mut Pending,
    original: Vec<u8>,
    source: usize,
    servers: &[Server],
    now: Instant,
    send: &SyncSender<super::physical_tcp::Job>,
) {
    let (tx, reply) = mpsc::sync_channel(1);
    let attempt = Continuation {
        server: source,
        reply,
    };
    p.earlier.retain(|(index, _)| *index != source);
    if let Stage::Outstanding { attempts, .. } = &mut p.stage {
        attempts.push(attempt);
    } else {
        p.retry_at = continuation_until(p, now, servers.len() - p.next_server);
        let next = Stage::Outstanding {
            original,
            attempts: vec![attempt],
        };
        if let Stage::Physical(socket) = std::mem::replace(&mut p.stage, next)
            && source != p.next_server - 1
        {
            p.earlier.push((p.next_server - 1, socket));
        }
    }
    p.poll_slot = usize::MAX;
    let started = p
        .tcp
        .get_or_insert_with(|| Arc::new(AtomicBool::new(false)))
        .clone();
    // A full queue disconnects the receiver. No failure vote is generated
    // unless at least one worker actually contacted a server.
    let _ = send.try_send(super::physical_tcp::Job {
        server: servers[source],
        query: p.query.clone(),
        deadline: p.retry_at,
        started,
        reply: tx,
    });
}

fn terminal_failure(p: &Pending, now: Instant, public: impl FnOnce(&str) -> bool) -> Option<&[u8]> {
    let expired = now >= p.deadline;
    let failed = match &p.stage {
        Stage::Physical(_) | Stage::Outstanding { .. } => expired,
        Stage::Unavailable(packet) => {
            (expired || matches!(p.recovery, Recovery::Off)) && packet[3] & 15 == 2
        }
        _ => false,
    };
    (failed && !p.strict && !p.diagnostic && !p.recovered && !p.clients.is_empty()
        && p.tcp.as_ref().is_none_or(|started| started.load(Ordering::Acquire))
        && matches!(p.kind, 1 | 28) && p.domain.as_deref().is_some_and(public)).then_some(&p.wire)
}

fn tunnel_answer(
    local: &UdpSocket, p: &mut Pending, packet: &[u8], query: &[u8], decide: &impl Fn(DnsCheck) -> bool,
) {
    let Some((code, clean)) = parse_answers(packet, query, &p.wire, p.kind, false) else { return };
    if p.strict && (code == 3 || (code == 0 && clean.is_empty())) {
        let packet = response(&p.query, &p.wire, p.kind, code, &[]);
        deliver(local, &p.clients, &packet);
        p.clients.clear();
        p.deadline = Instant::now();
    } else if code == 0 && !clean.is_empty()
        && let Stage::Tunnel { ip, failure, original, .. } = &mut p.stage
    {
        let (original, ip, failure) = (std::mem::take(original), *ip, *failure);
        decide_clean(p, original, ip, failure, clean, decide);
    }
}

// A public connection can finish verification while Windows is still waiting
// for the same name. Keep the subscribers and their deadline, not the old
// peer, physical response, pending TLS verdict or resolver transaction ID.
fn adopt_route(p: &mut Pending, epoch: (u64, u64), at: Instant, used: &mut Vec<u16>,
               next: &mut u16, upstream: &UdpSocket, permitted: impl FnOnce(&str) -> bool) {
    if p.strict || p.kind != 1 || p.revisions != epoch || at >= p.deadline
        || !p.domain.as_deref().is_some_and(permitted) {
        return;
    }
    if !matches!(p.stage, Stage::Decision { .. }) {
        if send_question(p, Vec::new(), Ipv4Addr::UNSPECIFIED, None, used, next, upstream).is_err() {
            return;
        }
        p.tested.clear();
        p.recovered = false;
        p.recovery = Recovery::Due(at + ENCRYPTED_AFTER);
    }
    p.strict = true;
}

/// Runs on one resolver thread. `routed` is a fast lookup; `decide` must only
/// enqueue the check and return immediately, never wait for the decision.
pub(crate) fn forward(
    (local, upstream): (super::Listener, UdpSocket),
    stop: &AtomicBool,
    servers: &Servers,
    (filters, fallback): (&crate::tunnel::filters::Rules, Option<Fallback>),
    routed: impl Fn(&str) -> bool,
    decide: impl Fn(DnsCheck) -> bool,
    family: (bool, impl Fn(DnsCheck6) -> bool, &Receiver<Renew>),
) -> io::Result<()> {
    super::physical_tcp::with_worker(stop, |physical_tcp| {
        super::tcp::with_listener(local, stop, |local, tcp_ports| {
            forward_udp(
                (local, upstream),
                Workers { stop, tcp_ports, physical_tcp },
                servers,
                (filters, fallback),
                routed,
                decide,
                family,
            )
        })
    })
}

struct Workers<'a> {
    stop: &'a AtomicBool,
    tcp_ports: &'a [AtomicU16],
    physical_tcp: &'a SyncSender<super::physical_tcp::Job>,
}

fn renewal(request: Renew, now: Instant, epoch: (u64, u64), pending: &[Pending], id: u16) -> Option<Pending> {
    let kind = if request.six { 28u16 } else { 1u16 };
    if request.revisions != epoch || pending.len() >= LIMIT || pending.iter().any(|p|
        p.strict && p.kind == kind && p.revisions == epoch && p.deadline > now
            && p.domain.as_deref() == Some(request.name.as_str())) {
        return None;
    }
    let mut wire = Vec::with_capacity(request.name.len() + 2);
    for label in request.name.split('.') {
        wire.push(label.len() as u8);
        wire.extend_from_slice(label.as_bytes());
    }
    wire.push(0);
    let mut query = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    query[..2].copy_from_slice(&id.to_be_bytes());
    query.extend_from_slice(&wire);
    query.extend_from_slice(&kind.to_be_bytes());
    query.extend_from_slice(&1u16.to_be_bytes());
    let deadline = now + DEADLINE;
    let stage = if request.six { Stage::Tunnel6 { id } } else {
        Stage::Tunnel { id, original: Vec::new(), ip: Ipv4Addr::UNSPECIFIED, failure: None }
    };
    Some(Pending {
        tested: Vec::new(), query, wire, kind, domain: Some(request.name), clients: Vec::new(),
        deadline, revisions: epoch, retry_at: deadline, next_server: 0, tcp: None, recovered: false, strict: true,
        diagnostic: false, earlier: Vec::new(),
        recovery: if request.six { Recovery::Off } else { Recovery::Due(now + ENCRYPTED_AFTER) },
        observation6: None, poll_slot: usize::MAX, stage,
    })
}

fn forward_udp(
    (local, upstream): (UdpSocket, UdpSocket),
    Workers { stop, tcp_ports, physical_tcp }: Workers<'_>,
    servers: &Servers,
    (filters, fallback): (&crate::tunnel::filters::Rules, Option<Fallback>),
    routed: impl Fn(&str) -> bool,
    decide: impl Fn(DnsCheck) -> bool,
    family: (bool, impl Fn(DnsCheck6) -> bool, &Receiver<Renew>),
) -> io::Result<()> {
    local.set_nonblocking(true)?;
    upstream.set_nonblocking(true)?;
    #[cfg(feature = "desktop")]
    let observer = super::diagnostic::Observer::for_socket(&local);
    let mut pending: Vec<Pending> = Vec::new();
    let mut negative_cache = Book::<u16>::default();
    let mut next_id = 0u16;
    let mut buf = [0u8; MAX_PACKET];
    // If the extra socket cannot be allocated, keep the bounded polling path.
    let bell = Bell::open().ok().map(Arc::new);
    let decide = |mut q: DnsCheck| {
        q.notify = Notify(bell.clone());
        decide(q)
    };
    let mut sockets = Vec::with_capacity(LIMIT + 3);
    let mut used_ids = Vec::new();
    let mut lookups = Lookups::default();
    while !stop.load(Ordering::Relaxed) {
        let now = Instant::now();
        let mut wake = now + super::WAIT;
        sockets.clear();
        let mut watch = |s: &UdpSocket| {
            let index = sockets.len();
            sockets.push(WSAPOLLFD {
                fd: s.as_raw_socket() as _,
                events: POLLRDNORM,
                revents: 0,
            });
            index
        };
        let local_slot = watch(&local);
        let tunnel_slot = watch(&upstream);
        let bell_slot = bell.as_ref().map(|b| watch(&b.socket));
        for p in &mut pending {
            wake = wake.min(p.deadline);
            match p.recovery {
                Recovery::Due(at) => if !matches!(p.stage, Stage::Outstanding { .. }) { wake = wake.min(at); },
                Recovery::Waiting(_) => wake = wake.min(now + Duration::from_millis(5)),
                Recovery::Off => {}
            }
            match &p.stage {
                Stage::Physical(socket) => {
                    p.poll_slot = watch(socket);
                    for (_, prior) in &p.earlier { watch(prior); }
                    wake = wake.min(p.retry_at);
                }
                Stage::Direct { release, .. } => {
                    let poll_ms = if bell.is_some() { 10 } else { 1 };
                    wake = wake.min(*release).min(now + Duration::from_millis(poll_ms));
                }
                Stage::Outstanding { attempts, .. } => {
                    p.poll_slot = usize::MAX;
                    for (_, prior) in &p.earlier {
                        p.poll_slot = p.poll_slot.min(watch(prior));
                    }
                    wake = wake.min(p.retry_at);
                    if !attempts.is_empty() {
                        wake = wake.min(now + Duration::from_millis(5));
                    }
                }
                Stage::Decision { .. }
                | Stage::Observe6 { .. }
                | Stage::Await6 { .. }
                | Stage::Decision6 { .. } => {
                    wake = wake.min(now + Duration::from_millis(5));
                }
                Stage::Tunnel { .. } | Stage::Tunnel6 { .. } | Stage::Unavailable(_) => (),
            }
        }
        let timeout = wake
            .saturating_duration_since(Instant::now())
            .as_nanos()
            .div_ceil(1_000_000);
        if unsafe { WSAPoll(sockets.as_mut_ptr(), sockets.len() as u32, timeout as i32) } < 0 {
            return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
        }
        if stop.load(Ordering::Relaxed) {
            break;
        }
        // An IPC timer or unrelated response must not trigger recv on every socket.
        let ready = |slot: usize| sockets.get(slot).is_some_and(|s| s.revents != 0);
        let batch = |slot| if ready(slot) { LIMIT } else { 0 };
        if let Some(bell) = &bell && bell_slot.is_some_and(ready) {
            let _ = bell.socket.recv(&mut [0]);
            bell.pending.store(false, Ordering::Release);
        }
        // Share the existing authenticated socket, transaction table, DNS
        // deadlines and probe budget. No second resolver or blocking wait.
        for request in family.2.try_iter().take(8) {
            if (request.six && !family.0) || !routed(&request.name)
                || crate::routing::direct(&request.name) || !crate::routing::route_allowed(&request.name)
                || filters.blocks(&request.name) || !crate::automatic::bridge::exact(&request.name) {
                continue;
            }
            while pending.iter().any(|p| matches!(p.stage,
                Stage::Tunnel { id, .. } | Stage::Tunnel6 { id } if id == next_id)) {
                next_id = next_id.wrapping_add(1);
            }
            let epoch = crate::routing::target_revisions(&request.name);
            if let Some(p) = renewal(request, Instant::now(), epoch, &pending, next_id) {
                next_id = next_id.wrapping_add(1);
                if upstream.send(&p.query).is_ok() {
                    pending.push(p);
                }
            }
        }
        for _ in 0..batch(local_slot) {
            let (len, addr) = match local.recv_from(&mut buf) {
                Ok(value) => value,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if matches!(e.raw_os_error(), Some(10040 | 10054)) => continue,
                Err(e) => return Err(e),
            };
            let query = &buf[..len];
            let Some((wire, kind, class)) = any_question(query) else {
                continue;
            };
            if u16_at(query, 2).is_none_or(|flags| flags & 0xf800 != 0) {
                continue;
            }
            let Some((_, end)) = name(query, 12) else {
                continue;
            };
            let Some(advertised) = super::udp_limit(query, end + 4) else {
                continue;
            };
            if super::diagnostic::handle(&local, addr, query, &wire, kind, class) {
                continue;
            }
            let limit = super::reply_limit(addr, advertised, tcp_ports);
            let id = [query[0], query[1]];
            let domain = (class == 1).then(|| domain(&wire)).flatten();
            #[cfg(feature = "desktop")]
            let diagnostic = domain.as_deref().is_some_and(|name| crate::doctor::comparison::question(name, kind));
            #[cfg(not(feature = "desktop"))]
            let diagnostic = false;
            let direct = domain.as_deref().is_some_and(crate::routing::direct);
            let blocked = !direct && domain.as_deref().is_some_and(|name| filters.blocks(name));
            let selected = !direct && domain.as_deref().is_some_and(&routed);
            let strict = selected && constrained(kind);
            let public_scope = domain.as_deref().is_some_and(|name| {
                if selected {
                    crate::routing::route_allowed(name)
                } else {
                    crate::routing::external_allowed(name)
                }
            });
            if selected && !public_scope {
                let packet = response(query, &wire, kind, 2, &[]);
                deliver(&local, &[Client { addr, id, limit }], &packet);
                continue;
            }
            if blocked || !family_allowed(strict, family.0, kind) || (strict && matches!(kind, 64 | 65 | 255)) {
                let packet = response(query, &wire, kind, if blocked { 3 } else { 0 }, &[]);
                deliver(&local, &[Client { addr, id, limit }], &packet);
                continue;
            }
            let revisions = identity(domain.as_deref());
            if class == 1 && !strict && !diagnostic && let Some((code, _)) = negative_cache.get(&wire, kind, revisions, Instant::now()) {
                let packet = response(query, &wire, kind, *code, &[]);
                deliver(&local, &[Client { addr, id, limit }], &packet);
                continue;
            }
            let started = Instant::now();
            if let Some(existing) = pending.iter_mut().find(|p|
                p.diagnostic == diagnostic && p.deadline > started && same_identity(p.revisions, p.strict, revisions, strict)
                    && (p.query[2..] == query[2..] || (strict && matches!(kind, 1 | 28)
                        && p.kind == kind && p.wire == wire && p.query[2..4] == query[2..4]))) {
                if !subscribe(&mut existing.clients, Client {addr,id,limit}, |a,b| a.addr==b.addr && a.id==b.id) {
                    let packet = response(query, &wire, kind, 2, &[]);
                    deliver(&local, &[Client { addr, id, limit }], &packet);
                }
                continue;
            }
            if pending.len() >= LIMIT {
                let packet = response(query, &wire, kind, 2, &[]);
                deliver(&local, &[Client { addr, id, limit }], &packet);
                continue;
            }
            let servers = servers.candidates(&wire);
            let (stage, next_server) = match physical(servers, query) {
                Ok((socket, next)) => (Stage::Physical(socket), next),
                Err(_) => (Stage::Unavailable(response(query, &wire, kind, 2, &[])), servers.len()),
            };
            let recovery = recovery_timer(&stage, started, kind,
                public_scope && !direct && !diagnostic, strict, fallback.is_some());
            pending.push(Pending {
                tested: Vec::new(),
                query: query.to_vec(),
                wire,
                kind,
                domain,
                clients: vec![Client { addr, id, limit }],
                deadline: started + DEADLINE,
                revisions,
                retry_at: retry_at(started, started + DEADLINE, servers.len() - next_server, strict && kind == 28),
                next_server,
                earlier: Vec::new(),
                tcp: None,
                recovery,
                recovered: false,
                strict,
                diagnostic,
                observation6: None,
                poll_slot: usize::MAX,
                stage,
            });
        }
        for _ in 0..batch(tunnel_slot) {
            let len = match upstream.recv(&mut buf) {
                Ok(len) => len,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            };
            let Some(id) = u16_at(&buf[..len], 0) else {
                continue;
            };
            let Some(p) = pending
                .iter_mut()
                .find(|p| matches!(&p.stage, Stage::Tunnel { id: current, .. } | Stage::Tunnel6 { id: current } if *current == id))
            else {
                continue;
            };
            let strict_now = required(p.domain.as_deref(), p.kind, &routed);
            if Instant::now() >= p.deadline || !same_identity(p.revisions, p.strict, identity(p.domain.as_deref()), strict_now) {
                continue;
            }
            let mut tunnel_query = p.query.clone();
            tunnel_query[..2].copy_from_slice(&id.to_be_bytes());
            if matches!(p.stage, Stage::Tunnel6 { .. }) {
                if p.revisions != identity(p.domain.as_deref()) { continue; }
                let Some((code, clean)) = super::parse_answers6(&buf[..len], &tunnel_query, &p.wire, false) else { continue; };
                if code != 0 || clean.is_empty() {
                    let packet = super::response6(&p.query, &p.wire, code, &[]);
                    deliver(&local, &p.clients, &packet);
                    p.deadline = Instant::now();
                    p.clients.clear();
                    continue;
                }
                p.stage = Stage::Await6 { clean, observed: Instant::now() };
                continue;
            }
            tunnel_answer(&local, p, &buf[..len], &tunnel_query, &decide);
        }
        used_ids.clear();
        used_ids.extend(pending.iter().filter_map(|p| match &p.stage {
            Stage::Tunnel { id, .. } | Stage::Tunnel6 { id } => Some(*id),
            _ => None,
        }));
        let mut i = 0;
        while i < pending.len() {
            let p = &mut pending[i];
            let mut remove = false;
            let strict_now = required(p.domain.as_deref(), p.kind, &routed);
            if strict_now && !p.strict {
                adopt_route(
                    p,
                    identity(p.domain.as_deref()),
                    Instant::now(),
                    &mut used_ids,
                    &mut next_id,
                    &upstream,
                    crate::routing::route_allowed,
                );
            }
            if !same_identity(
                p.revisions,
                p.strict,
                identity(p.domain.as_deref()),
                strict_now,
            ) {
                let retry = response(&p.query, &p.wire, p.kind, 2, &[]);
                deliver(&local, &p.clients, &retry);
                pending.swap_remove(i);
                continue;
            }
            let now = Instant::now();
            if now >= p.deadline {
                match &p.stage {
                    Stage::Unavailable(original)
                    | Stage::Observe6 { original, .. }
                    | Stage::Tunnel { original, .. }
                    | Stage::Decision { original, .. }
                    | Stage::Direct { original, .. }
                    | Stage::Outstanding { original, .. } => {
                        if p.strict {
                            let packet = response(&p.query, &p.wire, p.kind, 2, &[]);
                            deliver(&local, &p.clients, &packet);
                        } else {
                            deliver_direct(&local, &p.clients, original, (&p.query, &p.wire, p.kind), p.domain.as_deref(), p.revisions, &routed);
                        }
                    }
                    Stage::Physical(_) | Stage::Tunnel6 { .. } | Stage::Await6 { .. } | Stage::Decision6 { .. } => {
                        let packet = response(&p.query, &p.wire, p.kind, 2, &[]);
                        deliver(&local, &p.clients, &packet);
                    }
                }
                remove = true;
            } else {
                let servers = servers.candidates(&p.wire);
                let (source, data, mut physical_reply) =
                    match read_physical(p, &mut buf, &ready, now) {
                        Some((index, data, bytes)) => (index, data, Some(bytes)),
                        None => (0, Data::Other, None),
                    };
                if let Some(packet) = &physical_reply
                    && packet[2] & 2 == 0
                {
                    let code = packet[3] & 15;
                    // Negative and explicit policy answers are terminal. A
                    // selected name must never publish an unverified address.
                    if p.strict && (code != 0 && code != 2 || matches!(data, Data::Absent(_))) {
                        let negative = response(&p.query, &p.wire, p.kind, u16::from(code), &[]);
                        deliver(&local, &p.clients, &negative);
                        pending.swap_remove(i);
                        continue;
                    }
                    #[cfg(feature = "desktop")]
                    if !p.strict && !p.diagnostic && data == Data::Address
                        && p.domain.as_deref().is_some_and(crate::routing::observable)
                        && let Some(server) = servers.get(source)
                    {
                        observer.physical(
                            p.deadline - DEADLINE,
                            &p.wire,
                            p.kind,
                            p.tcp.is_some(),
                            Some(server.endpoint.is_ipv6()),
                        );
                    }
                }
                retry_resolution(
                    p,
                    &mut physical_reply,
                    now,
                    servers,
                    (fallback, &mut lookups),
                    (&mut used_ids, &mut next_id, &upstream),
                    |p| can_recover(p, &routed),
                );
                if physical_reply
                    .as_ref()
                    .is_some_and(|reply| reply[2] & 2 == 0)
                    || !matches!(p.stage, Stage::Physical(_) | Stage::Outstanding { .. })
                {
                    p.earlier.clear();
                }
                // A selected AAAA follows the same scoped UDP/TCP path as A.
                // This reply can describe overlap, never authorize the tunnel.
                if p.kind == 28
                    && p.strict
                    && (matches!(p.stage, Stage::Unavailable(_))
                        || matches!(p.stage, Stage::Physical(_))
                            && now >= p.retry_at
                            && physical_reply.is_none()
                        || physical_reply
                            .as_ref()
                            .is_some_and(|packet| packet[2] & 2 == 0))
                {
                    let mut admit = p
                        .domain
                        .as_deref()
                        .is_some_and(crate::routing::route_allowed);
                    if let Some(packet) = physical_reply.take()
                        && let Some((0, clean)) =
                            super::parse_answers6(&packet, &p.query, &p.wire, true)
                        && !clean.is_empty()
                    {
                        let (tx, rx) = mpsc::sync_channel(1);
                        admit &= (family.1)(DnsCheck6 {
                            name: p.domain.clone().unwrap_or_default(),
                            clean,
                            direct: true,
                            observed: Instant::now(),
                            no_v4_until: None,
                            failure: None,
                            deadline: p.deadline,
                            revisions: p.revisions,
                            reply: tx,
                        });
                        p.observation6 = Some(rx);
                    }
                    while used_ids.contains(&next_id) {
                        next_id = next_id.wrapping_add(1);
                    }
                    let id = next_id;
                    next_id = next_id.wrapping_add(1);
                    let mut query = p.query.clone();
                    query[..2].copy_from_slice(&id.to_be_bytes());
                    if admit && upstream.send(&query).is_ok() {
                        used_ids.push(id);
                        p.stage = Stage::Tunnel6 { id };
                    } else {
                        let packet = response(&p.query, &p.wire, p.kind, 2, &[]);
                        deliver(&local, &p.clients, &packet);
                        pending.swap_remove(i);
                        continue;
                    }
                }
                if physical_reply.is_none() && let Some(ips) = recovered_answers(p, |p|
                    can_recover(p, &routed) && (!p.strict || p.domain.as_deref().is_some_and(crate::routing::external_allowed))) {
                    if let Stage::Tunnel { original, ip, failure, .. } = &mut p.stage {
                        let (bytes, ip, failure) = (std::mem::take(original), *ip, *failure);
                        decide_clean(p, bytes, ip, failure, ips, &decide);
                    } else {
                        physical_reply = Some(response(&p.query, &p.wire, 1, 0, &ips));
                    }
                }
                if let Some(original) = physical_reply {
                    let truncated = u16_at(&original, 2).is_some_and(|flags| flags & 0x0200 != 0);
                    if !p.diagnostic && !truncated && p.kind == 28 && !p.strict && family.0
                        && p.domain.is_some()
                        && let Some((0, clean)) =
                            super::parse_answers6(&original, &p.query, &p.wire, true)
                        && !clean.is_empty()
                    {
                        let (reply, rx) = mpsc::sync_channel(1);
                        let now = Instant::now();
                        let no_v4_until = negative_cache.no_v4_until(&p.wire, p.revisions, now);
                        let deadline = if no_v4_until.is_some() {
                            p.deadline.min(now + RECOVERY_HOLD)
                        } else { p.deadline };
                        if (family.1)(DnsCheck6 {
                            name:p.domain.clone().unwrap_or_default(), clean, direct:true,
                            observed: now,
                            no_v4_until, failure: None, deadline, revisions:p.revisions, reply,
                        }) {
                            p.stage=Stage::Observe6 {original,reply:rx};
                            p.recovery=Recovery::Off;
                            continue;
                        }
                    }
                    if !p.diagnostic && !p.strict && matches!(p.kind, 1 | 28) && !truncated
                        && let code = u16::from(original[3] & 15)
                        && let Some(ttl) = match data {
                            Data::Absent(ttl) => Some(ttl),
                            _ if code == 3 => super::negative_ttl(&original, &p.wire),
                            _ => None,
                        }
                        && ttl > 0
                    {
                        negative_cache.store(&p.wire, p.kind, p.revisions, Instant::now(), ttl, code);
                    }
                    if truncated && matches!(&p.stage, Stage::Physical(_) | Stage::Outstanding { .. }) {
                        continue_tcp(p, original, source, servers, now, physical_tcp);
                    } else if truncated && p.strict {
                        let mut packet = response(&p.query, &p.wire, p.kind, 0, &[]);
                        packet[2] |= 2;
                        deliver(&local, &p.clients, &packet);
                        remove = true;
                    } else {
                        let candidate = if !p.diagnostic && !truncated && p.kind == 1
                            && p.domain.as_deref().is_some_and(|name| !crate::routing::direct(name)
                                && crate::routing::route_allowed(name)) {
                            parse_answers(&original, &p.query, &p.wire, 1, true).and_then(
                                |(code, ips)| {
                                    (code == 0)
                                        .then(|| {
                                            ips.into_iter().find(|(ip, _)| {
                                                crate::automatic::known_block_page((*ip).into())
                                                    || routed(p.domain.as_ref().unwrap())
                                            })
                                        })
                                        .flatten()
                                },
                            )
                        } else {
                            None
                        };
                        let candidate = if p.strict && p.kind == 1 && !truncated {
                            Some(candidate.unwrap_or((Ipv4Addr::UNSPECIFIED, 0)))
                        } else {
                            candidate
                        };
                        if let Some((ip, _)) = candidate.filter(|_| p.revisions == identity(p.domain.as_deref())) {
                            if p.recovered && let Some((0, clean)) = parse_answers(&original, &p.query, &p.wire, 1, false) {
                                decide_clean(p, original, ip, None, clean, &decide);
                            } else if let Err(original) = tunnel_question(p, original, ip, None, &mut used_ids, &mut next_id, &upstream) {
                                if p.strict {
                                    let packet = response(&p.query, &p.wire, p.kind, 2, &[]);
                                    deliver(&local, &p.clients, &packet);
                                } else {
                                    deliver_direct(&local, &p.clients, &original, (&p.query, &p.wire, p.kind), p.domain.as_deref(), p.revisions, &routed);
                                }
                                remove = true;
                            }
                        } else if !p.diagnostic
                            && p.revisions == identity(p.domain.as_deref())
                            && let Some(reply) = direct_stage(p, &original, &decide)
                        {
                            let hold = if p.recovered {
                                RECOVERY_HOLD
                            } else {
                                DIRECT_HOLD
                            };
                            p.recovery = Recovery::Off;
                            let observed = Instant::now();
                            p.stage = Stage::Direct { original, release: observed + hold, hold_until: p.deadline.min(observed + RECOVERY_HOLD), observed, revisions: p.revisions, reply };
                        } else {
                            deliver_direct(&local, &p.clients, &original, (&p.query, &p.wire, p.kind), p.domain.as_deref(), p.revisions, &routed);
                            remove = true;
                        }
                    }
                }
                if remove {
                    pending.swap_remove(i);
                    continue;
                }
                match &mut p.stage {
                    Stage::Unavailable(original) if matches!(p.recovery, Recovery::Off) => {
                        if p.strict {
                            let retry = response(&p.query, &p.wire, p.kind, 2, &[]);
                            deliver(&local, &p.clients, &retry);
                        } else {
                            deliver_direct(&local, &p.clients, original, (&p.query, &p.wire, p.kind), p.domain.as_deref(), p.revisions, &routed);
                        }
                        remove = true;
                    }
                    Stage::Direct { original, release, hold_until, observed, revisions, reply } => match direct_reply(reply, release, *hold_until) {
                        Ok(DnsDecision::Preferred(preferred)) if *revisions == identity(p.domain.as_deref()) => {
                            if let Some((0, ips)) = parse_answers(original, &p.query, &p.wire, 1, true)
                                && let Some(&(_, ttl)) = ips.iter().find(|(ip, _)| *ip == preferred)
                            {
                                let ttl = ttl.saturating_sub(observed.elapsed().as_secs() as u32);
                                let packet = response(&p.query, &p.wire, 1, 0, &[(preferred, ttl)]);
                                deliver_direct(&local, &p.clients, &packet, (&p.query, &p.wire, p.kind), p.domain.as_deref(), p.revisions, &routed);
                                remove = true;
                            } else {
                                deliver_direct(&local, &p.clients, original, (&p.query, &p.wire, p.kind), p.domain.as_deref(), p.revisions, &routed);
                                remove = true;
                            }
                        }
                        Ok(DnsDecision::Verify(failure, tested)) if *revisions == identity(p.domain.as_deref()) && crate::routing::learning() && p.domain.as_deref().is_some_and(|n| !crate::routing::direct(n)) => {
                            if let Some((0, ips)) = parse_answers(original, &p.query, &p.wire, 1, true)
                                && let Some(&(ip, _)) = tested.iter().find(|(ip, end)| {
                                    *end > Instant::now() && ips.iter().any(|v| v.0 == *ip && v.1 != 0)
                                }) {
                                p.tested = tested;
                                let bytes = original.clone();
                                if p.recovered {
                                    decide_clean(p, bytes, ip, Some(failure), ips, &decide);
                                } else if let Err(bytes) = tunnel_question(p, bytes, ip, Some(failure), &mut used_ids, &mut next_id, &upstream) {
                                    deliver_direct(&local, &p.clients, &bytes, (&p.query, &p.wire, p.kind), p.domain.as_deref(), p.revisions, &routed);
                                    remove=true;
                                } else if fallback.is_some() {
                                    p.recovery = Recovery::Due(Instant::now() + ENCRYPTED_AFTER);
                                }
                            } else {
                                deliver_direct(&local, &p.clients, original, (&p.query, &p.wire, p.kind), p.domain.as_deref(), p.revisions, &routed);
                                remove=true;
                            }
                        }
                        Err(TryRecvError::Empty)
                            if Instant::now() < *release
                                && *revisions == identity(p.domain.as_deref()) => {}
                        _ => {
                            deliver_direct(
                                &local,
                                &p.clients,
                                original,
                                (&p.query, &p.wire, p.kind),
                                p.domain.as_deref(),
                                p.revisions,
                                &routed,
                            );
                            remove = true;
                        }
                    },
                    Stage::Physical(_) | Stage::Outstanding { .. } | Stage::Unavailable(_) => {}
                    Stage::Decision {
                        original,
                        revisions,
                        reply,
                    } => match reply.try_recv() {
                        Ok(DnsDecision::VerifiedDirect(ip, until))
                            if !p.strict
                                && *revisions == identity(p.domain.as_deref())
                                && Instant::now() < until =>
                        {
                            let ttl =
                                until.saturating_duration_since(Instant::now()).as_secs() as u32;
                            let packet = response(&p.query, &p.wire, 1, 0, &[(ip, ttl)]);
                            deliver_direct(&local, &p.clients, &packet, (&p.query, &p.wire, p.kind), p.domain.as_deref(), p.revisions, &routed);
                            remove = true;
                        }
                        Ok(DnsDecision::Mapped(clean)) if !clean.is_empty()
                            && clean.iter().all(|(ip, ttl)| ip.to_bits() >> 17 == 0x6309 && (1..=60).contains(ttl))
                            && *revisions == identity(p.domain.as_deref())
                            && p.domain.as_deref().is_some_and(|n| !crate::routing::direct(n)) => {
                            let packet = response(&p.query, &p.wire, 1, 0, &clean);
                            deliver(&local, &p.clients, &packet);
                            remove = true;
                        }
                        Ok(_) | Err(TryRecvError::Disconnected) => {
                            if p.strict {
                                let packet = response(&p.query, &p.wire, p.kind, 2, &[]);
                                deliver(&local, &p.clients, &packet);
                            } else {
                                deliver_direct(&local, &p.clients, original, (&p.query, &p.wire, p.kind), p.domain.as_deref(), p.revisions, &routed);
                            }
                            remove = true;
                        }
                        Err(TryRecvError::Empty) => {}
                    },
                    Stage::Observe6 { original, reply } => match reply.try_recv() {
                        Ok(selected) if !selected.is_empty() => {
                            let packet = super::response6(&p.query, &p.wire, 0, &selected);
                            deliver_direct(&local, &p.clients, &packet, (&p.query, &p.wire, p.kind), p.domain.as_deref(), p.revisions, &routed);
                            remove = true;
                        }
                        Ok(_) | Err(TryRecvError::Disconnected) => {
                            deliver_direct(&local, &p.clients, original, (&p.query, &p.wire, p.kind), p.domain.as_deref(), p.revisions, &routed);
                            remove = true;
                        }
                        Err(TryRecvError::Empty) => {}
                    },
                    Stage::Await6 { clean, observed: at } => {
                        let observed = match p.observation6.as_ref().map(|rx| rx.try_recv()) {
                            None | Some(Ok(_)) => Some(true),
                            Some(Err(TryRecvError::Disconnected)) => Some(false),
                            Some(Err(TryRecvError::Empty)) => None,
                        };
                        if let Some(ready) = observed {
                            if ready {
                                let (tx, reply) = mpsc::sync_channel(1);
                                if (family.1)(DnsCheck6 {
                                    name: p.domain.clone().unwrap_or_default(), clean: std::mem::take(clean),
                                    direct: false, observed: *at, no_v4_until: None, failure: None,
                                    deadline: p.deadline, revisions: p.revisions, reply: tx,
                                }) {
                                    p.stage = Stage::Decision6 { reply };
                                } else {
                                    let packet = response(&p.query, &p.wire, p.kind, 2, &[]);
                                    deliver(&local, &p.clients, &packet);
                                    remove = true;
                                }
                            } else {
                                let packet = response(&p.query, &p.wire, p.kind, 2, &[]);
                                deliver(&local, &p.clients, &packet);
                                remove = true;
                            }
                        }
                    },
                    Stage::Decision6 { reply } => match reply.try_recv() {
                        Ok(mut selected) if p.revisions == identity(p.domain.as_deref())
                            && p.domain.as_deref().is_some_and(|n| !crate::routing::direct(n)) => {
                            // A strict response carries only worker-acknowledged aliases.
                            selected.retain(|(ip, ttl)| ip.to_bits() >> 80 == 0x2001_0002_0000 && (1..=60).contains(ttl));
                            let packet = super::response6(&p.query, &p.wire, 0, &selected);
                            deliver(&local, &p.clients, &packet);
                            remove = true;
                        }
                        Ok(_) | Err(TryRecvError::Disconnected) => {
                            let packet = response(&p.query, &p.wire, p.kind, 2, &[]);
                            deliver(&local, &p.clients, &packet);
                            remove = true;
                        }
                        Err(TryRecvError::Empty) => {}
                    },
                    Stage::Tunnel { .. } | Stage::Tunnel6 { .. } => {}
                }
            }
            if remove {
                // Count once per completed question, not once per attempt or subscriber.
                if let Some(wire) = terminal_failure(p, now, crate::routing::observable) {
                    // A one-second hold coalesces bursts after the last shared
                    // request fails. It never proves a name or record absent.
                    negative_cache.store(wire, p.kind, p.revisions, now, 1, 2);
                    #[cfg(feature = "desktop")]
                    observer.physical(p.deadline - DEADLINE, wire, p.kind, p.tcp.is_some(), None);
                }
                pending.swap_remove(i);
            } else {
                i += 1;
            }
        }
    }
    Ok(())
}
