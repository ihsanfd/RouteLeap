// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded, fail-open packet adapter for the shared automatic policy.
use crate::policy::{Flow, Name, Policy, Scope, quic};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

mod dns;
#[cfg(all(windows, feature = "dev-live"))]
mod evidence;
#[cfg(all(windows, feature = "dev-live"))]
pub(in crate::automatic) use evidence::Evidence;
mod strategy;
use strategy::Layout;
pub(super) use strategy::Strategy;
mod voice;
#[cfg(all(windows, feature = "dev-live"))]
pub(in crate::automatic) use voice::discovery_ssrc;

const CAP: usize = 128;
const WINDOW: u64 = 5_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub(super) struct Tuple {
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub protocol: u8,
}

pub(super) enum Action {
    Pass,
    Block,
    // Lengths in batch order. Zero denotes no third packet.
    Split([usize; 3]),
}

// Retain only same-session, same-process evidence. A new IP is a candidate
// for observation, never authority to touch an unrelated name on the CDN.
const MEMORY: u64 = 60_000;
type Owner = (u32, u64, u32);

#[derive(Clone, Copy)]
struct Hint {
    owner: Owner,
    interface: u64,
    remote: SocketAddr,
    name: Name,
    since: u64,
    expires: u64,
    layout: Layout,
    learned: bool,
}

impl Hint {
    fn candidate(&self, now: u64, owner: Owner, interface: u64, remote: SocketAddr) -> bool {
        self.since < now
            && now < self.expires
            && self.owner == owner
            && self.interface == interface
            && self.remote.port() == remote.port()
            && (self.remote == remote || (!self.learned && self.layout == Layout::Two))
    }
}

struct Tcp {
    tuple: Tuple,
    interface: u64,
    owner: (u32, u64, u32),
    until: u64,
    client: u32,
    server: Option<u32>,
    syn_ack_hops: u8,
    end: Option<u32>,
    flow: Flow,
    opened: u64,
    name: Option<Name>,
    repeats: u8,
    used_learned: bool,
    last_send: u64,
    split: Option<Layout>,
    lane: Option<u64>,
}

#[derive(Clone, Copy)]
struct Udp {
    tuple: Tuple,
    interface: u64,
    owner: (u32, u64, u32),
    until: u64,
    path: quic::Path,
    index: u16,
    id: u64,
}

struct Ip<'a> {
    source: IpAddr,
    destination: IpAddr,
    protocol: u8,
    header: usize,
    packet: &'a [u8],
}

impl Ip<'_> {
    fn hops(&self) -> u8 {
        self.packet[if self.header == 20 { 8 } else { 7 }]
    }
}

fn ip(bytes: &[u8]) -> Option<Ip<'_>> {
    let version = *bytes.first()? >> 4;
    let (source, destination, protocol, header, total) = match version {
        4 => {
            if *bytes.first()? != 0x45 || bytes.len() < 20 {
                return None;
            }
            let total = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
            // No fragments or options, including the reserved fragment bit.
            if u16::from_be_bytes([bytes[6], bytes[7]]) & 0xbfff != 0 {
                return None;
            }
            (
                IpAddr::V4(Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15])),
                IpAddr::V4(Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19])),
                bytes[9],
                20,
                total,
            )
        }
        6 => {
            if bytes.len() < 40 {
                return None;
            }
            let source = Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[8..24]).ok()?);
            let destination = Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[24..40]).ok()?);
            (
                IpAddr::V6(source),
                IpAddr::V6(destination),
                bytes[6],
                40,
                40 + u16::from_be_bytes([bytes[4], bytes[5]]) as usize,
            )
        }
        _ => return None,
    };
    if total < header || total != bytes.len() {
        return None;
    }
    Some(Ip {
        source,
        destination,
        protocol,
        header,
        packet: bytes,
    })
}

fn address(ip: IpAddr) -> (u16, [u8; 16]) {
    let mut out = [0; 16];
    match ip {
        IpAddr::V4(v) => {
            out[..4].copy_from_slice(&v.octets());
            (4, out)
        }
        IpAddr::V6(v) => (6, v.octets()),
    }
}

fn scope(tuple: Tuple, interface: u64, owner: (u32, u64, u32)) -> Scope {
    let (family, address) = address(tuple.remote.ip());
    Scope {
        pid: owner.0 as u64,
        incarnation: owner.1,
        interface,
        compartment: owner.2,
        port: tuple.remote.port(),
        family,
        address,
    }
}

fn transport_tuple(ip: &Ip<'_>, outbound: bool) -> Option<Tuple> {
    let transport = ip.packet.get(ip.header..)?;
    let source = u16::from_be_bytes(transport.get(..2)?.try_into().ok()?);
    let destination = u16::from_be_bytes(transport.get(2..4)?.try_into().ok()?);
    if source == 0 || destination == 0 {
        return None;
    }
    let a = SocketAddr::new(ip.source, source);
    let b = SocketAddr::new(ip.destination, destination);
    let (local, remote) = if outbound { (a, b) } else { (b, a) };
    // A reset from a block page is not evidence about the intended service.
    // Do not learn from it or spend a cross-CDN retry on that address.
    let peer = remote.ip().to_canonical();
    if peer.is_loopback()
        || local.ip().to_canonical().is_loopback()
        || (matches!(peer, IpAddr::V4(v4) if super::DOH_V4.contains(&v4))
            && !(ip.protocol == 17 && remote.port() == 53))
        || super::known_block_page(peer)
    {
        return None;
    }
    Some(Tuple {
        local,
        remote,
        protocol: ip.protocol,
    })
}

pub(super) fn opening(bytes: &[u8]) -> Option<Tuple> {
    let packet = ip(bytes)?;
    match packet.protocol {
        6 if *bytes.get(packet.header + 13)? & 7 == 0 => (),
        17 => (),
        _ => return None,
    }
    transport_tuple(&packet, true)
}

fn number(bytes: &[u8]) -> u32 {
    u32::from_be_bytes(bytes.try_into().unwrap())
}

pub(super) struct Engine {
    pub(super) policy: Policy,
    pub(super) voice: voice::Discovery,
    pub(super) dns: dns::Observations,
    pub(super) trial: Option<super::split::Trial>,
    tcp: [Option<Tcp>; CAP],
    udp: [Option<Udp>; 32],
    next_id: u64,
    hints: [Option<Hint>; 16],
    extra_retries: u32,
    pub(super) reset_hops: Option<[u8; 2]>,
}

impl Engine {
    pub(super) fn new(now: u64) -> Self {
        let mut policy = Policy::new();
        policy.start(now);
        Self {
            policy,
            voice: voice::Discovery::default(),
            dns: dns::Observations::default(),
            trial: None,
            tcp: std::array::from_fn(|_| None),
            udp: [None; 32],
            next_id: 0,
            hints: [None; 16],
            extra_retries: 0,
            reset_hops: None,
        }
    }

    pub(super) fn clear(&mut self) {
        self.policy.clear();
        self.hints.fill(None);
        self.extra_retries = 0;
        self.reset_hops = None;
        self.voice = voice::Discovery::default();
        self.dns = dns::Observations::default();
        self.tcp = std::array::from_fn(|_| None);
        self.udp = [None; 32];
    }

    pub(super) fn invalidate(&mut self) {
        self.policy.invalidate();
        self.hints.fill(None);
        self.voice.invalidate();
        self.dns.expire(u64::MAX);
        self.tcp = std::array::from_fn(|_| None);
        self.udp = [None; 32];
    }

    pub(super) fn stats(&mut self, now: u64) -> [u32; 5] {
        let mut counts = self.policy.stats(now);
        self.dns.expire(now);
        counts[1] = counts[1].saturating_add(self.extra_retries);
        counts[2] = 0;
        for slot in &mut self.hints {
            if slot.is_some_and(|hint| now >= hint.expires) {
                *slot = None;
            }
            counts[2] += u32::from(slot.is_some());
        }
        counts
    }

    pub(super) fn lanes(&self, now: u64) -> impl Iterator<Item = (Tuple, u64, u64)> + '_ {
        let active = self
            .hints
            .iter()
            .any(|h| h.is_some_and(|h| now < h.expires));
        self.tcp[..if active { CAP } else { 0 }]
            .iter()
            .flatten()
            .filter_map(move |s| {
                let end = s.lane?.min(s.until);
                (now < end
                    && self.hints.iter().flatten().any(|h| {
                        h.candidate(s.opened, s.owner, s.interface, s.tuple.remote)
                            && now < h.expires
                    }))
                .then_some((s.tuple, s.interface, end))
            })
    }

    fn strategy(&self) -> Strategy {
        self.trial.map(|trial| trial.strategy).unwrap_or_default()
    }

    fn remember(&mut self, state: &Tcp, now: u64, layout: Layout, learned: bool) {
        // A concurrent failure or direct reply may already have retired this
        // learned endpoint. A late reply must never recreate it or extend it.
        if learned && state.used_learned {
            return;
        }
        let Some(name) = state.name else { return };
        let existing = self.hints.iter().position(|slot| {
            slot.is_some_and(|h| {
                h.owner == state.owner
                    && h.interface == state.interface
                    && h.remote == state.tuple.remote
                    && h.name == name
            })
        });
        let Some(i) = existing.or_else(|| {
            self.hints
                .iter()
                .position(|s| s.is_none_or(|h| now >= h.expires))
        }) else {
            return;
        };
        let mut expires = now.saturating_add(MEMORY);
        if now >= expires {
            return;
        }
        if let Some(old) = self.hints[i].filter(|h| now < h.expires) {
            if old.since > state.opened {
                return;
            }
            // More adjusted replies cannot defer a direct sample indefinitely.
            if old.learned && learned {
                expires = old.expires;
            }
        }
        self.hints[i] = Some(Hint {
            owner: state.owner,
            interface: state.interface,
            remote: state.tuple.remote,
            name,
            since: now,
            expires,
            layout,
            learned,
        });
    }

    pub(super) fn packet(
        &mut self,
        now: u64,
        interface: u64,
        outbound: bool,
        bytes: &[u8],
        output: &mut [u8],
        mut identify: impl FnMut(Tuple) -> Option<(u32, u64, u32)>,
    ) -> Action {
        if !self.policy.active(now) {
            return Action::Pass;
        }
        let Some(ip) = ip(bytes) else {
            return Action::Pass;
        };
        if self
            .trial
            .is_some_and(|trial| trial.hosts == 0 || ip.protocol != 6)
        {
            return Action::Pass;
        }
        match ip.protocol {
            6 => self.tcp(now, interface, outbound, &ip, output, &mut identify),
            17 => self.udp(now, interface, outbound, &ip, &mut identify),
            1 | 58 if !outbound => {
                self.error(now, interface, &ip);
                Action::Pass
            }
            _ => Action::Pass,
        }
    }

    fn tcp(
        &mut self,
        now: u64,
        interface: u64,
        outbound: bool,
        ip: &Ip<'_>,
        output: &mut [u8],
        identify: &mut impl FnMut(Tuple) -> Option<(u32, u64, u32)>,
    ) -> Action {
        let Some(tuple) = transport_tuple(ip, outbound) else {
            return Action::Pass;
        };
        if tuple.remote.port() != 443 {
            return Action::Pass;
        }
        let Some(t) = ip.packet.get(ip.header..) else {
            return Action::Pass;
        };
        if t.len() < 20 {
            return Action::Pass;
        }
        let header = ((t[12] >> 4) as usize) * 4;
        if header < 20 || header > t.len() || t[12] & 0x0f != 0 {
            return Action::Pass;
        }
        let flags = t[13];
        let seq = number(&t[4..8]);
        let ack = number(&t[8..12]);
        let payload = &t[header..];
        for slot in &mut self.tcp {
            if slot.as_ref().is_some_and(|s| now >= s.until) {
                *slot = None;
            }
        }
        let index = self.tcp.iter().position(|s| {
            s.as_ref()
                .is_some_and(|s| s.tuple == tuple && s.interface == interface)
        });
        if outbound && flags == 0x02 && payload.is_empty() {
            if let Some(i) = index {
                if self.tcp[i]
                    .as_ref()
                    .is_some_and(|s| s.client == seq.wrapping_add(1) && s.server.is_none())
                {
                    return Action::Pass;
                }
                self.tcp[i] = None;
                return Action::Pass;
            }
            if self
                .trial
                .is_some_and(|t| t.live && t.endpoint.map(IpAddr::V4) != Some(tuple.remote.ip()))
            {
                return Action::Pass;
            }
            if !crate::client_hello::public(tuple.remote.ip().to_canonical()) {
                return Action::Pass;
            }
            let Some(slot) = self.tcp.iter_mut().find(|s| s.is_none()) else {
                return Action::Pass;
            };
            let Some(owner) = identify(tuple) else {
                return Action::Pass;
            };
            if self.trial.is_some_and(|t| t.live && t.pid != owner.0) {
                return Action::Pass;
            }
            let Some(flow) = self.policy.open(now, scope(tuple, interface, owner)) else {
                return Action::Pass;
            };
            let lane = self
                .hints
                .iter()
                .flatten()
                .filter(|h| h.candidate(now, owner, interface, tuple.remote))
                .map(|h| h.expires)
                .min();
            *slot = Some(Tcp {
                tuple,
                interface,
                owner,
                until: now.saturating_add(WINDOW),
                client: seq.wrapping_add(1),
                server: None,
                syn_ack_hops: 0,
                end: None,
                flow,
                opened: now,
                name: None,
                repeats: 0,
                last_send: 0,
                split: None,
                lane,
                used_learned: false,
            });
            return Action::Pass;
        }
        if !outbound && flags == 0x12 && payload.is_empty() {
            if let Some(i) = index {
                let state = self.tcp[i].as_mut().unwrap();
                if state.client == ack
                    && state.end.is_none()
                    && state.server.is_none_or(|n| n == seq.wrapping_add(1))
                {
                    // A duplicate with different hop metadata makes the
                    // comparison ambiguous, not the stream itself invalid.
                    if state.server.is_none() {
                        state.syn_ack_hops = ip.hops();
                    } else if state.syn_ack_hops != ip.hops() {
                        state.syn_ack_hops = 0;
                    }
                    state.server = Some(seq.wrapping_add(1));
                } else {
                    self.tcp[i] = None;
                }
            }
            return Action::Pass;
        }
        let Some(i) = index else {
            return Action::Pass;
        };
        let Some(mut state) = self.tcp[i].take() else {
            return Action::Pass;
        };
        let Some(server) = state.server else {
            return Action::Pass;
        };
        if outbound {
            if state.split.is_some() && seq == state.client && ack == server && flags & !0x18 == 0 {
                // A lower-priority sniff can see our first reinjected segment.
                self.tcp[i] = Some(state);
                return Action::Pass;
            }
            if payload.is_empty()
                && flags == 0x10
                && seq == state.client
                && ack == server
                && state.end.is_none()
            {
                self.tcp[i] = Some(state);
                return Action::Pass;
            }
            if flags & !0x18 != 0
                || flags & 0x10 == 0
                || seq != state.client
                || ack != server
                || header != 20
                || payload.is_empty()
                || identify(tuple) != Some(state.owner)
            {
                return Action::Pass;
            }
            if let Some(trial) = self.trial
                && !crate::client_hello::automatic(payload)
                    .is_some_and(|(sni, _)| trial.accepts(sni))
            {
                return Action::Pass;
            }
            let Some((name, at)) = Name::parse(payload) else {
                return Action::Pass;
            };
            let end = seq.wrapping_add(payload.len() as u32);
            if let Some(previous) = state.end {
                // Do not modify or replay a retransmission. Two spaced repeats
                // with matching sequence range and SNI are only a loss signal.
                if state.split.is_none() && previous == end && state.name == Some(name) {
                    if now.saturating_sub(state.last_send) >= 500 {
                        state.last_send = now;
                        state.repeats = state.repeats.saturating_add(1);
                        if state.repeats == 2 && self.strategy() == Strategy::Ordered {
                            self.remember(&state, now, Layout::Two, false);
                        }
                    }
                    self.tcp[i] = Some(state);
                }
                return Action::Pass;
            }
            if !self.policy.event(&mut state.flow, now, true, false) {
                return Action::Pass;
            }
            let decision = self.policy.parsed(&mut state.flow, now, &name);
            state.end = Some(end);
            state.name = Some(name);
            state.last_send = now;
            state.until = now.saturating_add(WINDOW);
            let hint = state
                .lane
                .take()
                .filter(|until| now < *until)
                .and_then(|_| {
                    self.hints
                        .iter()
                        .enumerate()
                        .filter_map(|(i, slot)| {
                            let h = slot.as_ref()?;
                            (h.candidate(state.opened, state.owner, interface, tuple.remote)
                                && now < h.expires
                                && h.name == name)
                                .then_some((h.remote == tuple.remote, i))
                        })
                        .max_by_key(|&(exact, _)| exact)
                        .map(|(_, i)| i)
                });
            if let Some(index) = hint.filter(|_| !output.is_empty())
                && matches!(decision, 1 | 2)
                && at > 0
                && at < payload.len()
                && identify(tuple) == Some(state.owner)
            {
                // IPv4 packets with DF clear cannot safely share an IP ID.
                if ip.header == 20 && ip.packet[6] & 0x40 == 0 {
                    return Action::Pass;
                }
                let h = self.hints[index].as_ref().unwrap();
                let layout = h.layout;
                let Some(sizes) = layout.segment(ip, at, seq, output) else {
                    return Action::Pass;
                };
                if decision == 2 && !self.policy.dispatch(&mut state.flow, now) {
                    return Action::Pass;
                }
                state.used_learned = h.learned;
                if !h.learned {
                    self.hints[index] = None;
                }
                if decision == 1 {
                    self.extra_retries = self.extra_retries.saturating_add(1);
                }
                state.split = Some(layout);
                self.tcp[i] = Some(state);
                return Action::Split(sizes);
            }
            self.tcp[i] = Some(state);
        } else if let Some(end) = state.end {
            if flags == 0x14 && payload.is_empty() && seq == server && ack == end {
                if state.split.is_none() {
                    if self.reset_hops.is_none() && state.syn_ack_hops != 0 && ip.hops() != 0 {
                        self.reset_hops = Some([state.syn_ack_hops, ip.hops()]);
                    }
                    self.policy.event(&mut state.flow, now, false, true);
                    let endpoint = scope(tuple, interface, state.owner);
                    if !self.policy.armed(now).any(|(s, _)| s == endpoint) {
                        return Action::Pass;
                    }
                }
                // A matched reset advances exactly one step on a new socket.
                if !state.used_learned
                    && let Some(next) = self.strategy().next(state.split)
                {
                    self.remember(&state, now, next, false);
                } else {
                    self.forget(&state);
                }
            } else if flags & 0x17 == 0x10 && seq == server && ack == end && !payload.is_empty() {
                if crate::client_hello::server_hello_size(payload)
                    .is_some_and(|n| n <= payload.len())
                {
                    if let Some(layout) = state.split {
                        self.remember(&state, now, layout, true);
                        return Action::Pass;
                    }
                    self.forget(&state);
                } else if state.split.is_some() {
                    self.forget(&state);
                }
                if self
                    .policy
                    .indication(&mut state.flow, now, 1, payload.len())
                    == 2
                {
                    self.policy
                        .reply(&mut state.flow, now, payload, payload.len());
                }
            } else if flags == 0x10
                && payload.is_empty()
                && seq == server
                && ack.wrapping_sub(state.client) <= end.wrapping_sub(state.client)
            {
                self.tcp[i] = Some(state);
            }
        } else if flags == 0x10 && payload.is_empty() && seq == server && ack == state.client {
            self.tcp[i] = Some(state);
        }
        Action::Pass
    }

    fn forget(&mut self, state: &Tcp) {
        for slot in &mut self.hints {
            if slot.is_some_and(|h| {
                h.owner == state.owner
                    && h.interface == state.interface
                    && h.remote == state.tuple.remote
                    && Some(h.name) == state.name
                    && (h.since <= state.opened
                        || (state.split.is_none()
                            && state.repeats >= 2
                            && h.since == state.last_send))
            }) {
                *slot = None;
            }
        }
    }

    fn udp(
        &mut self,
        now: u64,
        interface: u64,
        outbound: bool,
        ip: &Ip<'_>,
        identify: &mut impl FnMut(Tuple) -> Option<(u32, u64, u32)>,
    ) -> Action {
        let Some(tuple) = transport_tuple(ip, outbound) else {
            return Action::Pass;
        };
        let Some(data) = ip.packet.get(ip.header..) else {
            return Action::Pass;
        };
        if data.len() < 8 || u16::from_be_bytes([data[4], data[5]]) as usize != data.len() {
            return Action::Pass;
        }
        match tuple.remote.port() {
            443 => (),
            53 => {
                self.dns
                    .observe(now, interface, tuple, outbound, &data[8..]);
                return Action::Pass;
            }
            _ => {
                self.voice.observe(now, interface, outbound, ip, identify);
                return Action::Pass;
            }
        }
        self.policy.quic.expire(now);
        for slot in &mut self.udp {
            if slot.is_some_and(|s| now >= s.until) {
                *slot = None;
            }
        }
        let index = self
            .udp
            .iter()
            .position(|s| s.is_some_and(|s| s.tuple == tuple && s.interface == interface));
        if !outbound {
            if let Some(i) = index {
                let s = self.udp[i].take().unwrap();
                self.policy.quic.datagram(s.index, s.id, now, None);
            }
            return Action::Pass;
        }
        if let Some(i) = index {
            let s = self.udp[i].take().unwrap();
            let sample = if identify(tuple) == Some(s.owner) {
                Some((&s.path, data, data.len() as u16))
            } else {
                None
            };
            return if self.policy.quic.datagram(s.index, s.id, now, sample) == quic::Action::Block {
                Action::Block
            } else {
                Action::Pass
            };
        }
        // Reject unrelated UDP before querying process ownership.
        if !(1208..=1480).contains(&data.len())
            || data[8] & 0xc0 != 0xc0
            || !crate::client_hello::public(tuple.remote.ip().to_canonical())
        {
            return Action::Pass;
        }
        let Some(owner) = identify(tuple) else {
            return Action::Pass;
        };
        let sc = scope(tuple, interface, owner);
        let (_, local) = address(tuple.local.ip());
        let path = quic::Path {
            interface,
            compartment: owner.2,
            family: sc.family,
            local_port: tuple.local.port(),
            local,
            remote: sc.address,
        };
        let Some(slot) = self.udp.iter_mut().find(|s| s.is_none()) else {
            return Action::Pass;
        };
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let id = self.next_id;
        let index = self.policy.quic.open(&sc, &path, id, now);
        if index == 0 {
            return Action::Pass;
        }
        if self
            .policy
            .quic
            .datagram(index, id, now, Some((&path, data, data.len() as u16)))
            == quic::Action::Observe
        {
            *slot = Some(Udp {
                tuple,
                interface,
                owner,
                until: now.saturating_add(3_000),
                path,
                index,
                id,
            });
        }
        Action::Pass
    }

    fn error(&mut self, now: u64, interface: u64, ip: &Ip<'_>) {
        let Some(icmp) = ip.packet.get(ip.header..) else {
            return;
        };
        if icmp.len() < 8 || !matches!((ip.protocol, icmp[0], icmp[1]), (1, 3, 3) | (58, 1, 4)) {
            return;
        }
        let quote = &icmp[8..];
        // Match the exact endpoint and interface before the pool validates the quote.
        let mut selected = None;
        for s in self.udp.iter().flatten() {
            if now >= s.until
                || s.interface != interface
                || s.tuple.remote.ip() != ip.source
                || s.tuple.local.ip() != ip.destination
            {
                continue;
            }
            let h = if s.path.family == 4 { 20 } else { 40 };
            if quote.len() < h + 4
                || quote[h..h + 2] != s.tuple.local.port().to_be_bytes()
                || quote[h + 2..h + 4] != 443u16.to_be_bytes()
            {
                continue;
            }
            if selected.is_some() {
                return;
            }
            selected = Some(s.path);
        }
        if let Some(path) = selected {
            self.policy
                .quic
                .error(&path, now, icmp[0] as u16, icmp[1] as u16, quote);
        }
    }
}
