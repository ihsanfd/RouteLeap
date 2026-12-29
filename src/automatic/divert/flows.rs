// SPDX-License-Identifier: AGPL-3.0-only
//! Per-trial IPv4 flow authorization and address translation.
pub(super) mod media;
pub(super) mod observation;
pub(super) mod audit;
mod ipv6;
mod scoped;
use scoped::{Opener, Scope, Translation};
use crate::automatic::{bridge::{Spec, SlotMask, SLOTS}, owner, packet::Tuple, split::Trial};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

const CAPACITY: usize = 4096;
const ALLOW_CAPACITY: usize = 4096;
const NEGATIVE_CAPACITY: usize = 1024;
const TCP_IDLE: u64 = 240_000;
const CLOSING_IDLE: u64 = 3_000;
const UDP_IDLE: u64 = 120_000;
const DNS: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);

pub(super) enum Decision {
    Pass,
    Held,
    Drop,
    Forward(usize),
}

#[derive(Clone, Copy)]
struct Parsed {
    src: Ipv4Addr,
    dst: Ipv4Addr,
    protocol: u8,
    source_port: u16,
    destination_port: u16,
    header: usize,
    tcp_header: usize,
    flags: u8,
}

// Only a new Initial can use a freshly acknowledged DNS lease. Never
// reinterpret established QUIC, game or voice datagrams as a new flow.
fn quic_initial(payload: &[u8]) -> bool {
    payload.len() >= 1200
        && ((payload[0] & 0xf0 == 0xc0 && payload[1..5] == [0, 0, 0, 1])
            || (payload[0] & 0xf0 == 0xd0 && payload[1..5] == [0x6b, 0x33, 0x43, 0xcf]))
}

fn parse(packet: &[u8]) -> Option<Parsed> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }
    let header = usize::from(packet[0] & 15) * 4;
    if header < 20
        || header > packet.len()
        || usize::from(u16::from_be_bytes([packet[2], packet[3]])) != packet.len()
        || u16::from_be_bytes([packet[6], packet[7]]) & 0xbfff != 0
    {
        return None;
    }
    let transport = packet.get(header..)?;
    let source_port = u16::from_be_bytes(transport.get(..2)?.try_into().ok()?);
    let destination_port = u16::from_be_bytes(transport.get(2..4)?.try_into().ok()?);
    if source_port == 0 || destination_port == 0 {
        return None;
    }
    let (tcp_header, flags) = match packet[9] {
        6 => {
            if transport.len() < 20 {
                return None;
            }
            let len = usize::from(transport[12] >> 4) * 4;
            if len < 20 || len > transport.len() {
                return None;
            }
            // Validate all options before admitting or mutating the packet.
            let mut i = 20;
            while i < len {
                match transport[i] {
                    0 => break,
                    1 => i += 1,
                    kind => {
                        let n = usize::from(*transport.get(i + 1)?);
                        if n < 2 || i + n > len || (kind == 2 && n != 4) {
                            return None;
                        }
                        i += n;
                    }
                }
            }
            (len, transport[13])
        }
        17 => {
            if transport.len() < 8
                || usize::from(u16::from_be_bytes([transport[4], transport[5]])) != transport.len()
            {
                return None;
            }
            (0, 0)
        }
        _ => return None,
    };
    Some(Parsed {
        src: Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
        dst: Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]),
        protocol: packet[9],
        source_port,
        destination_port,
        header,
        tcp_header,
        flags,
    })
}

fn clamp_mss(packet: &mut [u8], p: Parsed, mtu: u16) -> bool {
    let limit = mtu - 60;
    if p.protocol != 6 || p.flags & 2 == 0 {
        return false;
    }
    let mut i = p.header + 20;
    let end = p.header + p.tcp_header;
    let mut changed = false;
    while i < end {
        match packet[i] {
            0 => break,
            1 => i += 1,
            kind => {
                let n = usize::from(packet[i + 1]);
                if kind == 2 && u16::from_be_bytes([packet[i + 2], packet[i + 3]]) > limit {
                    packet[i + 2..i + 4].copy_from_slice(&limit.to_be_bytes());
                    changed = true;
                }
                i += n;
            }
        }
    }
    changed
}

#[derive(Default)]
struct Delivery {
    // Direction indices: outgoing, returning. These are subsets of drops,
    // not replacements for the worker's aggregate rejection counters.
    vacant: [u32; 2],
    unknown: [u32; 2],
    replaced: [u32; 2],
    no_tcp: u32,
    no_udp: u32,
    invalid: u32,
    quic_veto: u32,
    resumed: u32,
}

impl Delivery {
    fn no_match(&mut self, protocol: u8) {
        let n = if protocol == 6 {
            &mut self.no_tcp
        } else {
            &mut self.no_udp
        };
        *n = n.saturating_add(1);
    }
}

type Owner = (u32, u64, u32);

// The worker owns these direct sockets only as negative routing evidence.
// Never evict a live pin to admit a later flow. After saturation, another
// full scan cannot free anything until the earliest possible expiry.
#[derive(Default)]
struct DirectPins {
    entries: HashMap<Tuple, u64>,
    sweep_at: u64,
    overflow: u64,
}

impl DirectPins {
    fn deadline(tuple: Tuple, now: u64) -> u64 {
        now.saturating_add(if tuple.protocol == 6 { TCP_IDLE } else { UDP_IDLE })
    }

    fn refresh(&mut self, tuple: Tuple, now: u64) -> bool {
        let Some(end) = self.entries.get_mut(&tuple) else { return false };
        if *end <= now { return false; }
        *end = Self::deadline(tuple, now);
        true
    }

    fn insert(&mut self, tuple: Tuple, now: u64) {
        if self.entries.len() == CAPACITY && now >= self.sweep_at {
            let mut next = u64::MAX;
            self.entries.retain(|_, end| {
                if *end <= now { return false; }
                next = next.min(*end);
                true
            });
            self.sweep_at = next;
        }
        let until = Self::deadline(tuple, now);
        if self.entries.len() < CAPACITY {
            self.entries.insert(tuple, until);
            self.sweep_at = self.sweep_at.min(until);
        } else {
            self.overflow = self.overflow.max(until);
        }
    }
}

// Only the controller's exact, live socket lease can bypass a direct-table
// overflow. A port number, destination or process ID alone is not sufficient.
fn controller_probe<A: Copy + Eq>(
    leases: &[Option<(A, u16, u64)>; 4], peer: A, tuple: Tuple,
    now: u64, trial: Trial, identify: &impl Fn(Tuple) -> Option<Owner>,
) -> Option<(u8, Owner)> {
    let slot = leases.iter().position(|v| v.is_some_and(|(ip, port, until)|
        ip == peer && port == tuple.local.port() && now < until))?;
    let who = identify(tuple)?;
    ((who.0, who.1) == (trial.pid, trial.controller_start)).then_some((slot as u8, who))
}

enum UdpBinding {
    Owned(Owner),
    Vacant,
    Uncertain,
}

impl UdpBinding {
    fn observed(tuple: Tuple, who: Option<Owner>) -> Self {
        match who {
            Some(id) => Self::Owned(id),
            None if owner::udp_unbound(tuple) => Self::Vacant,
            None => Self::Uncertain,
        }
    }

    fn current(tuple: Tuple) -> Self {
        Self::observed(tuple, owner::identify(tuple))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Lifetime {
    Open,
    LocalFin,
    RemoteFin,
    Closed,
    Uncertain,
    Vacant,
    Replaced,
}

impl Lifetime {
    fn retired(self) -> bool {
        matches!(self, Self::Vacant | Self::Replaced)
    }

    fn short(self) -> bool {
        self == Self::Closed || self.retired()
    }

    fn tcp(&mut self, flags: u8, inbound: bool) {
        if flags & 4 != 0 {
            *self = Self::Closed;
        } else if flags & 1 != 0 {
            // FIN ends only one direction. A retransmission is not a peer FIN.
            *self = match (*self, inbound) {
                (Self::Open, false) => Self::LocalFin,
                (Self::Open, true) => Self::RemoteFin,
                (Self::LocalFin, true) | (Self::RemoteFin, false) => Self::Closed,
                _ => *self,
            };
        }
    }

    // Keep the reverse key reserved on an inconclusive UDP snapshot. Never
    // forward in either direction until the exact original owner proves itself.
    // Once a vacant port or a different owner is observed, do not resurrect it.
    fn udp(
        &mut self,
        expected: Owner,
        inspect: impl FnOnce() -> UdpBinding,
        inbound: bool,
        now: u64,
        seen: &mut u64,
        counts: &mut Delivery,
    ) -> bool {
        if !self.retired() {
            *self = match inspect() {
                UdpBinding::Owned(id) if id == expected => {
                    if *self == Self::Uncertain {
                        counts.resumed = counts.resumed.saturating_add(1);
                    }
                    *self = Self::Open;
                    return true;
                }
                UdpBinding::Owned(_) => Self::Replaced,
                UdpBinding::Vacant => Self::Vacant,
                UdpBinding::Uncertain => Self::Uncertain,
            };
            if self.retired() {
                // Reserve the reverse key from the first definite loss, not
                // the last successful packet. Late traffic cannot extend it.
                *seen = now;
            }
        }
        let rejected = match self {
            Self::Vacant => &mut counts.vacant,
            Self::Replaced => &mut counts.replaced,
            _ => &mut counts.unknown,
        };
        let n = &mut rejected[usize::from(inbound)];
        *n = n.saturating_add(1);
        false
    }
}

struct Flow {
    local: Ipv4Addr,
    remote: Ipv4Addr,
    local_port: u16,
    remote_port: u16,
    protocol: u8,
    owner: (u32, u64, u32),
    iface: (u32, u32),
    seen: u64,
    syn_seq: u32,
    lifetime: Lifetime,
    app_udp: bool,
    slots: Vec<u16>,
    app: u64,
    probe: Option<u8>,
    quic_start: u64,
    quic_initials: u8,
    quic_answered: bool,
    quic_veto_until: u64,
    translation: Option<Translation<Ipv4Addr>>,
}

type ReverseKey = (u8, Ipv4Addr, u16, u16);

impl Flow {
    fn wire(&self) -> ReverseKey {
        self.translation.as_ref().map_or_else(|| self.key(), |t|
            (self.protocol, t.peer, self.remote_port, t.port))
    }
    fn key(&self) -> ReverseKey {
        (
            self.protocol,
            self.remote,
            self.remote_port,
            self.local_port,
        )
    }

    fn idle(&self, selective: bool) -> u64 {
        if self.lifetime.short() {
            CLOSING_IDLE
        } else if self.protocol == 6 {
            if selective { TCP_IDLE } else { 30_000 }
        } else if selective {
            UDP_IDLE
        } else {
            15_000
        }
    }
}

pub(super) struct Flows {
    spec: Spec,
    v6: ipv6::Flows6,
    flows: Vec<Flow>,
    reverse: HashMap<ReverseKey, usize>,
    next_expiry: u64,
    next_prune: u64,
    stats: [u32; 8],
    extra: [u32; 5],
    delivery: Delivery,
    app_datagrams: [u32; 2],
    allowed: Vec<(Ipv4Addr, u64)>,
    negative: HashMap<Tuple, u64>,
    direct_flows: DirectPins,
    published: SlotMask,
    associations: Vec<(u64, SlotMask)>,
    mappings: Vec<(u16, Ipv4Addr, u64, u64)>,
    scope: Scope,
    // Independent (expiry, name) leases. One proof cannot release another name.
    direct: HashMap<Ipv4Addr, Vec<(u64, u64)>>,
    direct_overflow: u64,
    probe: [Option<(Ipv4Addr, u16, u64)>; 4],
    probes: u32,
}

impl Flows {
    pub(super) fn new(spec: Spec) -> Self {
        Self {
            spec,
            v6: ipv6::Flows6::default(),
            next_prune: 0,
            flows: Vec::new(),
            reverse: HashMap::new(),
            next_expiry: u64::MAX,
            stats: [0; 8],
            extra: [0; 5],
            delivery: Delivery::default(),
            app_datagrams: [0; 2],
            allowed: Vec::new(),
            negative: HashMap::new(),
            direct_flows: DirectPins::default(),
            scope: Scope::default(),
            published: SlotMask::default(),
            associations: Vec::new(),
            mappings: Vec::new(),
            direct: HashMap::new(),
            direct_overflow: 0,
            probe: [None; 4],
            probes: 0,
        }
    }

    fn expire(&mut self, now: u64) {
        if now < self.next_expiry {
            return;
        }
        let mut next = u64::MAX;
        self.flows.retain_mut(|f| {
            let idle = f.idle(self.spec.selective);
            if now.saturating_sub(f.seen) >= idle {
                // An idle TCP connection can outlast the direct recheck interval.
                if self.spec.automatic
                    && !f.lifetime.short()
                    && f.protocol == 6
                    && (!f.slots.is_empty() || f.app != 0)
                    && owner::identify(Tuple {
                        local: (f.local, f.local_port).into(),
                        remote: (f.remote, f.remote_port).into(),
                        protocol: f.protocol,
                    }) == Some(f.owner)
                {
                    f.seen = now;
                } else {
                    return false;
                }
            }
            next = next.min(f.seen.saturating_add(idle));
            true
        });
        self.next_expiry = next;
        self.reverse.clear();
        for (index, flow) in self.flows.iter().enumerate() {
            self.reverse.insert(flow.key(), index);
            if flow.translation.is_some() { self.reverse.insert(flow.wire(), index); }
        }
    }

    fn remove(&mut self, index: usize) {
        let removed = self.flows.swap_remove(index);
        self.reverse.remove(&removed.key());
        if removed.translation.is_some() { self.reverse.remove(&removed.wire()); }
        if let Some(moved) = self.flows.get(index) {
            self.reverse.insert(moved.key(), index);
            if moved.translation.is_some() { self.reverse.insert(moved.wire(), index); }
        }
    }

    pub(in crate::automatic) fn probe(
        &mut self,
        index: u8,
        endpoint: Option<(Ipv4Addr, u16)>,
        now: u64,
    ) {
        let Some(slot) = self.probe.get_mut(usize::from(index)) else {
            return;
        };
        if endpoint.is_some() {
            self.v6.clear_probe(index);
            self.probes &= !(1u32 << index);
            // A flow from an earlier use of this index must never prove the new probe.
            for flow in &mut self.flows {
                if flow.probe == Some(index) {
                    flow.probe = None;
                }
            }
        }
        *slot = endpoint
            .filter(|(ip, port)| *port != 0 && crate::client_hello::public((*ip).into()))
            .map(|(ip, port)| (ip, port, now.saturating_add(10_000)));
        self.negative.clear();
    }

    pub(in crate::automatic) fn probe6(&mut self, index: u8, endpoint: Option<(std::net::Ipv6Addr, u16)>, now: u64) {
        if endpoint.is_some() && usize::from(index) < self.probe.len() {
            self.probe[usize::from(index)] = None;
            self.probes &= !(1u32 << index);
            for flow in &mut self.flows { if flow.probe == Some(index) { flow.probe = None; } }
        }
        self.v6.probe(index, endpoint, now);
    }


    pub(in crate::automatic) fn direct6(&mut self, ip: std::net::Ipv6Addr, ttl: u32, tag: u64, now: u64) {
        self.v6.direct(ip, ttl, tag, now);
    }

    pub(in crate::automatic) fn probe_count(&self) -> u32 {
        self.probes | self.v6.bits()
    }

    pub(in crate::automatic) fn publish(&mut self, slot: u16, app: u64) {
        self.published.insert(usize::from(slot));
        if app != 0 {
            if let Some((_, bits)) = self.associations.iter_mut().find(|(id, _)| *id == app) {
                bits.insert(usize::from(slot));
            } else if self.associations.len() < SLOTS {
                let mut bits = SlotMask::default();
                bits.insert(usize::from(slot));
                self.associations.push((app, bits));
            }
        }
        self.negative.clear();
    }

    pub(super) fn answer(&mut self, slot: u16, ip: IpAddr, until: u64, tag: u64, source: u8, now: u64) -> Option<IpAddr> {
        if !self.published.contains(usize::from(slot)) || (ip.is_ipv6() && self.spec.tunnel6.is_none()) {
            return None;
        }
        self.scope.install(slot, ip, until, tag, source, now, scoped::available)
    }

    pub(super) fn flow_event(&mut self, now: u64) -> Option<crate::automatic::bridge::FlowEvent> {
        self.scope.poll(now)
    }

    pub(super) fn ready(&mut self, now: u64) -> Option<scoped::Held> {
        self.scope.take_ready(now)
    }

    pub(super) fn resume(&mut self, now: u64, trial: Trial, held: &scoped::Held,
                         out: &mut [u8; crate::automatic::bridge::MAX_MTU]) -> Decision {
        self.outbound_checked(now, trial, held.iface, &held.packet, out, |tuple|
            (tuple == held.tuple).then(|| owner::identify(tuple)).flatten().filter(|id| *id == held.owner),
            owner::application)
    }

    pub(super) fn direct_reply(&mut self, now: u64, packet: &[u8]) {
        if let Some(p) = parse(packet) && p.source_port == 443
            && (p.protocol == 17 || p.flags & 4 != 0 || packet.len() > p.header + p.tcp_header) {
            let tuple = Tuple { local: (p.dst, p.destination_port).into(),
                remote: (p.src, p.source_port).into(), protocol: p.protocol };
            self.scope.direct_packet(now, tuple, true, p.flags & 4 != 0);
        }
    }

    pub(super) fn mapped_slot(&self, packet: &[u8]) -> Option<u16> {
        if packet.first()? >> 4 != 4 || packet.get(16) != Some(&198) { return None; }
        let ip = Ipv4Addr::from(<[u8; 4]>::try_from(packet.get(16..20)?).ok()?);
        self.scope.slot(ip.into())
    }

    pub(super) fn synthetic(&self, packet: &[u8]) -> bool {
        match packet.first().map(|b| b >> 4) {
            Some(4) if packet.len() >= 20 && packet[16] == 198 =>
                self.scope.contains(Ipv4Addr::from(<[u8; 4]>::try_from(&packet[16..20]).unwrap()).into()),
            Some(6) if packet.len() >= 40 && packet[24..28] == [32, 1, 0, 2] =>
                self.scope.contains(std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).unwrap()).into()),
            _ => false,
        }
    }

    fn authorizes(&self, slot: u16, ip: Ipv4Addr, app: u64, now: u64) -> bool {
        self.published.contains(usize::from(slot)) && !self.ambiguous(ip, now)
            && self.app_slots(app).is_some_and(|bits| bits.contains(usize::from(slot)))
    }

    pub(in crate::automatic) fn map(
        &mut self,
        slot: u16,
        ip: Ipv4Addr,
        ttl: u32,
        tag: u64,
        now: u64,
    ) -> io::Result<bool> {
        if !self.published.contains(usize::from(slot)) || !crate::client_hello::public(ip.into()) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        // A proof can release only the matching direct observation. Unknown
        // aliases and explicit direct preferences always veto the address.
        if ttl == 0 || tag == 0 || now < self.direct_overflow {
            return Ok(false);
        }
        if let Some(leases) = self.direct.get_mut(&ip) {
            leases.retain(|&(expiry, owner)| expiry > now && owner != tag);
            if !leases.is_empty() {
                return Ok(false);
            }
            self.direct.remove(&ip);
        }
        self.mappings.retain(|entry| entry.2 > now);
        let until = now.saturating_add(u64::from(ttl.min(60)) * 1000);
        // A passive Map has no scoped client answer. Another tenant vetoes
        // this public address even when both names have verified TLS.
        if let Some(expiry) = self.mappings.iter()
            .filter(|entry| entry.1 == ip && entry.3 != tag).map(|entry| entry.2).max() {
            let seconds = (expiry - now).div_ceil(1000) as u32;
            self.direct(ip, ttl.max(seconds), 0, now);
            return Ok(false);
        }
        if let Some(entry) = self
            .mappings
            .iter_mut()
            .find(|entry| entry.0 == slot && entry.1 == ip)
        {
            entry.2 = entry.2.max(until);
            entry.3 = tag;
        } else {
            if self.mappings.len() >= ALLOW_CAPACITY {
                return Ok(false);
            }
            self.mappings.push((slot, ip, until, tag));
        }
        self.negative
            .retain(|tuple, _| tuple.remote.ip() != IpAddr::V4(ip));
        Ok(true)
    }

    pub(in crate::automatic) fn direct(&mut self, ip: Ipv4Addr, ttl: u32, tag: u64, now: u64) {
        let until = now.saturating_add(u64::from(ttl.min(86_400)) * 1000);
        // A later direct DNS answer for the same verified name must not
        // undo its tunnel mapping. A different name still protects shared IPs.
        if tag != 0 && self.mappings.iter().any(|entry| {
            entry.1 == ip && entry.2 > now && entry.3 == tag
        }) {
            return;
        }
        if self.direct.len() >= ALLOW_CAPACITY && !self.direct.contains_key(&ip) {
            self.direct.retain(|_, leases| leases.iter().any(|&(expiry, _)| expiry > now));
            if self.direct.len() >= ALLOW_CAPACITY {
                // Losing a direct observation must not grant an ambiguous address.
                self.direct_overflow = self.direct_overflow.max(until);
                return;
            }
        }
        let leases = self.direct.entry(ip).or_default();
        leases.retain(|&(expiry, _)| expiry > now);
        if let Some(lease) = leases.iter_mut().find(|entry| entry.1 == tag) {
            lease.0 = lease.0.max(until);
        } else if leases.len() < 16 {
            leases.push((until, tag));
        } else {
            // Fall back to a non-releasable veto on excessive alias fan-out.
            let latest = leases.iter().fold(until, |max, x| max.max(x.0));
            leases.clear();
            leases.push((latest, 0));
        }
    }

    fn ambiguous(&self, ip: Ipv4Addr, now: u64) -> bool {
        now < self.direct_overflow || self.direct.get(&ip)
            .is_some_and(|leases| leases.iter().any(|&(expiry, _)| expiry > now))
    }

    fn reject_temporarily(&mut self, tuple: Tuple, until: u64, now: u64) {
        if self.negative.len() >= NEGATIVE_CAPACITY {
            self.negative.retain(|_, expiry| *expiry > now);
            if self.negative.len() >= NEGATIVE_CAPACITY
                && let Some(key) = self.negative.keys().next().copied()
            {
                self.negative.remove(&key);
            }
        }
        self.negative.insert(tuple, until);
    }

    fn app_slots(&self, app: u64) -> Option<&SlotMask> {
        self.associations.iter().find(|(id, _)| app != 0 && *id == app).map(|(_, bits)| bits)
    }

    pub(in crate::automatic) fn active(&mut self, now: u64) -> SlotMask {
        self.expire(now);
        if now >= self.next_prune {
            owner::prune_apps(&mut self.associations);
            self.next_prune = now.saturating_add(2_000);
        }
        let mut mask = SlotMask::default();
        self.scope.active(now, &mut mask);
        self.v6.active(now, &mut mask, &self.associations);
        for flow in &self.flows {
            if flow.lifetime.retired() {
                continue;
            }
            for &slot in &flow.slots { mask.insert(usize::from(slot)); }
            if let Some(dependencies) = self.app_slots(flow.app)
                && dependencies.count_ones() >= 2
            {
                mask.union(dependencies);
            }
        }
        mask
    }

    pub(in crate::automatic) fn retire(&mut self, slot: u16, now: u64) -> bool {
        if usize::from(slot) >= SLOTS || self.active(now).contains(usize::from(slot)) {
            return false;
        }
        self.scope.forget(Some(slot));
        self.published.remove(usize::from(slot));
        self.associations.retain_mut(|(_, mask)| {
            mask.remove(usize::from(slot));
            mask.count_ones() != 0
        });
        self.revoke_mappings(Some(slot), now, false);
        self.negative.clear();
        true
    }

    fn revoke_mappings(&mut self, slot: Option<u16>, now: u64, excluded: bool) {
        for i in (0..self.mappings.len()).rev() {
            let (id, ip, expiry, tag) = self.mappings[i];
            if slot.is_none_or(|slot| slot == id) {
                self.mappings.swap_remove(i);
                if excluded && expiry > now {
                    self.direct(ip, (expiry - now).div_ceil(1000) as u32, tag, now);
                }
            }
        }
    }

    pub(in crate::automatic) fn forget(&mut self, slot: Option<u16>, now: u64) {
        self.v6.forget(slot);
        self.scope.forget(slot);
        if let Some(slot) = slot { self.published.remove(usize::from(slot)); }
        else { self.published = SlotMask::default(); }
        self.revoke_mappings(slot, now, true);
        self.associations.retain_mut(|(_, bits)| {
            if let Some(slot) = slot { bits.remove(usize::from(slot)); }
            else { *bits = SlotMask::default(); }
            bits.count_ones() != 0
        });
        self.negative.clear();
        if let Some(slot) = slot {
            for i in (0..self.flows.len()).rev() {
                let slots = &mut self.flows[i].slots;
                if slots.contains(&slot) {
                    slots.retain(|&s| s != slot);
                    if slots.is_empty() { self.remove(i); }
                }
            }
        } else {
            self.probe.fill(None);
            self.probes = 0;
            self.flows.clear();
            self.reverse.clear();
            self.direct.clear();
            self.direct_overflow = 0;
            // Direct sockets survive a policy reset; keep their path pinned.
            self.next_expiry = u64::MAX;
        }
    }

    pub(in crate::automatic) fn forget_apps(&mut self, ids: &[u64]) {
        self.forget_apps_if(ids, |_| false);
    }

    fn forget_apps_if(&mut self, ids: &[u64], mut excluded: impl FnMut(Owner) -> bool) {
        self.v6.forget_apps(ids, &mut excluded);
        self.associations.retain(|(id, _)| !ids.contains(id));
        for index in (0..self.flows.len()).rev() {
            let flow = &self.flows[index];
            if ids.contains(&flow.app)
                || (flow.app == 0 && !flow.slots.is_empty() && excluded(flow.owner))
            {
                self.remove(index);
            }
        }
        self.negative.clear();
    }

    pub(in crate::automatic) fn forget_global_exception(&mut self, ids: &[u64]) {
        self.forget_global_checked(ids, owner::application);
    }

    fn forget_global_checked(&mut self, ids: &[u64], application: impl Fn(Owner) -> Option<u64>) {
        // Site-only browsers have no member ID. Check each owner once per policy update.
        let mut owners = HashMap::new();
        let mut excluded = |who| *owners.entry(who).or_insert_with(|| application(who).is_none());
        self.scope.forget_owners(&mut excluded);
        self.forget_apps_if(ids, excluded);
    }

    pub(in crate::automatic) fn forget_hash(&mut self, hash: [u8; 32], ids: &[u64]) {
        self.forget_apps(ids);
        self.v6.forget_hash(hash);
        for index in (0..self.flows.len()).rev() {
            if owner::observation_identity(self.flows[index].owner, hash) == Some(true) {
                self.remove(index);
            }
        }
        self.negative.clear();
    }

    pub(in crate::automatic) fn repair(&mut self, slot: Option<u16>, now: u64) {
        for index in (0..self.flows.len()).rev() {
            let flow = &self.flows[index];
            if slot.is_some_and(|slot| !flow.slots.contains(&slot)) {
                continue;
            }
            let tuple = Tuple {
                local: (flow.local, flow.local_port).into(),
                remote: (flow.remote, flow.remote_port).into(),
                protocol: flow.protocol,
            };
            if now.saturating_sub(flow.seen) >= flow.idle(self.spec.selective)
                && (flow.lifetime.short() || owner::identify(tuple) != Some(flow.owner))
            {
                self.remove(index);
            }
        }
        self.next_expiry = 0;
        self.negative.clear();
    }

    pub(in crate::automatic) fn policy_changed(&mut self) {
        self.negative.clear();
    }

    pub(in crate::automatic) fn promoted(&self) -> u32 {
        self.associations
            .iter()
            .filter(|(_, bits)| bits.count_ones() >= 2)
            .count() as u32
    }

    pub(super) fn stats(&self) -> [u32; 8] {
        self.stats
    }

    pub(super) fn extra(&self) -> [u32; 5] {
        self.extra
    }

    pub(super) fn delivery_counts(&self) -> [u32; crate::automatic::bridge::DELIVERY_LEN] {
        let d = &self.delivery;
        [
            d.vacant[0],
            d.vacant[1],
            d.unknown[0],
            d.unknown[1],
            d.replaced[0],
            d.replaced[1],
            d.no_tcp,
            d.no_udp,
            d.invalid,
            d.quic_veto,
            d.resumed,
        ]
    }

    pub(super) fn app_datagrams(&self) -> [u32; 2] {
        self.app_datagrams
    }

    pub(super) fn allow(&mut self, ip: Ipv4Addr, ttl: u32, now: u64) -> io::Result<()> {
        if !crate::client_hello::public(ip.into()) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.allowed.retain(|entry| entry.1 > now);
        let until = now.saturating_add(u64::from(ttl.min(60)) * 1000);
        if let Some(entry) = self.allowed.iter_mut().find(|entry| entry.0 == ip) {
            entry.1 = entry.1.max(until);
            return Ok(());
        }
        self.negative
            .retain(|tuple, _| tuple.remote.ip() != IpAddr::V4(ip));
        if ttl == 0 {
            return Ok(());
        }
        if self.allowed.len() >= ALLOW_CAPACITY {
            return Err(io::ErrorKind::OutOfMemory.into());
        }
        self.allowed.push((ip, until));
        Ok(())
    }

    pub(super) fn outbound(
        &mut self,
        now: u64,
        trial: Trial,
        iface: (u32, u32),
        packet: &[u8],
        out: &mut [u8; crate::automatic::bridge::MAX_MTU],
    ) -> Decision {
        self.outbound_checked(now, trial, iface, packet, out, owner::identify, owner::application)
    }

    fn outbound_checked(
        &mut self, now: u64, trial: Trial, iface: (u32, u32), packet: &[u8],
        out: &mut [u8; crate::automatic::bridge::MAX_MTU],
        identify: impl Fn(Tuple) -> Option<Owner>, application: impl Fn(Owner) -> Option<u64>,
    ) -> Decision {
        let synthetic = self.spec.automatic && self.synthetic(packet);
        if packet.first().is_some_and(|b| b >> 4 == 6) {
            let mut v6 = std::mem::take(&mut self.v6);
            let result = v6.outbound(self, now, trial, iface, packet, out, synthetic, identify, application);
            self.v6 = v6;
            if synthetic && matches!(result, Decision::Pass) { return Decision::Drop; }
            if matches!(result, Decision::Forward(_)) {
                let counter = if packet.get(6) == Some(&6) { 1 } else { 3 };
                self.stats[counter] = self.stats[counter].saturating_add(1);
            } else if matches!(result, Decision::Drop) && packet.len() > usize::from(self.spec.mtu) {
                self.stats[7] = self.stats[7].saturating_add(1);
            }
            return result;
        }
        let parsed = parse(packet);
        let tuple = parsed.map(|p| Tuple {
            local: (p.src, p.source_port).into(),
            remote: (p.dst, p.destination_port).into(),
            protocol: p.protocol,
        });
        let probe = if self.spec.automatic && !synthetic && let (Some(p), Some(tuple)) = (parsed, tuple)
            && p.protocol == 6 && p.flags & 0x17 == 2 && p.destination_port == 443
            && p.source_port != self.spec.outer
        {
            controller_probe(&self.probe, p.dst, tuple, now, trial, &identify)
        } else { None };
        if !synthetic && probe.is_none() && let Some(tuple) = tuple
            && self.direct_flows.refresh(tuple, now)
        {
            if let Some(p) = parsed && p.destination_port == 443
                && (p.protocol == 17 || packet.len() > p.header + p.tcp_header) {
                self.scope.direct_packet(now, tuple, false, false);
            }
            return Decision::Pass;
        }
        let decision = self.outbound_inner(now, trial, iface, packet, out, parsed, synthetic, probe, identify, application);
        if synthetic && matches!(decision, Decision::Pass) { return Decision::Drop; }
        if let Some(tuple) = tuple {
            if matches!(decision, Decision::Pass) {
                self.direct_flows.insert(tuple, now);
            } else if probe.is_some() && matches!(decision, Decision::Forward(_)) {
                // A verified fresh SYN can reuse a port from a closed direct socket.
                self.direct_flows.entries.remove(&tuple);
            }
        }
        decision
    }
    fn outbound_inner(
        &mut self,
        now: u64,
        trial: Trial,
        iface: (u32, u32),
        packet: &[u8],
        out: &mut [u8; crate::automatic::bridge::MAX_MTU],
        parsed: Option<Parsed>, synthetic: bool, control: Option<(u8, Owner)>,
        identify: impl Fn(Tuple) -> Option<Owner>, application: impl Fn(Owner) -> Option<u64>,
    ) -> Decision {
        self.expire(now);
        // Classify enough of a malformed packet to avoid passing an identifiable
        // authorized flow direct; unrelated packets must remain untouched.
        let Some(p) = parsed else {
            if synthetic { return Decision::Drop; }
            if packet.len() >= 20 && packet[0] >> 4 == 4 {
                let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
                let h = usize::from(packet[0] & 15) * 4;
                if h >= 20 && packet.len() >= h + 4 {
                    let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
                    let sport = u16::from_be_bytes([packet[h], packet[h + 1]]);
                    let dport = u16::from_be_bytes([packet[h + 2], packet[h + 3]]);
                    let tuple = Tuple {
                        local: SocketAddr::new(IpAddr::V4(src), sport),
                        remote: SocketAddr::new(IpAddr::V4(dst), dport),
                        protocol: packet[9],
                    };
                    let dns = packet[9] == 17
                        && dst == DNS
                        && dport == 53
                        && sport == self.spec.dns
                        && sport != self.spec.outer;
                    if dns
                        || self.flows.iter().any(|f| {
                            f.local == src
                                && f.remote == dst
                                && f.local_port == sport
                                && f.remote_port == dport
                                && f.protocol == packet[9]
                                && f.iface == iface
                        })
                    {
                        return Decision::Drop;
                    }
                    let eligible = (!self.spec.selective
                        && packet[9] == 6
                        && dport == 443
                        && self.spec.targets.contains(&dst))
                        || (self.spec.selective
                            && crate::client_hello::public(dst.into())
                            && (packet[9] == 6 || packet[9] == 17));
                    if eligible
                        && owner::identify(tuple).is_some_and(|o| {
                            if self.spec.automatic {
                                if (o.0, o.1) == (trial.pid, trial.controller_start) {
                                    packet[9] == 6
                                        && dport == 443
                                        && sport != self.spec.outer
                                        && self.probe.iter().flatten().any(|&(ip, port, until)| {
                                            ip == dst && port == sport && now < until
                                        })
                                } else {
                                    if self.ambiguous(dst, now) {
                                        return false;
                                    }
                                    let mapped = dport == 443 && self.mappings.iter().any(|&(slot, ip, until, _)| {
                                        ip == dst && until > now && self.published.contains(usize::from(slot))
                                    });
                                    (mapped && !owner::exceptions_enabled()) ||
                                        owner::application(o).is_some_and(|app| {
                                            mapped || owner::manual_selected(app)
                                                || self.app_slots(app).is_some_and(|slots| slots.count_ones() >= 2)
                                        })
                                }
                            } else {
                                (self.spec.selective
                                    && (owner::discord(o)
                                        || (dport == 443
                                            && self
                                                .allowed
                                                .iter()
                                                .any(|&(ip, until)| ip == dst && until > now))))
                                    || (!self.spec.selective
                                        && packet[9] == 6
                                        && trial.probe == Some((o.0, o.1)))
                            }
                        })
                    {
                        return Decision::Drop;
                    }
                }
            }
            return Decision::Pass;
        };
        let dns = p.protocol == 17
            && p.dst == DNS
            && p.destination_port == 53
            && p.source_port == self.spec.dns
            && p.source_port != self.spec.outer;
        let eligible = dns
            || if self.spec.selective {
                (p.protocol != 17 || p.source_port != self.spec.outer)
                    && (synthetic || crate::client_hello::public(p.dst.into()))
            } else {
                p.protocol == 6 && p.destination_port == 443 && self.spec.targets.contains(&p.dst)
            };
        if !eligible {
            return Decision::Pass;
        }
        let tuple = Tuple {
            local: SocketAddr::new(IpAddr::V4(p.src), p.source_port),
            remote: SocketAddr::new(IpAddr::V4(p.dst), p.destination_port),
            protocol: p.protocol,
        };
        let key = (p.protocol, p.dst, p.destination_port, p.source_port);
        let matching = self
            .reverse
            .get(&key)
            .copied()
            .filter(|&i| self.flows[i].local == p.src && self.flows[i].iface == iface && self.flows[i].remote == p.dst);
        if matching.is_none() && !synthetic && !dns && control.is_none() && now < self.direct_flows.overflow {
            return Decision::Pass;
        }
        // Admit TCP only on a verified SYN. TCP/IP can remove the owner row
        // before emitting the final ACK/RST. Keep that traffic on the original
        // path; a new SYN must prove ownership again, even on a reused tuple.
        // UDP has no SYN, so verify the test socket on every datagram.
        let opening = p.protocol == 6 && p.flags & 0x17 == 0x02;
        let initial = self.spec.automatic && p.protocol == 17 && p.destination_port == 443
            && quic_initial(&packet[p.header + 8..]);
        let syn_seq = if opening {
            u32::from_be_bytes(packet[p.header + 4..p.header + 8].try_into().unwrap())
        } else {
            0
        };
        let opener = if synthetic && initial {
            let Some(ids) = self.scope.initial(&packet[p.header + 8..]) else { return Decision::Drop };
            Some(ids)
        } else { opening.then_some(Opener::Syn(syn_seq)) };
        let mut app_wide = false;
        let mut slots = Vec::new();
        let mut app = 0u64;
        let mut probe = None;
        let mut translation = None;
        let (existing, who) = if p.protocol == 6 && !opening {
            let Some(i) = matching else {
                return if synthetic { Decision::Drop } else { Decision::Pass };
            };
            (Some(i), self.flows[i].owner)
        } else {
            if self.spec.selective
                && !dns && control.is_none()
                && matching.is_none()
                && self.negative.get(&tuple).is_some_and(|until| *until > now)
            {
                return Decision::Pass;
            }
            let who = control.map(|(_, owner)| owner).or_else(|| identify(tuple));
            let matching = if synthetic && let Some(opener) = opener && let Some(i) = matching
                && let Some(id) = who && (id != self.flows[i].owner
                    || !self.flows[i].translation.as_ref().is_some_and(|t| t.matches(opener))
                    || (opening && self.flows[i].lifetime != Lifetime::Open)) {
                // A verified new socket is a new admission, not a retry of the
                // old grant. Its first packet must pass the lease check now.
                self.remove(i);
                None
            } else { matching };
            if let Some(i) = matching {
                let flow = &mut self.flows[i];
                if p.protocol == 17 {
                    if !flow.lifetime.udp(
                        flow.owner,
                        || UdpBinding::observed(tuple, who),
                        false,
                        now,
                        &mut flow.seen,
                        &mut self.delivery,
                    ) {
                        if flow.lifetime.retired() {
                            self.next_expiry =
                                self.next_expiry.min(flow.seen.saturating_add(CLOSING_IDLE));
                        }
                        return Decision::Drop;
                    }
                } else if who != Some(flow.owner)
                    || flow.syn_seq != syn_seq
                    || flow.lifetime != Lifetime::Open
                {
                    self.remove(i);
                    return Decision::Drop;
                }
            }
            let same = matching;
            if synthetic && same.is_none() {
                let Some(opener) = opener else { return Decision::Drop };
                if p.destination_port != 443
                    || packet.len() > usize::from(self.spec.mtu) || self.flows.len() >= CAPACITY
                    || self.reverse.contains_key(&key) { return Decision::Drop; }
                let accepted = who.filter(|o| (o.0, o.1) != (trial.pid, trial.controller_start))
                    .and_then(|o| application(o).map(|id| { app = id; o }));
                match self.scope.admit(now, iface, tuple, packet, opener, accepted,
                    |ip| if let IpAddr::V4(ip) = ip { Some(ip) } else { None },
                    |ip, port| self.reverse.contains_key(&(p.protocol, ip, p.destination_port, port))) {
                    Ok((slot, path)) => { slots.push(slot); translation = Some(path); }
                    Err(result) => return result,
                }
            }
            let Some(who) = who else {
                if dns {
                    return Decision::Drop;
                }
                if self.spec.selective {
                    self.reject_temporarily(tuple, now.saturating_add(250), now);
                }
                return Decision::Pass;
            };
            let controller = (who.0, who.1) == (trial.pid, trial.controller_start);
            app_wide = self.spec.selective
                && !self.spec.automatic
                && !dns
                && same.is_none()
                && owner::discord(who);
            let permitted = if dns {
                controller
            } else if self.spec.automatic {
                if controller {
                    probe = control.map(|(index, _)| index);
                    same.is_some_and(|i| self.flows[i].probe.is_some()) || probe.is_some()
                } else if same.is_some() || translation.is_some() {
                    true
                } else if self.ambiguous(p.dst, now) {
                    false
                } else {
                    let identity = application(who);
                    let Some(identity) = identity else {
                        self.reject_temporarily(tuple, now.saturating_add(1000), now);
                        return Decision::Pass;
                    };
                    app = identity;
                    if p.destination_port == 443 && (opening || initial) {
                        for &(slot, ip, until, _) in &self.mappings {
                            if ip == p.dst && until > now && self.authorizes(slot, ip, app, now)
                            {
                                slots.push(slot);
                            }
                        }
                    }
                    app_wide = owner::manual_selected(app)
                        || (p.destination_port != 443 && self.app_slots(app).is_some_and(|dependencies| dependencies.count_ones() >= 2));
                    !slots.is_empty() || app_wide
                }
            } else if self.spec.selective {
                same.is_some()
                    || app_wide
                    || (p.destination_port == 443
                        && self
                            .allowed
                            .iter()
                            .any(|&(ip, until)| ip == p.dst && until > now))
            } else if opening {
                same.is_some()
                    || (trial.probe == Some((who.0, who.1)) && trial.endpoint == Some(p.dst))
            } else {
                false
            };
            if !permitted {
                if self.spec.automatic && !controller && (opening || initial) && p.destination_port == 443 {
                    self.scope.direct_open(now, tuple, who);
                }
                if dns || matching.is_some() {
                    return Decision::Drop;
                }
                if self.spec.selective {
                    self.reject_temporarily(tuple, now.saturating_add(1000), now);
                }
                return Decision::Pass;
            }
            (same, who)
        };
        if packet.len() > usize::from(self.spec.mtu) {
            self.stats[7] = self.stats[7].saturating_add(1);
            let counter = if p.protocol == 6 { 1 } else { 2 };
            self.extra[counter] = self.extra[counter].saturating_add(1);
            return Decision::Drop;
        }
        let index = if let Some(i) = existing {
            i
        } else {
            // A reverse key cannot distinguish two LAN addresses or interfaces.
            // Never replace a live mapping with an ambiguous new connection.
            if self.flows.len() == CAPACITY || self.reverse.contains_key(&key) {
                return Decision::Drop;
            }
            if app_wide {
                let counter = if p.protocol == 6 { 3 } else { 4 };
                self.extra[counter] = self.extra[counter].saturating_add(1);
            }
            self.flows.push(Flow {
                local: p.src,
                remote: p.dst,
                local_port: p.source_port,
                remote_port: p.destination_port,
                protocol: p.protocol,
                owner: who,
                iface,
                seen: now,
                syn_seq,
                lifetime: Lifetime::Open,
                app_udp: app_wide && p.protocol == 17,
                slots,
                app,
                probe,
                quic_start: now,
                quic_initials: 0,
                quic_answered: false,
                quic_veto_until: 0,
                translation,
            });
            let index = self.flows.len() - 1;
            self.reverse.insert(key, index);
            if synthetic { self.reverse.insert(self.flows[index].wire(), index); }
            self.next_expiry = self
                .next_expiry
                .min(now.saturating_add(self.flows[index].idle(self.spec.selective)));
            self.stats[0] = self.stats[0].saturating_add(1);
            self.extra[0] = self.extra[0].max(self.flows.len() as u32);
            index
        };
        // A veto belongs to this owner-checked flow, not to the next socket
        // reusing its tuple. Only a failed path needs the mapping scan.
        let f = &self.flows[index];
        if f.quic_veto_until > now && !f.quic_answered && let [slot] = f.slots.as_slice()
            && !self.ambiguous(p.dst, now)
        {
            let mut mappings = self.mappings.iter().filter(|entry|
                entry.1 == p.dst && entry.2 > now && self.published.contains(usize::from(entry.0)));
            if mappings.next().is_some_and(|entry| entry.0 == *slot)
                && mappings.all(|entry| entry.0 == *slot)
            {
                self.delivery.quic_veto = self.delivery.quic_veto.saturating_add(1);
                return Decision::Drop;
            }
        }
        if initial {
            let f = &mut self.flows[index];
            if !f.quic_answered {
                if f.quic_initials == 0 { f.quic_start = now; }
                f.quic_initials = f.quic_initials.saturating_add(1);
                if f.quic_initials >= 2 && now.saturating_sub(f.quic_start) >= 5_000
                    && f.slots.len() == 1 && !self.ambiguous(p.dst, now)
                {
                    let slot = self.flows[index].slots[0];
                    let mut maps = self.mappings.iter().filter(|entry| entry.1 == p.dst && entry.2 > now);
                    if let Some(first) = maps.next()
                        && first.0 == slot && maps.all(|entry| entry.0 == slot)
                    {
                        self.flows[index].quic_veto_until = first.2;
                        self.delivery.quic_veto = self.delivery.quic_veto.saturating_add(1);
                        return Decision::Drop;
                    }
                }
            }
        }
        self.flows[index].seen = now;
        self.flows[index].lifetime.tcp(p.flags, false);
        self.next_expiry = self
            .next_expiry
            .min(now.saturating_add(self.flows[index].idle(self.spec.selective)));
        out[..packet.len()].copy_from_slice(packet);
        out[12..16].copy_from_slice(&self.spec.tunnel.octets());
        if let Some(t) = &mut self.flows[index].translation {
            out[16..20].copy_from_slice(&t.peer.octets());
            out[p.header..p.header + 2].copy_from_slice(&t.port.to_be_bytes());
            if existing.is_some() && !opening && !initial && packet.len() > p.header + p.tcp_header {
                t.reuse(&mut self.scope);
            }
        }
        if clamp_mss(&mut out[..packet.len()], p, self.spec.mtu) {
            self.stats[5] = self.stats[5].saturating_add(1);
        }
        self.app_datagrams[0] =
            self.app_datagrams[0].saturating_add(u32::from(self.flows[index].app_udp));
        let counter = if p.protocol == 6 { 1 } else { 3 };
        self.stats[counter] = self.stats[counter].saturating_add(1);
        Decision::Forward(packet.len())
    }

    pub(super) fn inbound(&mut self, now: u64, packet: &mut [u8]) -> Option<(u32, u32)> {
        self.inbound_checked(now, packet, UdpBinding::current)
    }

    fn inbound_checked(
        &mut self,
        now: u64,
        packet: &mut [u8],
        binding: impl FnOnce(Tuple) -> UdpBinding,
    ) -> Option<(u32, u32)> {
        if packet.first().is_some_and(|b| b >> 4 == 6) {
            let mut v6 = std::mem::take(&mut self.v6);
            let result = v6.inbound(self, now, packet, binding);
            self.v6 = v6;
            if result.is_some() {
                let counter = if packet.get(6) == Some(&6) { 2 } else { 4 };
                self.stats[counter] = self.stats[counter].saturating_add(1);
            }
            return result;
        }
        self.expire(now);
        let Some(p) = parse(packet).filter(|p| {
            p.dst == self.spec.tunnel && packet.len() <= usize::from(self.spec.mtu)
        }) else {
            self.delivery.invalid = self.delivery.invalid.saturating_add(1);
            return None;
        };
        let key = (p.protocol, p.src, p.source_port, p.destination_port);
        let Some(&index) = self.reverse.get(&key) else {
            self.delivery.no_match(p.protocol);
            return None;
        };
        let f = &mut self.flows[index];
        if key != f.wire() { return None; }
        if p.protocol == 17 {
            // The receiver may close or change owner without another outbound packet.
            let tuple = Tuple {
                local: (f.local, f.local_port).into(),
                remote: (f.remote, f.remote_port).into(),
                protocol: 17,
            };
            if !f.lifetime.udp(
                f.owner,
                || binding(tuple),
                true,
                now,
                &mut f.seen,
                &mut self.delivery,
            ) {
                if f.lifetime.retired() {
                    self.next_expiry = self.next_expiry.min(f.seen.saturating_add(CLOSING_IDLE));
                }
                return None;
            }
            f.quic_answered = true;
        } else {
            f.lifetime.tcp(p.flags, true);
        }
        f.seen = now;
        self.next_expiry = self
            .next_expiry
            .min(now.saturating_add(f.idle(self.spec.selective)));
        if let Some(index) = f.probe
            && self.probe[usize::from(index)].is_some_and(|(ip, port, until)| {
                ip == f.remote && port == f.local_port && now < until
            })
            && packet.len() > p.header + p.tcp_header
        {
            self.probes |= 1u32 << index;
        }
        packet[16..20].copy_from_slice(&f.local.octets());
        if let Some(t) = &mut f.translation {
            packet[12..16].copy_from_slice(&f.remote.octets());
            packet[p.header + 2..p.header + 4].copy_from_slice(&f.local_port.to_be_bytes());
            if p.protocol == 17 || p.flags & 4 != 0 || packet.len() > p.header + p.tcp_header {
                t.response(&mut self.scope, p.flags & 4 != 0, &packet[p.header..]);
            }
        }
        if clamp_mss(packet, p, self.spec.mtu) {
            self.stats[6] = self.stats[6].saturating_add(1);
        }
        self.app_datagrams[1] = self.app_datagrams[1].saturating_add(u32::from(f.app_udp));
        let counter = if p.protocol == 6 { 2 } else { 4 };
        self.stats[counter] = self.stats[counter].saturating_add(1);
        Some(f.iface)
    }
}
