// SPDX-License-Identifier: AGPL-3.0-only
//! Per-trial IPv4 flow authorization and address translation.
pub(super) mod media;
pub(super) mod observation;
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
    closing: bool,
    verified: u64,
    app_udp: bool,
    slots: Vec<u16>,
    app: u64,
    probe: Option<u8>,
    quic_start: u64,
    quic_initials: u8,
    quic_answered: bool,
}

type ReverseKey = (u8, Ipv4Addr, u16, u16);

impl Flow {
    fn key(&self) -> ReverseKey {
        (
            self.protocol,
            self.remote,
            self.remote_port,
            self.local_port,
        )
    }

    fn idle(&self, selective: bool) -> u64 {
        if self.closing {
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
    flows: Vec<Flow>,
    reverse: HashMap<ReverseKey, usize>,
    next_expiry: u64,
    next_prune: u64,
    stats: [u32; 8],
    extra: [u32; 5],
    app_datagrams: [u32; 2],
    allowed: Vec<(Ipv4Addr, u64)>,
    negative: HashMap<Tuple, u64>,
    published: SlotMask,
    associations: Vec<(u64, SlotMask)>,
    mappings: Vec<(u16, Ipv4Addr, u64, u64)>,
    // Independent (expiry, name) leases. One proof cannot release another name.
    direct: HashMap<Ipv4Addr, Vec<(u64, u64)>>,
    direct_overflow: u64,
    probe: [Option<(Ipv4Addr, u16, u64)>; 4],
    probes: u32,
    quic_failed: Vec<(u16, Tuple, u64)>,
}

impl Flows {
    pub(super) fn new(spec: Spec) -> Self {
        Self {
            spec,
            next_prune: 0,
            flows: Vec::new(),
            reverse: HashMap::new(),
            next_expiry: u64::MAX,
            stats: [0; 8],
            extra: [0; 5],
            app_datagrams: [0; 2],
            allowed: Vec::new(),
            negative: HashMap::new(),
            published: SlotMask::default(),
            associations: Vec::new(),
            mappings: Vec::new(),
            direct: HashMap::new(),
            direct_overflow: 0,
            probe: [None; 4],
            probes: 0,
            quic_failed: Vec::new(),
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
                    && !f.closing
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
        }
    }

    fn remove(&mut self, index: usize) {
        let removed = self.flows.swap_remove(index);
        self.reverse.remove(&removed.key());
        if let Some(moved) = self.flows.get(index) {
            self.reverse.insert(moved.key(), index);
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

    pub(in crate::automatic) fn probe_count(&self) -> u32 {
        self.probes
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
        // A TLS failure can promote the very same name previously answered
        // directly. A different, unclassified or shared name must stay direct.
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
        if let Some(entry) = self
            .mappings
            .iter_mut()
            .find(|entry| entry.0 == slot && entry.1 == ip)
        {
            entry.2 = entry.2.max(until);
            entry.3 = tag;
        } else {
            if self.mappings.len() >= ALLOW_CAPACITY {
                return Err(io::ErrorKind::OutOfMemory.into());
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
        for flow in &self.flows {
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
        self.published.remove(usize::from(slot));
        self.associations.retain_mut(|(_, mask)| {
            mask.remove(usize::from(slot));
            mask.count_ones() != 0
        });
        self.mappings.retain(|entry| entry.0 != slot);
        self.negative.clear();
        true
    }

    pub(in crate::automatic) fn forget(&mut self, slot: Option<u16>, now: u64) {
        if let Some(slot) = slot { self.published.remove(usize::from(slot)); }
        else { self.published = SlotMask::default(); }
        // An exclusion must also outrank other active names on a shared IP.
        for i in (0..self.mappings.len()).rev() {
            let (id, ip, expiry, tag) = self.mappings[i];
            if slot.is_none_or(|slot| slot == id) {
                self.mappings.swap_remove(i);
                if expiry > now {
                    self.direct(ip, (expiry - now).div_ceil(1000) as u32, tag, now);
                }
            }
        }
        self.associations.retain_mut(|(_, bits)| {
            if let Some(slot) = slot { bits.remove(usize::from(slot)); }
            else { *bits = SlotMask::default(); }
            bits.count_ones() != 0
        });
        for flow in &mut self.flows {
            if let Some(slot) = slot { flow.slots.retain(|&s| s != slot); }
            else { flow.slots.clear(); }
            if slot.is_none() {
                flow.app = 0;
                flow.probe = None;
            }
        }
        self.negative.clear();
        if slot.is_none() {
            self.probe.fill(None);
            self.probes = 0;
            self.flows.clear();
            self.reverse.clear();
            self.quic_failed.clear();
            self.direct.clear();
            self.direct_overflow = 0;
            self.next_expiry = u64::MAX;
        }
    }

    pub(in crate::automatic) fn forget_apps(&mut self, ids: &[u64]) {
        self.associations.retain(|(id, _)| !ids.contains(id));
        for index in (0..self.flows.len()).rev() {
            let flow = &self.flows[index];
            if ids.contains(&flow.app) {
                self.remove(index);
            }
        }
        self.negative.clear();
    }

    pub(in crate::automatic) fn forget_global_exception(&mut self, ids: &[u64]) {
        self.forget_apps(ids);
        for index in (0..self.flows.len()).rev() {
            let flow = &self.flows[index];
            if flow.app == 0 && !flow.slots.is_empty() && owner::application(flow.owner).is_none() {
                self.remove(index);
            }
        }
    }

    pub(in crate::automatic) fn forget_hash(&mut self, hash: [u8; 32], ids: &[u64]) {
        self.forget_apps(ids);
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
                && (flow.closing || owner::identify(tuple) != Some(flow.owner))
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
        self.expire(now);
        // Classify enough of a malformed packet to avoid passing an identifiable
        // authorized flow direct; unrelated packets must remain untouched.
        let Some(p) = parse(packet) else {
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
                    && crate::client_hello::public(p.dst.into())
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
        // Only a previously failed, uniquely mapped target is eligible for
        // TCP fallback. Shared/protected addresses never acquire this veto.
        if self.spec.automatic && p.protocol == 17 && p.destination_port == 443
            && !self.ambiguous(p.dst, now)
        {
            self.quic_failed.retain(|entry| entry.2 > now);
            let mut mappings = self.mappings.iter().filter(|entry|
                entry.1 == p.dst && entry.2 > now && self.published.contains(usize::from(entry.0)));
            if let Some(first) = mappings.next()
                && mappings.all(|entry| entry.0 == first.0)
                && self.quic_failed.iter().any(|entry| entry.0 == first.0 && entry.1 == tuple)
                && self.flows.iter().any(|flow| flow.local == p.src && flow.remote == p.dst
                    && flow.local_port == p.source_port && flow.remote_port == p.destination_port
                    && flow.protocol == 17 && flow.iface == iface && !flow.quic_answered
                    && owner::identify(tuple) == Some(flow.owner))
            {
                return Decision::Drop;
            }
        }
        let key = (p.protocol, p.dst, p.destination_port, p.source_port);
        let matching = self
            .reverse
            .get(&key)
            .copied()
            .filter(|&i| self.flows[i].local == p.src && self.flows[i].iface == iface);
        // Admit TCP only on a verified SYN. TCP/IP can remove the owner row
        // before emitting the final ACK/RST. Keep that traffic on the original
        // path; a new SYN must prove ownership again, even on a reused tuple.
        // UDP has no SYN, so verify the test socket on every datagram.
        let opening = p.protocol == 6 && p.flags & 0x17 == 0x02;
        let syn_seq = if opening {
            u32::from_be_bytes(packet[p.header + 4..p.header + 8].try_into().unwrap())
        } else {
            0
        };
        let mut app_wide = false;
        let mut slots = Vec::new();
        let mut app = 0u64;
        let mut probe = None;
        let (existing, who) = if p.protocol == 6 && !opening {
            let Some(i) = matching else {
                return Decision::Pass;
            };
            (Some(i), self.flows[i].owner)
        } else {
            if self.spec.selective
                && !dns
                && matching.is_none()
                && self.negative.get(&tuple).is_some_and(|until| *until > now)
            {
                return Decision::Pass;
            }
            if self.spec.selective
                && !dns
                && p.protocol == 17
                && p.destination_port != 443
                && let Some(i) = matching
                && !owner::exceptions_enabled()
                && now.saturating_sub(self.flows[i].verified) < 1000
            {
                let flow = &mut self.flows[i];
                flow.seen = now;
                if packet.len() > usize::from(self.spec.mtu) {
                    self.stats[7] = self.stats[7].saturating_add(1);
                    self.extra[2] = self.extra[2].saturating_add(1);
                    return Decision::Drop;
                }
                out[..packet.len()].copy_from_slice(packet);
                out[12..16].copy_from_slice(&self.spec.tunnel.octets());
                self.stats[3] = self.stats[3].saturating_add(1);
                self.app_datagrams[0] =
                    self.app_datagrams[0].saturating_add(u32::from(flow.app_udp));
                return Decision::Forward(packet.len());
            }
            let who = owner::identify(tuple);
            let same = matching.filter(|&i| {
                let flow = &self.flows[i];
                Some(flow.owner) == who && flow.syn_seq == syn_seq && !flow.closing
            });
            if let Some(i) = matching
                && same.is_none()
            {
                self.remove(i);
            }
            let Some(who) = who else {
                if dns || matching.is_some() {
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
                    if opening && p.destination_port == 443 && p.source_port != self.spec.outer {
                        probe = self
                            .probe
                            .iter()
                            .position(|entry| {
                                entry.is_some_and(|(ip, port, until)| {
                                    ip == p.dst && port == p.source_port && now < until
                                })
                            })
                            .map(|index| index as u8);
                    }
                    same.is_some_and(|i| self.flows[i].probe.is_some()) || probe.is_some()
                } else if same.is_some() {
                    true
                } else if self.ambiguous(p.dst, now) {
                    false
                } else {
                    if p.destination_port == 443 {
                        for &(slot, ip, until, _) in &self.mappings {
                            if ip == p.dst && until > now && self.published.contains(usize::from(slot)) {
                                slots.push(slot);
                            }
                        }
                    }
                    let identity = owner::application(who);
                    if identity.is_none() && owner::exceptions_enabled() {
                        self.reject_temporarily(tuple, now.saturating_add(1000), now);
                        return Decision::Pass;
                    }
                    app = identity.unwrap_or(0);
                    app_wide = owner::manual_selected(app)
                        || self.app_slots(app).is_some_and(|dependencies| dependencies.count_ones() >= 2);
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
                closing: false,
                verified: now,
                app_udp: app_wide && p.protocol == 17,
                slots,
                app,
                probe,
                quic_start: now,
                quic_initials: 0,
                quic_answered: false,
            });
            let index = self.flows.len() - 1;
            self.reverse.insert(key, index);
            self.next_expiry = self
                .next_expiry
                .min(now.saturating_add(self.flows[index].idle(self.spec.selective)));
            self.stats[0] = self.stats[0].saturating_add(1);
            self.extra[0] = self.extra[0].max(self.flows.len() as u32);
            index
        };
        if self.spec.automatic && p.protocol == 17 && p.destination_port == 443 {
            let payload = packet.get(p.header + 8..).unwrap_or_default();
            let initial = payload.len() >= 1200
                && ((payload[0] & 0xf0 == 0xc0 && payload[1..5] == [0, 0, 0, 1])
                    || (payload[0] & 0xf0 == 0xd0 && payload[1..5] == [0x6b, 0x33, 0x43, 0xcf]));
            let f = &mut self.flows[index];
            if initial && !f.quic_answered {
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
                        if self.quic_failed.len() < CAPACITY {
                            self.quic_failed.push((slot, tuple, first.2));
                        }
                        return Decision::Drop;
                    }
                }
            }
        }
        self.flows[index].seen = now;
        if p.protocol == 17 {
            self.flows[index].verified = now;
        }
        self.flows[index].closing |= p.flags & 0x05 != 0;
        self.next_expiry = self
            .next_expiry
            .min(now.saturating_add(self.flows[index].idle(self.spec.selective)));
        out[..packet.len()].copy_from_slice(packet);
        out[12..16].copy_from_slice(&self.spec.tunnel.octets());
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
        self.expire(now);
        let p = parse(packet)?;
        if p.dst != self.spec.tunnel || packet.len() > usize::from(self.spec.mtu) {
            return None;
        }
        let index = *self
            .reverse
            .get(&(p.protocol, p.src, p.source_port, p.destination_port))?;
        let f = &mut self.flows[index];
        f.seen = now;
        if p.protocol == 17 { f.quic_answered = true; }
        f.closing |= p.flags & 0x05 != 0;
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
        if clamp_mss(packet, p, self.spec.mtu) {
            self.stats[6] = self.stats[6].saturating_add(1);
        }
        self.app_datagrams[1] = self.app_datagrams[1].saturating_add(u32::from(f.app_udp));
        let counter = if p.protocol == 6 { 2 } else { 4 };
        self.stats[counter] = self.stats[counter].saturating_add(1);
        Some(f.iface)
    }
}
