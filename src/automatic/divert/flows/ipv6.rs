// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded IPv6 flow authorization. Inspect extensions for ownership only.
use super::*;
use std::net::Ipv6Addr;

#[derive(Clone, Copy)]
struct Packet {
    src: Ipv6Addr,
    dst: Ipv6Addr,
    protocol: u8,
    sport: u16,
    dport: u16,
    tcp_header: usize,
    flags: u8,
}

fn parse(bytes: &[u8]) -> Option<Packet> {
    if bytes.len() < 48
        || bytes[0] >> 4 != 6
        || usize::from(u16::from_be_bytes([bytes[4], bytes[5]])) + 40 != bytes.len()
    {
        return None;
    }
    let protocol = bytes[6];
    let t = &bytes[40..];
    let sport = u16::from_be_bytes([t[0], t[1]]);
    let dport = u16::from_be_bytes([t[2], t[3]]);
    if sport == 0 || dport == 0 {
        return None;
    }
    let (tcp_header, flags) = match protocol {
        6 if t.len() >= 20 => {
            let len = usize::from(t[12] >> 4) * 4;
            if len < 20 || len > t.len() {
                return None;
            }
            let mut i = 20;
            while i < len {
                match t[i] {
                    0 => break,
                    1 => i += 1,
                    kind => {
                        let n = usize::from(*t.get(i + 1)?);
                        if n < 2 || i + n > len || (kind == 2 && n != 4) {
                            return None;
                        }
                        i += n;
                    }
                }
            }
            (len, t[13])
        }
        17 if usize::from(u16::from_be_bytes([t[4], t[5]])) == t.len() => (0, 0),
        _ => return None,
    };
    Some(Packet {
        src: Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[8..24]).ok()?),
        dst: Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[24..40]).ok()?),
        protocol,
        sport,
        dport,
        tcp_header,
        flags,
    })
}

// Locate ports only when the entire bounded extension chain and the first
// fragment are present. Non-first fragments deliberately have no tuple.
fn transport(bytes: &[u8]) -> Option<(u8, usize)> {
    if bytes.len() < 40 || bytes[0] >> 4 != 6 {
        return None;
    }
    let mut next = bytes[6];
    let mut offset = 40usize;
    for _ in 0..8 {
        match next {
            6 | 17 | 58 => return Some((next, offset)),
            0 | 43 | 60 => {
                let h = bytes.get(offset..offset.checked_add(2)?)?;
                next = h[0];
                offset = offset.checked_add((usize::from(h[1]) + 1) * 8)?;
                if offset > bytes.len() {
                    return None;
                }
            }
            44 => {
                let h = bytes.get(offset..offset.checked_add(8)?)?;
                if u16::from_be_bytes([h[2], h[3]]) & 0xfff8 != 0 {
                    return None;
                }
                next = h[0];
                offset += 8;
            }
            51 => {
                let h = bytes.get(offset..offset.checked_add(2)?)?;
                next = h[0];
                offset = offset.checked_add((usize::from(h[1]) + 2) * 4)?;
                if offset > bytes.len() {
                    return None;
                }
            }
            _ => return None,
        }
    }
    None
}

pub(super) fn extension_tuple(bytes: &[u8]) -> Option<Tuple> {
    let (protocol, offset) = transport(bytes)?;
    if protocol == 58 {
        return None;
    }
    let local = Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[8..24]).ok()?);
    let remote = Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[24..40]).ok()?);
    let t = bytes.get(offset..offset + 4)?;
    Some(Tuple {
        local: (local, u16::from_be_bytes([t[0], t[1]])).into(),
        remote: (remote, u16::from_be_bytes([t[2], t[3]])).into(),
        protocol,
    })
}

fn clamp(bytes: &mut [u8], p: Packet, mtu: u16) -> bool {
    if p.protocol != 6 || p.flags & 2 == 0 {
        return false;
    }
    let limit = mtu.saturating_sub(80);
    let mut i = 60;
    let mut changed = false;
    while i < 40 + p.tcp_header {
        match bytes[i] {
            0 => break,
            1 => i += 1,
            kind => {
                let n = usize::from(bytes[i + 1]);
                if kind == 2 && u16::from_be_bytes([bytes[i + 2], bytes[i + 3]]) > limit {
                    bytes[i + 2..i + 4].copy_from_slice(&limit.to_be_bytes());
                    changed = true;
                }
                i += n;
            }
        }
    }
    changed
}

type Key = (u8, Ipv6Addr, u16, u16);
struct Flow6 {
    local: Ipv6Addr,
    remote: Ipv6Addr,
    sport: u16,
    dport: u16,
    protocol: u8,
    owner: (u32, u64, u32),
    iface: (u32, u32),
    seen: u64,
    seq: u32,
    lifetime: Lifetime,
    slot: Option<u16>,
    app: u64,
    probe: Option<u8>,
    translation: Option<Translation<Ipv6Addr>>,
}
impl Flow6 {
    fn wire(&self) -> Key {
        self.translation.as_ref().map_or_else(|| self.key(), |t|
            (self.protocol, t.peer, self.dport, t.port))
    }
    fn key(&self) -> Key {
        (self.protocol, self.remote, self.dport, self.sport)
    }
    fn idle(&self) -> u64 {
        if self.lifetime.short() {
            CLOSING_IDLE
        } else if self.protocol == 6 {
            TCP_IDLE
        } else {
            UDP_IDLE
        }
    }
}

#[derive(Default)]
pub(super) struct Flows6 {
    flows: Vec<Flow6>,
    reverse: HashMap<Key, usize>,
    next_expiry: u64,
    pub(super) direct: DirectAnswers,
    pinned: DirectPins,
    probes: [Option<(Ipv6Addr, u16, u64)>; 4],
    probe_bits: u32,
}
impl Flows6 {
    pub(super) fn len(&self) -> usize {
        self.flows.len()
    }

    fn index(&mut self, i: usize) {
        let f = &self.flows[i];
        self.reverse.insert(f.key(), i);
        if f.translation.is_some() { self.reverse.insert(f.wire(), i); }
    }

    fn insert(&mut self, f: Flow6) {
        self.next_expiry = self.next_expiry.min(f.seen.saturating_add(f.idle()));
        let i = self.flows.len();
        self.flows.push(f);
        self.index(i);
    }

    fn remove(&mut self, i: usize) {
        let removed = self.flows.swap_remove(i);
        self.reverse.remove(&removed.key());
        if removed.translation.is_some() { self.reverse.remove(&removed.wire()); }
        if i < self.flows.len() { self.index(i); }
    }

    fn expire(&mut self, now: u64) {
        if now < self.next_expiry { return; }
        let mut next = u64::MAX;
        for i in (0..self.flows.len()).rev() {
            let f = &mut self.flows[i];
            if now.saturating_sub(f.seen) >= f.idle() {
                if !f.lifetime.short() && f.protocol == 6
                    && owner::identify(Tuple {
                        local: (f.local, f.sport).into(),
                        remote: (f.remote, f.dport).into(),
                        protocol: f.protocol,
                    }) == Some(f.owner)
                {
                    f.seen = now;
                } else {
                    self.remove(i);
                    continue;
                }
            }
            next = next.min(f.seen.saturating_add(f.idle()));
        }
        self.next_expiry = next;
    }
    pub(super) fn probe(&mut self, index: u8, endpoint: Option<(Ipv6Addr, u16)>, now: u64) {
        let Some(place) = self.probes.get_mut(usize::from(index)) else {
            return;
        };
        if endpoint.is_some() {
            self.probe_bits &= !(1 << index);
            for f in &mut self.flows {
                if f.probe == Some(index) {
                    f.probe = None;
                }
            }
        }
        *place = endpoint
            .filter(|(ip, port)| *port != 0 && crate::client_hello::public((*ip).into()))
            .map(|(ip, port)| (ip, port, now.saturating_add(10_000)));
    }
    pub(super) fn bits(&self) -> u32 {
        self.probe_bits
    }
    pub(super) fn clear_probe(&mut self, index: u8) {
        if let Some(place) = self.probes.get_mut(usize::from(index)) {
            *place = None;
            self.probe_bits &= !(1 << index);
            for f in &mut self.flows {
                if f.probe == Some(index) {
                    f.probe = None;
                }
            }
        }
    }
    pub(super) fn active(
        &mut self,
        now: u64,
        mask: &mut SlotMask,
        associations: &[(u64, SlotMask)],
    ) {
        self.expire(now);
        for f in &self.flows {
            if f.lifetime.retired() {
                continue;
            }
            if let Some(slot) = f.slot {
                mask.insert(usize::from(slot));
            }
            if let Some((_, bits)) = associations
                .iter()
                .find(|(id, bits)| *id == f.app && f.app != 0 && bits.count_ones() >= 2)
            {
                mask.union(bits);
            }
        }
    }
    pub(super) fn forget(&mut self, slot: Option<u16>) {
        if let Some(slot) = slot {
            for i in (0..self.flows.len()).rev() {
                if self.flows[i].slot == Some(slot) { self.remove(i); }
            }
        } else {
            self.flows.clear();
            self.reverse.clear();
            self.next_expiry = u64::MAX;
            self.probes.fill(None);
            self.probe_bits = 0;
            self.direct = DirectAnswers::default();
        }
    }
    pub(super) fn forget_apps(&mut self, ids: &[u64], excluded: &mut impl FnMut(Owner) -> bool) {
        for i in (0..self.flows.len()).rev() {
            let f = &self.flows[i];
            if ids.contains(&f.app) || (f.app == 0 && f.slot.is_some() && excluded(f.owner)) {
                self.remove(i);
            }
        }
    }
    pub(super) fn forget_hash(&mut self, affected: &mut impl FnMut(Owner) -> Option<bool>) {
        for i in (0..self.flows.len()).rev() {
            if affected(self.flows[i].owner) == Some(true) {
                self.remove(i);
            }
        }
    }
    pub(super) fn outbound(
        &mut self,
        parent: &mut Flows,
        frame: Frame<'_>,
        trial: Trial,
        out: &mut [u8; crate::automatic::bridge::MAX_MTU],
        synthetic: bool,
        policy: &Policy<impl Fn(Tuple) -> Option<Owner>, impl Fn(Owner) -> Option<u64>>,
    ) -> Decision {
        let Frame {
            now,
            iface,
            packet: bytes,
        } = frame;
        let identify = &policy.identify;
        let application = &policy.application;
        let Some(p) = parse(bytes) else {
            if synthetic { return Decision::Drop; }
            if bytes.len() >= 40 && bytes[0] >> 4 == 6 {
                let src = Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[8..24]).unwrap());
                let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[24..40]).unwrap());
                if !parent.spec.selective || !crate::client_hello::public(dst.into()) {
                    return Decision::Pass;
                }
                let tuple = extension_tuple(bytes);
                if tuple.is_none() && matches!(transport(bytes), Some((58, _))) {
                    return Decision::Pass;
                }
                if let Some(t) = tuple
                    && policy.required(&Admission::new(t)).is_some()
                {
                    if parent.spec.tunnel6.is_none() {
                        parent.delivery.ipv6_unsupported =
                            parent.delivery.ipv6_unsupported.saturating_add(1);
                    }
                    return Decision::Drop;
                }
                if tuple.is_some_and(|t| {
                    self.pinned
                        .entries
                        .get(&t)
                        .is_some_and(|pin| pin.until > now)
                }) {
                    return Decision::Pass;
                }
                self.expire(now);
                if self.flows.iter().any(|f| {
                    f.local == src
                        && f.remote == dst
                        && f.iface == iface
                        && tuple.is_none_or(|t| {
                            t.protocol == f.protocol
                                && t.local.port() == f.sport
                                && t.remote.port() == f.dport
                        })
                }) {
                    return Decision::Drop;
                }
            }
            return Decision::Pass;
        };
        if !parent.spec.selective || (!synthetic && !crate::client_hello::public(p.dst.into())) {
            return Decision::Pass;
        }
        let tuple = Tuple {
            local: (p.src, p.sport).into(),
            remote: (p.dst, p.dport).into(),
            protocol: p.protocol,
        };
        let mut admission = Admission::new(tuple);
        let Some(tunnel) = parent.spec.tunnel6 else {
            // A missing v6 peer is not permission to fall back. Only a verified
            // exception or its existing socket can use the physical v6 route.
            let result = unsupported_path(policy.has_manual, || {
                admission.required = policy.required(&admission);
                admission.required.is_some()
            });
            if matches!(result, Decision::Pass) {
                return result;
            }
            if !synthetic && parent.spec.automatic {
                if self
                    .pinned
                    .refresh(&mut admission, now, &bytes[40..], &parent.scope, policy)
                {
                    return Decision::Pass;
                }
                if self.direct.mode(p.dst.into(), now) == Some(DirectMode::Exception)
                    && let Some(opener) = exception_opener(&parent.scope, tuple, &bytes[40..], now)
                    && let Some(who) = admission.owner(identify)
                {
                    admission.exception = Some((who, opener));
                    return self.pinned.pass(&admission, now);
                }
            }
            parent.delivery.ipv6_unsupported = parent.delivery.ipv6_unsupported.saturating_add(1);
            return result;
        };
        let opening = p.protocol == 6 && p.flags & 0x17 == 2;
        if parent.spec.automatic && !synthetic && opening && p.dport == 443 {
            admission.probe =
                controller_probe(&self.probes, p.dst, &admission, now, trial, identify);
        }
        if !synthetic
            && admission.probe.is_none()
            && self
                .pinned
                .refresh(&mut admission, now, &bytes[40..], &parent.scope, policy)
        {
            return Decision::Pass;
        }
        self.expire(now);
        let key = (p.protocol, p.dst, p.dport, p.sport);
        // A different local address may belong to an unrelated direct socket.
        // Only a second tunnel admission would make its wire return ambiguous.
        let indexed = self.reverse.get(&key).copied();
        let index = indexed.filter(|&i| {
            let f = &self.flows[i];
            f.key() == key && f.local == p.src
        });
        let collision = indexed.is_some() && index.is_none();
        if index.is_some_and(|i| self.flows[i].iface != iface) {
            return Decision::Drop;
        }
        let seq = if opening {
            u32::from_be_bytes(bytes[44..48].try_into().unwrap())
        } else {
            0
        };
        let mut slot = None;
        let mut app = 0;
        let mut probe = None;
        let mut accepted = index;
        let mut translation = None;
        let initial = p.protocol == 17 && p.dport == 443 && super::quic_initial(&bytes[48..]);
        let opener = if synthetic && initial {
            let Some(ids) = parent.scope.initial(&bytes[48..]) else { return Decision::Drop };
            Some(ids)
        } else { opening.then_some(Opener::Syn(seq)) };
        // A learned rule must never move a connection already in progress.
        // A required owner is not allowed to fall back under table pressure.
        if index.is_none()
            && !synthetic
            && admission.probe.is_none()
            && (now < self.pinned.overflow
                || (p.protocol == 17 && p.dport == 443 && !initial)
                || (p.protocol == 6 && !opening))
        {
            admission.required = admission.required.or_else(|| policy.required(&admission));
            if admission.required.is_none() {
                return self.pinned.pass(&admission, now);
            }
            if p.protocol == 6 && !opening {
                return Decision::Drop;
            }
        }
        if p.protocol != 6 || opening {
            let who = admission.owner(identify);
            if synthetic && let Some(opener) = opener && let Some(i) = index && let Some(id) = who
                && (id != self.flows[i].owner
                    || !self.flows[i].translation.as_ref().is_some_and(|t| t.matches(opener))
                    || (opening && self.flows[i].lifetime != Lifetime::Open)) {
                self.remove(i);
                accepted = None;
            }
            if let Some(i) = accepted {
                let f = &mut self.flows[i];
                if p.protocol == 17 {
                    if !f.lifetime.udp(
                        f.owner,
                        || UdpBinding::observed(tuple, who),
                        false,
                        now,
                        &mut f.seen,
                        &mut parent.delivery,
                    ) {
                        self.next_expiry = self.next_expiry.min(f.seen.saturating_add(f.idle()));
                        return Decision::Drop;
                    }
                } else if who != Some(f.owner) || f.lifetime != Lifetime::Open || seq != f.seq {
                    self.remove(i);
                    return Decision::Drop;
                }
            } else if synthetic || who.is_some() {
                let controller = who.is_some_and(|o| (o.0, o.1) == (trial.pid, trial.controller_start));
                if synthetic {
                    let Some(opener) = opener else {
                        return Decision::Drop;
                    };
                    if bytes.len() > usize::from(parent.spec.mtu) {
                        return parent.oversize(p.protocol);
                    }
                    if p.dport != 443 || self.flows.len() >= CAPACITY || collision {
                        return Decision::Drop;
                    }
                    let identity = who.filter(|_| !controller)
                        .and_then(|o| application(o).map(|id| { app = id; o }));
                    match parent.scope.admit(frame, tuple, opener, identity,
                        |ip| if let IpAddr::V6(ip) = ip { Some(ip) } else { None },
                        |ip, port| self.reverse.contains_key(&(p.protocol, ip, p.dport, port))) {
                        Ok((id, path)) => { slot = Some(id); translation = Some(path); }
                        Err(result) => return result,
                    }
                }
                let Some(who) = who else { return Decision::Drop };
                if admission.probe.is_some() {
                    probe = admission.probe;
                } else if parent.spec.automatic && !synthetic && !controller {
                    if let Some(mode) = self.direct.mode(p.dst.into(), now) {
                        if admission.required.is_some() || policy.required(&admission).is_some() {
                            if mode != DirectMode::Exception {
                                return Decision::Drop;
                            }
                            let Some(opener) =
                                exception_opener(&parent.scope, tuple, &bytes[40..], now)
                            else {
                                return Decision::Drop;
                            };
                            admission.exception = Some((who, opener));
                        }
                    } else if let Some(id) = admission.required.or_else(|| application(who))
                        && (admission.required.is_some()
                            || policy.saved(id).is_some()
                            || (p.dport != 443
                                && parent
                                    .app_slots(id)
                                    .is_some_and(|bits| bits.count_ones() >= 2)))
                    {
                        app = id;
                    }
                }
                if probe.is_some() || app != 0 || slot.is_some() {
                    if self.flows.len() >= CAPACITY || collision {
                        return Decision::Drop;
                    }
                    if bytes.len() > usize::from(parent.spec.mtu) {
                        return parent.oversize(p.protocol);
                    }
                    if probe.is_some() || admission.required.is_some() {
                        self.pinned.entries.remove(&tuple);
                    }
                    self.insert(Flow6 {
                        local: p.src,
                        remote: p.dst,
                        sport: p.sport,
                        dport: p.dport,
                        protocol: p.protocol,
                        owner: who,
                        iface,
                        seen: now,
                        seq,
                        lifetime: Lifetime::Open,
                        slot,
                        app,
                        probe,
                        translation,
                    });
                    parent.admitted(self.flows.len(), app != 0 && slot.is_none(), p.protocol);
                    accepted = Some(self.flows.len() - 1);
                }
            }
        }
        let Some(i) = accepted else {
            if synthetic { return Decision::Drop; }
            return self.pinned.pass(&admission, now);
        };
        if bytes.len() > usize::from(parent.spec.mtu) {
            return parent.oversize(p.protocol);
        }
        let f = &mut self.flows[i];
        f.seen = now;
        f.lifetime.tcp(p.flags, false);
        self.next_expiry = self.next_expiry.min(now.saturating_add(f.idle()));
        out[..bytes.len()].copy_from_slice(bytes);
        out[8..24].copy_from_slice(&tunnel.octets());
        if let Some(t) = &mut f.translation {
            out[24..40].copy_from_slice(&t.peer.octets());
            out[40..42].copy_from_slice(&t.port.to_be_bytes());
            if index.is_some() && !opening && !initial && bytes.len() > 40 + p.tcp_header {
                t.reuse(&mut parent.scope);
            }
        }
        if clamp(&mut out[..bytes.len()], p, parent.spec.mtu) {
            parent.stats[5] = parent.stats[5].saturating_add(1);
        }
        if p.protocol == 17 && f.app != 0 && f.slot.is_none() {
            parent.app_datagrams[0] = parent.app_datagrams[0].saturating_add(1);
        }
        Decision::Forward(bytes.len())
    }
    pub(super) fn inbound(
        &mut self,
        parent: &mut Flows,
        now: u64,
        bytes: &mut [u8],
        binding: impl FnOnce(Tuple) -> UdpBinding,
    ) -> Option<(u32, u32)> {
        let Some(p) = parse(bytes).filter(|p| {
            Some(p.dst) == parent.spec.tunnel6 && bytes.len() <= usize::from(parent.spec.mtu)
        }) else {
            parent.delivery.invalid = parent.delivery.invalid.saturating_add(1);
            return None;
        };
        self.expire(now);
        let key = (p.protocol, p.src, p.sport, p.dport);
        let Some(&index) = self.reverse.get(&key) else {
            parent.delivery.no_match(p.protocol);
            return None;
        };
        let f = &mut self.flows[index];
        if f.wire() != key {
            parent.delivery.no_match(p.protocol);
            return None;
        }
        if p.protocol == 17 {
            let tuple = Tuple {
                local: (f.local, f.sport).into(),
                remote: (f.remote, f.dport).into(),
                protocol: 17,
            };
            if !f.lifetime.udp(
                f.owner,
                || binding(tuple),
                true,
                now,
                &mut f.seen,
                &mut parent.delivery,
            ) {
                self.next_expiry = self.next_expiry.min(f.seen.saturating_add(f.idle()));
                return None;
            }
        }
        f.seen = now;
        f.lifetime.tcp(p.flags, true);
        self.next_expiry = self.next_expiry.min(now.saturating_add(f.idle()));
        if let Some(index) = f.probe
            && self.probes[usize::from(index)]
                .is_some_and(|(ip, port, until)| ip == f.remote && port == f.sport && now < until)
            && bytes.len() > 40 + p.tcp_header
        {
            self.probe_bits |= 1 << index;
        }
        bytes[24..40].copy_from_slice(&f.local.octets());
        if let Some(t) = &mut f.translation {
            bytes[8..24].copy_from_slice(&f.remote.octets());
            bytes[42..44].copy_from_slice(&f.sport.to_be_bytes());
            if p.protocol == 17 || p.flags & 4 != 0 || bytes.len() > 40 + p.tcp_header {
                t.response(&mut parent.scope, p.flags & 4 != 0, &bytes[40..]);
            }
        }
        if clamp(bytes, p, parent.spec.mtu) {
            parent.stats[6] = parent.stats[6].saturating_add(1);
        }
        if p.protocol == 17 && f.app != 0 && f.slot.is_none() {
            parent.app_datagrams[1] = parent.app_datagrams[1].saturating_add(1);
        }
        Some(f.iface)
    }
}

fn unsupported_path(has_manual: bool, selected: impl FnOnce() -> bool) -> Decision {
    if has_manual && selected() {
        Decision::Drop
    } else {
        Decision::Pass
    }
}
