// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded IPv6 flow authorization. Extension headers are not diverted.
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
fn extension_tuple(bytes: &[u8]) -> Option<Tuple> {
    if bytes.len() < 40 || bytes[0] >> 4 != 6 {
        return None;
    }
    let local = Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[8..24]).ok()?);
    let remote = Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[24..40]).ok()?);
    let mut next = bytes[6];
    let mut offset = 40usize;
    for _ in 0..8 {
        match next {
            6 | 17 => {
                let t = bytes.get(offset..offset.checked_add(4)?)?;
                return Some(Tuple {
                    local: (local, u16::from_be_bytes([t[0], t[1]])).into(),
                    remote: (remote, u16::from_be_bytes([t[2], t[3]])).into(),
                    protocol: next,
                });
            }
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
    slots: Vec<u16>,
    app: u64,
    probe: Option<u8>,
}
impl Flow6 {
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
    mappings: Vec<(u16, Ipv6Addr, u64, u64)>,
    direct: HashMap<Ipv6Addr, Vec<(u64, u64)>>,
    overflow: u64,
    pinned: HashMap<Tuple, u64>,
    pinned_overflow: u64,
    probes: [Option<(Ipv6Addr, u16, u64)>; 4],
    probe_bits: u32,
}
impl Flows6 {
    fn expire(&mut self, now: u64) {
        self.flows.retain_mut(|f| {
            if now.saturating_sub(f.seen) < f.idle() {
                return true;
            }
            if !f.lifetime.short()
                && f.protocol == 6
                && owner::identify(Tuple {
                    local: (f.local, f.sport).into(),
                    remote: (f.remote, f.dport).into(),
                    protocol: f.protocol,
                }) == Some(f.owner)
            {
                f.seen = now;
                true
            } else {
                false
            }
        });
    }
    fn ambiguous(&self, ip: Ipv6Addr, now: u64) -> bool {
        now < self.overflow
            || self
                .direct
                .get(&ip)
                .is_some_and(|v| v.iter().any(|x| x.0 > now))
    }
    pub(super) fn map(
        &mut self,
        published: SlotMask,
        slot: u16,
        ip: Ipv6Addr,
        ttl: u32,
        tag: u64,
        now: u64,
    ) -> io::Result<bool> {
        if !published.contains(usize::from(slot)) || !crate::client_hello::public(ip.into()) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if ttl == 0 || tag == 0 || now < self.overflow {
            return Ok(false);
        }
        if let Some(leases) = self.direct.get_mut(&ip) {
            leases.retain(|&(expiry, owner)| expiry > now && owner != tag);
            if !leases.is_empty() {
                return Ok(false);
            }
            self.direct.remove(&ip);
        }
        self.mappings.retain(|m| m.2 > now);
        if let Some(expiry) = self
            .mappings
            .iter()
            .filter(|m| m.1 == ip && m.3 != tag)
            .map(|m| m.2)
            .max()
        {
            let seconds = (expiry - now).div_ceil(1000) as u32;
            self.direct(ip, ttl.max(seconds), 0, now);
            return Ok(false);
        }
        let until = now.saturating_add(u64::from(ttl.min(60)) * 1000);
        if let Some(m) = self.mappings.iter_mut().find(|m| m.0 == slot && m.1 == ip) {
            m.2 = m.2.max(until);
            m.3 = tag;
        } else if self.mappings.len() < ALLOW_CAPACITY {
            self.mappings.push((slot, ip, until, tag));
        } else {
            return Err(io::ErrorKind::OutOfMemory.into());
        }
        Ok(true)
    }
    pub(super) fn direct(&mut self, ip: Ipv6Addr, ttl: u32, tag: u64, now: u64) {
        let until = now.saturating_add(u64::from(ttl.min(86_400)) * 1000);
        if tag != 0
            && self
                .mappings
                .iter()
                .any(|m| m.1 == ip && m.2 > now && m.3 == tag)
        {
            return;
        }
        if self.direct.len() >= ALLOW_CAPACITY && !self.direct.contains_key(&ip) {
            self.direct.retain(|_, v| v.iter().any(|x| x.0 > now));
            if self.direct.len() >= ALLOW_CAPACITY {
                self.overflow = self.overflow.max(until);
                return;
            }
        }
        let leases = self.direct.entry(ip).or_default();
        leases.retain(|x| x.0 > now);
        if let Some(lease) = leases.iter_mut().find(|x| x.1 == tag) {
            lease.0 = lease.0.max(until);
        } else if leases.len() < 16 {
            leases.push((until, tag));
        } else {
            let max = leases.iter().fold(until, |m, x| m.max(x.0));
            leases.clear();
            leases.push((max, 0));
        }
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
            for &slot in &f.slots {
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
    pub(super) fn forget(&mut self, slot: Option<u16>, now: u64) {
        for i in (0..self.mappings.len()).rev() {
            let (id, ip, expiry, tag) = self.mappings[i];
            if slot.is_none_or(|s| s == id) {
                self.mappings.swap_remove(i);
                if expiry > now {
                    self.direct(ip, (expiry - now).div_ceil(1000) as u32, tag, now);
                }
            }
        }
        if let Some(slot) = slot {
            for f in &mut self.flows {
                f.slots.retain(|&s| s != slot);
            }
        } else {
            self.flows.clear();
            self.probes.fill(None);
            self.probe_bits = 0;
            self.direct.clear();
            self.overflow = 0;
        }
    }
    pub(super) fn forget_apps(&mut self, ids: &[u64]) {
        self.flows.retain(|f| !ids.contains(&f.app));
    }
    pub(super) fn forget_hash(&mut self, hash: [u8; 32]) {
        self.flows
            .retain(|f| owner::observation_identity(f.owner, hash) != Some(true));
    }
    pub(super) fn retire(&mut self, slot: u16) {
        self.mappings.retain(|m| m.0 != slot);
    }
    pub(super) fn outbound(
        &mut self,
        parent: &mut Flows,
        now: u64,
        trial: Trial,
        iface: (u32, u32),
        bytes: &[u8],
        out: &mut [u8],
    ) -> Decision {
        let Some(p) = parse(bytes) else {
            if bytes.len() >= 40 && bytes[0] >> 4 == 6 {
                let src = Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[8..24]).unwrap());
                let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[24..40]).unwrap());
                let tuple = extension_tuple(bytes);
                if tuple.is_some_and(|t| self.pinned.get(&t).is_some_and(|end| *end > now)) {
                    return Decision::Pass;
                }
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
                if let Some(t) = tuple
                    && parent.spec.selective
                    && owner::has_manual_apps()
                    && crate::client_hello::public(dst.into())
                    && !(t.protocol == 17 && t.local.port() == parent.spec.outer)
                    && owner::identify(t)
                        .and_then(owner::application)
                        .is_some_and(owner::manual_selected)
                {
                    return Decision::Drop;
                }
                if let Some(t) = tuple
                    && t.remote.port() == 443
                    && !self.ambiguous(dst, now)
                    && let Some(app) = owner::identify(t).and_then(owner::application)
                    && self.mappings.iter().any(|m| {
                        m.1 == dst
                            && m.2 > now
                            && parent.published.contains(usize::from(m.0))
                            && parent
                                .app_slots(app)
                                .is_some_and(|bits| bits.contains(usize::from(m.0)))
                    })
                {
                    return Decision::Drop;
                }
            }
            return Decision::Pass;
        };
        if !parent.spec.selective
            || !crate::client_hello::public(p.dst.into())
            || (p.protocol == 17 && p.sport == parent.spec.outer)
        {
            return Decision::Pass;
        }
        let tuple = Tuple {
            local: (p.src, p.sport).into(),
            remote: (p.dst, p.dport).into(),
            protocol: p.protocol,
        };
        let Some(tunnel) = parent.spec.tunnel6 else {
            // There is no v6 peer. Never silently fall through to a direct v6
            // connection for a positively identified, manually required app.
            return unsupported_path(owner::has_manual_apps(), || {
                owner::identify(tuple)
                    .and_then(owner::application)
                    .is_some_and(owner::manual_selected)
            });
        };
        let idle = if p.protocol == 6 { TCP_IDLE } else { UDP_IDLE };
        if self.pinned.get(&tuple).is_some_and(|until| *until > now) {
            self.pinned.insert(tuple, now.saturating_add(idle));
            return Decision::Pass;
        }
        self.expire(now);
        let key = (p.protocol, p.dst, p.dport, p.sport);
        let index = self.flows.iter().position(|f| f.key() == key);
        if index.is_some_and(|i| self.flows[i].local != p.src || self.flows[i].iface != iface) {
            return Decision::Drop;
        }
        let opening = p.protocol == 6 && p.flags & 0x17 == 2;
        let seq = if opening {
            u32::from_be_bytes(bytes[44..48].try_into().unwrap())
        } else {
            0
        };
        let mut slots = Vec::new();
        let mut app = 0;
        let mut probe = None;
        let mut accepted = index;
        // A non-Initial QUIC datagram may belong to a connection established
        // directly before this worker observed it.
        if index.is_none()
            && p.protocol == 17
            && p.dport == 443
            && !super::quic_initial(&bytes[48..])
        {
            let until = now.saturating_add(idle);
            if self.pinned.len() >= CAPACITY {
                self.pinned.retain(|_, end| *end > now);
            }
            if self.pinned.len() < CAPACITY {
                self.pinned.insert(tuple, until);
            } else {
                self.pinned_overflow = self.pinned_overflow.max(until);
            }
            return Decision::Pass;
        }
        if p.protocol != 6 || opening {
            let who = owner::identify(tuple);
            if let Some(i) = index {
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
                        return Decision::Drop;
                    }
                } else if who != Some(f.owner) || f.lifetime != Lifetime::Open || seq != f.seq {
                    self.flows.swap_remove(i);
                    return Decision::Drop;
                }
            } else if let Some(who) = who
                && now >= self.pinned_overflow
            {
                let controller = (who.0, who.1) == (trial.pid, trial.controller_start);
                if parent.spec.automatic && controller && opening {
                    probe = self
                        .probes
                        .iter()
                        .position(|v| {
                            v.is_some_and(|(ip, port, until)| {
                                ip == p.dst && port == p.sport && now < until
                            })
                        })
                        .map(|i| i as u8);
                } else if parent.spec.automatic
                    && !controller
                    && !self.ambiguous(p.dst, now)
                    && let Some(id) = owner::application(who)
                {
                    app = id;
                    if p.dport == 443 {
                        for &(slot, ip, until, _) in &self.mappings {
                            if ip == p.dst
                                && until > now
                                && parent.published.contains(usize::from(slot))
                                && (opening
                                    || parent
                                        .app_slots(app)
                                        .is_some_and(|bits| bits.contains(usize::from(slot))))
                            {
                                slots.push(slot);
                            }
                        }
                    }
                    let manual = owner::manual_selected(app);
                    let wide = manual
                        || (p.dport != 443
                            && parent
                                .app_slots(app)
                                .is_some_and(|bits| bits.count_ones() >= 2));
                    if slots.is_empty() && !wide {
                        app = 0;
                    }
                }
                if probe.is_some() || app != 0 || !slots.is_empty() {
                    if self.flows.len() >= CAPACITY {
                        return Decision::Drop;
                    }
                    self.flows.push(Flow6 {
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
                        slots,
                        app,
                        probe,
                    });
                    accepted = Some(self.flows.len() - 1);
                }
            }
        }
        let Some(i) = accepted else {
            if self.pinned.len() >= CAPACITY {
                self.pinned.retain(|_, end| *end > now);
            }
            let until = now.saturating_add(idle);
            if self.pinned.len() < CAPACITY {
                self.pinned.insert(tuple, until);
            } else {
                self.pinned_overflow = self.pinned_overflow.max(until);
            }
            return Decision::Pass;
        };
        if bytes.len() > usize::from(parent.spec.mtu) || bytes.len() > out.len() {
            return Decision::Drop;
        }
        let f = &mut self.flows[i];
        f.seen = now;
        f.lifetime.tcp(p.flags, false);
        out[..bytes.len()].copy_from_slice(bytes);
        out[8..24].copy_from_slice(&tunnel.octets());
        clamp(&mut out[..bytes.len()], p, parent.spec.mtu);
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
        let Some(f) = self.flows.iter_mut().find(|f| f.key() == key) else {
            parent.delivery.no_match(p.protocol);
            return None;
        };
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
                return None;
            }
        }
        f.seen = now;
        f.lifetime.tcp(p.flags, true);
        if let Some(index) = f.probe
            && self.probes[usize::from(index)]
                .is_some_and(|(ip, port, until)| ip == f.remote && port == f.sport && now < until)
            && bytes.len() > 40 + p.tcp_header
        {
            self.probe_bits |= 1 << index;
        }
        bytes[24..40].copy_from_slice(&f.local.octets());
        clamp(bytes, p, parent.spec.mtu);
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
