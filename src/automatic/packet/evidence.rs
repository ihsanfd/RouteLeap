// SPDX-License-Identifier: AGPL-3.0-only
//! Session-local passive evidence. No network operations or diagnostic output.
use super::{Tuple, ip, number};
use crate::automatic::{bridge::Signal, known_block_page, owner};
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

const LIMIT: usize = 128;
const LIFE: u64 = 60_000;
const DNS_WAIT: u64 = 5_000;
const STALL: u64 = 5_000;

struct Query {
    tuple: Tuple,
    interface: u64,
    id: u16,
    name: String,
    app: u64,
    until: u64,
    controller: bool,
}
struct Answer {
    name: String,
    ip: Ipv4Addr,
    interface: u64,
    until: u64,
    // Invalidated answers remain shared-address vetoes until original TTL.
    issuer: Option<u64>,
}
// Modern TLS key shares often put SNI in the second TCP segment. Retain
// only contiguous, strictly bounded prefixes of an initial handshake.
struct Prefix {
    tuple: Tuple,
    interface: u64,
    until: u64,
    start: u32,
    size: usize,
    bytes: Vec<u8>,
}
#[derive(PartialEq, Eq)]
enum Path {
    Direct,
    Mapped,
    // An outer name matched an installed rule, not a scoped DNS answer.
    // Only an ACK-bound reset is useful; never feed this back into discovery.
    Unscoped,
}
struct Attempt {
    tuple: Tuple,
    interface: u64,
    name: String,
    app: u64,
    end: u32,
    server_next: u32,
    prefix: crate::automatic::HttpPrefix,
    at: u64,
    last: u64,
    reported: bool,
    path: Path,
}
// A passive transport attempt is only admitted after an unambiguous DNS
// answer and an identified application. It never changes packet handling.
struct Transport {
    tuple: Tuple,
    interface: u64,
    name: String,
    app: u64,
    at: u64,
    sequence: u32,
    transmissions: u8,
}
struct Seen {
    name: String,
    app: u64,
    ip: Ipv4Addr,
    reason: u8,
    until: u64,
}

#[derive(Default)]
pub(in crate::automatic) struct Evidence {
    queries: Vec<Query>,
    answers: Vec<Answer>,
    attempts: Vec<Attempt>,
    transports: Vec<Transport>,
    prefixes: Vec<Prefix>,
    seen: Vec<Seen>,
    signals: VecDeque<Signal>,
    rules: Vec<Option<String>>,
    next_expiry: u64,
}

fn tuple(packet: &super::Ip<'_>, outbound: bool) -> Option<Tuple> {
    let data = packet.packet.get(packet.header..)?;
    let src = u16::from_be_bytes(data.get(..2)?.try_into().ok()?);
    let dst = u16::from_be_bytes(data.get(2..4)?.try_into().ok()?);
    if src == 0 || dst == 0 {
        return None;
    }
    let a = SocketAddr::new(packet.source, src);
    let b = SocketAddr::new(packet.destination, dst);
    let (local, remote) = if outbound { (a, b) } else { (b, a) };
    if local.ip().is_loopback() || remote.ip().is_loopback() {
        return None;
    }
    Some(Tuple {
        local,
        remote,
        protocol: packet.protocol,
    })
}

fn word(msg: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(msg.get(at..at + 2)?.try_into().ok()?))
}

impl Evidence {
    pub(in crate::automatic) fn stop_learning(&mut self) {
        self.queries.clear();
        self.answers.clear();
        self.attempts.clear();
        self.transports.clear();
        self.prefixes.clear();
        self.seen.clear();
        self.signals.clear();
    }

    pub(in crate::automatic) fn apps_changed(&mut self, ids: &[u64]) {
        self.retain_apps(|app| !ids.contains(&app) && owner::evidence_member(app));
    }

    fn retain_apps(&mut self, current: impl Fn(u64) -> bool) {
        // Zero covers site-only and unattributed observations. Prefixes have
        // no verified owner yet. Neither can safely cross an app policy edit.
        let keep = |app| app != 0 && current(app);
        self.queries.retain(|q| keep(q.app));
        for answer in &mut self.answers {
            if !answer.issuer.is_some_and(keep) {
                answer.issuer = None;
            }
        }
        self.attempts.retain(|a| keep(a.app));
        self.transports.retain(|a| keep(a.app));
        self.prefixes.clear();
        self.seen.retain(|s| keep(s.app));
        self.signals.retain(|s| keep(s.app));
    }

    pub(in crate::automatic) fn set_rule(&mut self, slot: u16, name: Option<&str>) {
        let index = usize::from(slot);
        if self.rules.len() <= index {
            self.rules.resize_with(index + 1, || None);
        }
        if let Some(old) = self.rules[index].as_deref() && Some(old) != name {
            self.attempts.retain(|a| a.path != Path::Unscoped || a.name != old);
            self.signals.retain(|s| !matches!(s.reason, 4 | Signal::PUBLIC_RESET) || s.name != old);
        }
        self.rules[index] = name.map(str::to_owned);
    }

    pub(in crate::automatic) fn exclude(&mut self, slot: u16) {
        let Some(name) = self.rules.get_mut(usize::from(slot)).and_then(Option::take) else {
            return;
        };
        self.queries.retain(|q| q.name != name);
        self.answers.retain(|a| a.name != name);
        self.attempts.retain(|a| a.name != name);
        self.transports.retain(|a| a.name != name);
        self.seen.retain(|s| s.name != name);
        self.signals.retain(|s| s.name != name);
        self.prefixes.clear();
    }

    fn expire(&mut self, now: u64) {
        self.queries.retain(|q| now < q.until);
        self.prefixes.retain(|p| now < p.until);
        self.answers.retain(|a| now < a.until);
        self.transports.retain(|a| now.saturating_sub(a.at) < LIFE);
        self.attempts.retain(|a| {
            let limit = if a.path == Path::Unscoped { STALL } else { LIFE };
            now.saturating_sub(a.at) < limit && (!a.reported || now.saturating_sub(a.last) < 2000)
        });
        self.seen.retain(|s| now < s.until);
        self.signals.retain(|s| now.saturating_sub(s.at) < LIFE);
    }

    fn emit(&mut self, now: u64, name: &str, app: u64, ip: Ipv4Addr, reason: u8) {
        // Collapse duplicate notifications still in the pipe, not distinct
        // browser attempts. The controller owns the per-name retry clock.
        if !crate::automatic::bridge::exact(name) || self.signals.len() >= LIMIT
            || self.signals.iter().any(|s| {
                s.name == name && s.app == app && s.ip == ip && s.reason == reason
            })
        {
            return;
        }
        if matches!(reason, 9..=11) || (reason == 4 && app != 0) {
            if self.seen.len() >= LIMIT || self.seen.iter().any(|s| {
                s.name == name && s.app == app && s.ip == ip && s.reason == reason
            }) {
                return;
            }
            self.seen.push(Seen {
                name: name.to_owned(),
                app,
                ip,
                reason,
                until: now.saturating_add(LIFE),
            });
        }
        self.signals.push_back(Signal {
            name: name.to_owned(),
            app,
            ip,
            reason,
            at: now,
        });
    }

    pub(in crate::automatic) fn observe(
        &mut self,
        now: u64,
        interface: u64,
        outbound: bool,
        bytes: &[u8],
        controller: u32,
    ) {
        let Some(packet) = ip(bytes) else { return };
        if !matches!(
            (packet.source, packet.destination),
            (IpAddr::V4(_), IpAddr::V4(_))
        ) {
            return;
        }
        let Some(tuple) = tuple(&packet, outbound) else {
            return;
        };
        // Don't walk every table on every ACK. pop() still expires before
        // reporting; the per-tuple match below rejects an expired entry.
        if now >= self.next_expiry {
            self.expire(now);
            self.next_expiry = now.saturating_add(100);
        }
        match packet.protocol {
            17 if tuple.remote.port() == 53 => {
                let Some(udp) = packet.packet.get(packet.header..) else {
                    return;
                };
                if udp.len() < 8 || word(udp, 4) != Some(udp.len() as u16) {
                    return;
                }
                self.dns(now, interface, tuple, outbound, &udp[8..], controller);
            }
            17 if tuple.remote.port() == 443 && crate::client_hello::public(tuple.remote.ip()) => {
                let Some(udp) = packet.packet.get(packet.header..) else { return };
                if udp.len() < 8 || word(udp, 4) != Some(udp.len() as u16) {
                    return;
                }
                let payload = &udp[8..];
                // Initial long headers only; arbitrary UDP/443 is not a QUIC handshake.
                let initial = payload.len() >= 1200
                    && ((payload[0] & 0xf0 == 0xc0 && payload[1..5] == [0, 0, 0, 1])
                        || (payload[0] & 0xf0 == 0xd0 && payload[1..5] == [0x6b, 0x33, 0x43, 0xcf]));
                self.transport(now, interface, tuple, outbound, initial, 0, controller);
            }
            6 if tuple.remote.port() == 443 && crate::client_hello::public(tuple.remote.ip()) => {
                self.tcp(
                    now,
                    interface,
                    tuple,
                    outbound,
                    &packet.packet[packet.header..],
                    controller,
                );
            }
            _ => {}
        }
    }

    // Forwarded ClientHello evidence is diagnostic only; it must never
    // promote a new passive rule.
    pub(in crate::automatic) fn observe_mapped(
        &mut self,
        now: u64,
        interface: u64,
        bytes: &[u8],
        controller: u32,
        learning: bool,
        scoped: Option<u16>,
    ) {
        let Some(packet) = ip(bytes) else { return };
        if packet.protocol != 6 {
            return;
        }
        let Some(tuple) = tuple(&packet, true) else { return };
        let IpAddr::V4(addr) = tuple.remote.ip() else { return };
        if tuple.remote.port() != 443 || (scoped.is_none() && !crate::client_hello::public(tuple.remote.ip())) {
            return;
        }
        let Some(tcp) = packet.packet.get(packet.header..) else { return };
        if tcp.len() < 20 || tcp[12] & 15 != 0 || tcp[13] & 0x07 != 0 {
            return;
        }
        let header = usize::from(tcp[12] >> 4) * 4;
        if header < 20 || header > tcp.len() {
            return;
        }
        let Some((sni, _)) = crate::client_hello::automatic(&tcp[header..]) else { return };
        let Ok(sni) = std::str::from_utf8(sni) else { return };
        let name = sni.to_ascii_lowercase();
        let Some(who) = owner::identify(tuple) else { return };
        if who.0 == controller {
            return;
        }
        let Some(app) = owner::application(who) else { return };
        if let Some(slot) = scoped
            && self.rules.get(usize::from(slot)).and_then(Option::as_deref) != Some(name.as_str()) {
            return;
        }
        let rule = scoped.is_some() || self.rules.iter().flatten().any(|rule| rule == &name);
        if !rule && !owner::manual_selected(app) { return; }
        self.expire(now);
        // Already mapped browser traffic needs neither association nor a DoH refresh.
        if rule && learning && app != 0 { self.emit(now, &name, app, addr, 4); }
        if !self.attempts.iter().any(|a| a.tuple == tuple && a.interface == interface)
            && self.attempts.len() < LIMIT
        {
            self.attempts.push(Attempt {
                tuple, interface, name, app,
                end: number(&tcp[4..8]).wrapping_add((tcp.len() - header) as u32),
                server_next: number(&tcp[8..12]), prefix: Default::default(),
                at: now, last: now, reported: false, path: Path::Mapped,
            });
        }
    }

    pub(in crate::automatic) fn observe_mapped_in(&mut self, now: u64, interface: u64, bytes: &[u8]) {
        let Some(packet) = ip(bytes) else { return };
        if packet.protocol != 6 { return; }
        let Some(tuple) = tuple(&packet, false) else { return };
        let Some(tcp) = packet.packet.get(packet.header..) else { return };
        if tcp.len() < 20 || tcp[12] & 15 != 0 { return; }
        let header = usize::from(tcp[12] >> 4) * 4;
        if header < 20 || header > tcp.len() { return; }
        let Some(index) = self.attempts.iter().position(|a|
            a.path == Path::Mapped && a.tuple == tuple && a.interface == interface && now.saturating_sub(a.at) < LIFE
        ) else { return };
        let flags = tcp[13];
        let reason = if flags & 0x04 != 0 && flags & 0x10 != 0
            && number(&tcp[8..12]) == self.attempts[index].end { Some(9) }
        else if matches!(&tcp[header..], [21, 3, 0..=3, 0, 2, 2, _]) { Some(11) }
        else { None };
        if let Some(reason) = reason {
            let a = self.attempts.swap_remove(index);
            if let IpAddr::V4(addr) = tuple.remote.ip() { self.emit(now, &a.name, a.app, addr, reason); }
        } else if flags & 0x01 != 0 || !tcp[header..].is_empty() {
            self.attempts.swap_remove(index);
        }
    }

    fn dns(
        &mut self,
        now: u64,
        interface: u64,
        tuple: Tuple,
        outbound: bool,
        msg: &[u8],
        controller: u32,
    ) {
        if !(17..=1232).contains(&msg.len()) || word(msg, 4) != Some(1) {
            return;
        }
        let Some(flags) = word(msg, 2) else { return };
        if (flags & 0x8000 != 0) == outbound || flags & 0x7a4f != 0 {
            return;
        }
        let Some((name, start)) = super::dns::dynamic_question(msg) else {
            return;
        };
        let Some(id) = word(msg, 0) else { return };
        let existing = self.queries.iter().position(|q| {
            now < q.until && q.tuple == tuple && q.interface == interface && q.id == id && q.name == name
        });
        if outbound {
            if existing.is_some() || word(msg, 6) != Some(0) || self.queries.len() >= LIMIT {
                return;
            }
            let who = owner::identify(tuple);
            let is_controller = who.is_some_and(|w| w.0 == controller);
            let app = if is_controller { 0 } else { who.and_then(owner::application).unwrap_or(0) };
            self.queries.push(Query {
                tuple,
                interface,
                id,
                name,
                app,
                until: now.saturating_add(DNS_WAIT),
                controller: is_controller,
            });
            return;
        }
        let Some(index) = existing else { return };
        let q = self.queries.swap_remove(index);
        let Some(count @ 1..=32) = word(msg, 6) else {
            return;
        };
        // Accept only direct A answers. CNAME chains and malformed mixed sets
        // are ignored rather than assigning an address to the wrong question.
        let qname = &msg[12..start - 4];
        let mut pos = start;
        let mut ips = Vec::new();
        for _ in 0..count {
            if msg.get(pos..pos + 2) == Some(&[0xc0, 0x0c]) {
                pos += 2;
            } else if msg.get(pos..pos + qname.len()) == Some(qname) {
                pos += qname.len();
            } else {
                return;
            }
            if word(msg, pos) != Some(1)
                || word(msg, pos + 2) != Some(1)
                || word(msg, pos + 8) != Some(4)
            {
                return;
            }
            let Some(raw) = msg.get(pos + 10..pos + 14) else {
                return;
            };
            let addr = Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]);
            if !crate::client_hello::public(IpAddr::V4(addr)) {
                return;
            }
            let ttl = u32::from_be_bytes(msg[pos + 4..pos + 8].try_into().unwrap());
            ips.push((addr, u64::from(ttl).saturating_mul(1000).min(LIFE)));
            pos += 14;
        }
        for (addr, ttl) in ips {
            if !q.controller && known_block_page(IpAddr::V4(addr)) {
                self.emit(now, &q.name, q.app, addr, 1);
            }
            if ttl == 0 {
                continue;
            }
            if let Some(answer) = self
                .answers
                .iter_mut()
                .find(|a| a.name == q.name && a.ip == addr && a.interface == interface)
            {
                if answer.issuer.is_none() || now >= answer.until {
                    answer.issuer = Some(q.app);
                    answer.until = now.saturating_add(ttl);
                }
            } else if self.answers.len() < LIMIT {
                self.answers.push(Answer {
                    name: q.name.clone(),
                    ip: addr,
                    interface,
                    until: now.saturating_add(ttl),
                    issuer: Some(q.app),
                });
            }
        }
    }

    fn direct_hello(&mut self, now: u64, addr: Ipv4Addr, mut attempt: Attempt) {
        if known_block_page(IpAddr::V4(addr)) {
            self.emit(now, &attempt.name, attempt.app, addr, 1);
        } else if self.rules.iter().flatten().any(|rule| rule == &attempt.name) {
            self.emit(now, &attempt.name, attempt.app, addr, 4);
            if attempt.app != 0 { return; }
            attempt.path = Path::Unscoped;
        }
        if self.attempts.len() < LIMIT {
            self.attempts.push(attempt);
        }
    }

    fn tcp(
        &mut self,
        now: u64,
        interface: u64,
        tuple: Tuple,
        outbound: bool,
        tcp: &[u8],
        controller: u32,
    ) {
        if tcp.len() < 20 || tcp[12] & 15 != 0 {
            return;
        }
        let header = usize::from(tcp[12] >> 4) * 4;
        if header < 20 || header > tcp.len() {
            return;
        }
        let flags = tcp[13];
        if flags & 0x02 != 0 || flags & 0x05 != 0 {
            let syn = outbound && flags & 0x17 == 0x02;
            self.transport(now, interface, tuple, outbound, syn, number(&tcp[4..8]), controller);
        }
        // A new connection or a local close invalidates evidence for a reused
        // tuple. Neither a normal close nor an unseen error is a failure.
        if outbound && flags & 0x07 != 0 {
            self.prefixes
                .retain(|p| p.tuple != tuple || p.interface != interface);
            self.attempts
                .retain(|a| a.tuple != tuple || a.interface != interface);
            return;
        }
        let index = self
            .attempts
            .iter()
            .position(|a| a.tuple == tuple && a.interface == interface && a.path != Path::Mapped
                && now.saturating_sub(a.at) < LIFE
                && (!a.reported || now.saturating_sub(a.last) < 2000));
        let IpAddr::V4(addr) = tuple.remote.ip() else {
            return;
        };
        if let Some(i) = index && self.attempts[i].path == Path::Unscoped {
            if !outbound && (flags & 0x05 != 0 || tcp.len() > header) {
                let a = self.attempts.swap_remove(i);
                if now.saturating_sub(a.at) < STALL && flags & 0x17 == 0x14
                    && number(&tcp[8..12]) == a.end && number(&tcp[4..8]) == a.server_next {
                    self.emit(now, &a.name, 0, addr, Signal::PUBLIC_RESET);
                }
            }
            return;
        }
        if outbound {
            let payload = &tcp[header..];
            // A visible TLS alert after ClientHello is a hint only, never
            // certificate proof. TLS 1.3 encrypted errors are not readable.
            if let Some(i) = index
                && matches!(payload, [21, 3, 0..=3, 0, 2, 2, 42..=46 | 48])
            {
                let a = self.attempts.swap_remove(i);
                self.emit(now, &a.name, a.app, addr, 7);
                return;
            }
            if payload.is_empty() {
                return;
            }
            let mut start = number(&tcp[4..8]);
            let assembled;
            let payload = if let Some(i) = self
                .prefixes
                .iter()
                .position(|p| p.tuple == tuple && p.interface == interface)
            {
                let p = &mut self.prefixes[i];
                if now >= p.until {
                    self.prefixes.swap_remove(i);
                    return;
                }
                let offset = start.wrapping_sub(p.start) as usize;
                if offset > p.bytes.len() {
                    self.prefixes.swap_remove(i);
                    return;
                }
                let overlap = (p.bytes.len() - offset).min(payload.len());
                if p.bytes[offset..offset + overlap] != payload[..overlap] {
                    self.prefixes.swap_remove(i);
                    return;
                }
                let remaining = &payload[overlap..];
                p.bytes
                    .extend_from_slice(&remaining[..remaining.len().min(p.size - p.bytes.len())]);
                if p.bytes.len() != p.size {
                    return;
                }
                let p = self.prefixes.swap_remove(i);
                start = p.start;
                assembled = p.bytes;
                assembled.as_slice()
            } else if matches!(payload, [22, 3, 1..=3, _, _, 1, 0, ..]) {
                let size = 5 + usize::from(word(payload, 3).unwrap());
                if size > payload.len() {
                    if size <= 8192 && self.prefixes.len() < 32 {
                        self.prefixes.push(Prefix {
                            tuple,
                            interface,
                            until: now + 3000,
                            start,
                            size,
                            bytes: payload.to_vec(),
                        });
                    }
                    return;
                }
                &payload[..size]
            } else {
                return;
            };
            // GREASE and visible outer SNI are hints, never a routing grant.
            let Some(sni) = crate::client_hello::observed_outer_name(payload) else {
                return;
            };
            let Ok(sni) = std::str::from_utf8(sni) else {
                return;
            };
            let name = sni.to_ascii_lowercase();
            if index.is_some() {
                return;
            }
            let Some(who) = owner::identify(tuple) else {
                return;
            };
            if who.0 == controller {
                return;
            }
            let Some(app) = owner::application(who) else {
                return;
            };
            self.direct_hello(now, addr, Attempt {
                tuple, interface, name, app,
                end: start.wrapping_add(payload.len() as u32),
                server_next: number(&tcp[8..12]),
                prefix: Default::default(),
                at: now, last: now, reported: false, path: Path::Direct,
            });
        } else if let Some(i) = index {
            let a = &mut self.attempts[i];
            let payload = &tcp[header..];
            // Some networks reply to TLS with plaintext HTTP instead of a
            // reset. Require contiguous bytes and the exact ClientHello ACK.
            let http = if !a.reported && !payload.is_empty() && flags & 0x16 == 0x10
                && number(&tcp[8..12]) == a.end && number(&tcp[4..8]) == a.server_next
            {
                a.server_next = a.server_next.wrapping_add(payload.len() as u32);
                match a.prefix.feed(payload) {
                    Some(found) => found,
                    None => return,
                }
            } else {
                false
            };
            if http || matches!(payload, [21, 3, 0..=3, 0, 2, 2, _]) {
                let a = self.attempts.swap_remove(i);
                self.emit(now, &a.name, a.app, addr, 7);
            } else if flags & 0x01 != 0 && flags & 0x04 == 0 {
                self.attempts.swap_remove(i);
            } else if flags & 0x04 != 0 {
                // ACK binds the reset to the observed ClientHello sequence.
                if self.attempts[i].reported
                    || flags & 0x10 == 0
                    || number(&tcp[8..12]) != self.attempts[i].end
                {
                    return;
                }
                let a = self.attempts.swap_remove(i);
                self.emit(now, &a.name, a.app, addr, 2);
                let collision = self
                    .answers
                    .iter()
                    .any(|v| v.issuer.is_some() && v.interface == interface && v.ip == addr && v.name == a.name)
                    && self
                        .answers
                        .iter()
                        .any(|v| v.issuer.is_some() && v.interface == interface && v.ip == addr && v.name != a.name);
                if collision {
                    self.emit(now, &a.name, a.app, addr, 1);
                }
            } else if !tcp[header..].is_empty() {
                let a = &mut self.attempts[i];
                a.reported = true;
                a.last = now;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn transport(
        &mut self,
        now: u64,
        interface: u64,
        tuple: Tuple,
        outbound: bool,
        initial: bool,
        sequence: u32,
        controller: u32,
    ) {
        let index = self.transports.iter().position(|a| a.tuple == tuple && a.interface == interface);
        if !outbound || !initial {
            if let Some(i) = index {
                self.transports.swap_remove(i);
            }
            return;
        }
        if let Some(i) = index {
            let a = &mut self.transports[i];
            if tuple.protocol == 6 && a.sequence != sequence {
                self.transports.swap_remove(i);
            } else {
                a.transmissions = a.transmissions.saturating_add(1);
                return;
            }
        }
        let IpAddr::V4(ip) = tuple.remote.ip() else { return };
        let mut answers = self.answers.iter().filter(|a| {
            a.interface == interface && a.ip == ip && now < a.until
        });
        let Some(answer) = answers.next() else { return };
        if answer.issuer.is_none() || answers.any(|a| a.name != answer.name) {
            return;
        }
        let Some(who) = owner::identify(tuple) else { return };
        if who.0 == controller {
            return;
        }
        let Some(app) = owner::application(who) else { return };
        if self.transports.len() < LIMIT {
            self.transports.push(Transport {
                tuple, interface, name: answer.name.clone(), app, at: now,
                sequence, transmissions: 1,
            });
        }
    }

    pub(in crate::automatic) fn pop(&mut self, now: u64) -> Option<Signal> {
        self.expire(now);
        let mut stalled = Vec::new();
        let answers = &self.answers;
        self.transports.retain(|a| {
            if a.transmissions >= 2 && now.saturating_sub(a.at) >= STALL {
                if let IpAddr::V4(ip) = a.tuple.remote.ip() {
                    let mut names = answers.iter().filter(|answer| {
                        answer.ip == ip && answer.interface == a.interface && now < answer.until
                    });
                    if names
                        .next()
                        .is_some_and(|answer| answer.issuer.is_some() && answer.name == a.name)
                        && names.all(|answer| answer.name == a.name)
                    {
                        stalled.push((a.name.clone(), a.app, ip, 3));
                    }
                }
                false
            } else {
                true
            }
        });
        for a in &mut self.attempts {
            if !a.reported && now.saturating_sub(a.at) >= STALL {
                a.reported = true;
                a.last = now;
                if let IpAddr::V4(ip) = a.tuple.remote.ip() {
                    stalled.push((a.name.clone(), a.app, ip, if a.path == Path::Mapped { 10 } else { 3 }));
                }
            }
        }
        for (name, app, ip, reason) in stalled {
            self.emit(now, &name, app, ip, reason);
        }
        self.signals.pop_front()
    }
}
