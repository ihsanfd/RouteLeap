// SPDX-License-Identifier: AGPL-3.0-only
//! A cached answer identifies one name, never a reusable public-IP permission.
//! Only new openers can wait for revalidation. Existing flows retain their own
//! translation across DNS rotation. All state belongs to one serial packet loop.
use super::{Decision, Frame, Owner, Tuple};
use crate::automatic::bridge::{FlowEvent, SLOTS};
use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    hash::{BuildHasher, RandomState},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

const HOLD_MS: u64 = 2_500;
const WAITERS: usize = 64;
const HISTORY: usize = 128;
const MAX_ALIASES: usize = SLOTS * 4;

// Use only benchmarking space, never a routable address. An existing specific
// route (on-link lab, VPN, another resolver) takes precedence over allocation.
pub(super) fn available(ip: IpAddr) -> bool {
    use windows_sys::Win32::{
        NetworkManagement::IpHelper::{GetBestRoute2, MIB_IPFORWARD_ROW2},
        Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_INET},
    };
    let mut dst = SOCKADDR_INET::default();
    let mut route = MIB_IPFORWARD_ROW2::default();
    let mut src = SOCKADDR_INET::default();
    // SAFETY: populate only the active sockaddr variant. IP Helper reads and
    // writes these stack objects synchronously; no traffic or route changes.
    unsafe {
        match ip {
            IpAddr::V4(addr) => {
                dst.Ipv4.sin_family = AF_INET;
                dst.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(addr.octets());
            }
            IpAddr::V6(addr) => {
                dst.Ipv6.sin6_family = AF_INET6;
                std::ptr::copy_nonoverlapping(addr.octets().as_ptr(),
                    std::ptr::addr_of_mut!(dst.Ipv6.sin6_addr).cast::<u8>(), 16);
            }
        }
        GetBestRoute2(std::ptr::null(), 0, std::ptr::null(), &dst, 0, &mut route, &mut src) == 0
            && route.DestinationPrefix.PrefixLength == 0
    }
}

#[derive(Clone, Copy)]
pub(super) struct Lease {
    pub slot: u16,
    pub tag: u64,
    pub peer: IpAddr,
    pub until: u64,
    pub source: u8,
}

#[derive(Clone, Copy)]
enum Alias {
    Live(Lease),
    Revoked(u64),
}

impl Alias {
    fn lease(&self) -> Option<Lease> {
        match self {
            Self::Live(lease) => Some(*lease),
            Self::Revoked(_) => None,
        }
    }
}

// Store only session-keyed identifiers, never tokens, packet numbers or data.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Opener {
    Syn(u32),
    Initial { destination: u64, client: u64 },
}

pub(in crate::automatic::divert) struct Held {
    pub packet: Box<[u8]>,
    pub iface: (u32, u32),
    pub tuple: Tuple,
    pub owner: Owner,
    end: u64,
    opener: Opener,
    event: FlowEvent,
    requested: bool,
}

pub(super) struct Translation<A> {
    pub peer: A,
    pub port: u16,
    opener: Opener,
    server: Option<u64>,
    event: FlowEvent,
    replied: bool,
    reused: bool,
}

impl<A> Translation<A> {
    pub fn matches(&self, opener: Opener) -> bool {
        self.opener == opener || matches!((self.opener, opener),
            (Opener::Initial { client, .. }, Opener::Initial { client: next, destination })
                if client == next && self.server == Some(destination))
    }

    pub fn response(&mut self, scope: &mut Scope, reset: bool, transport: &[u8]) {
        if let Opener::Initial { client, .. } = self.opener {
            // A client can adopt the server SCID after an Initial or Retry.
            // Learn it only on this checked return path addressed to our SCID.
            let payload = &transport[8..];
            if payload.len() >= 7
                && ((matches!(payload[0] & 0xf0, 0xc0 | 0xf0) && payload[1..5] == [0, 0, 0, 1])
                    || (matches!(payload[0] & 0xf0, 0xd0 | 0xc0) && payload[1..5] == [0x6b, 0x33, 0x43, 0xcf]))
                && let Some((destination, source)) = scope.connection_ids(payload)
                && destination == client
            {
                self.server = Some(source);
            }
        }
        if reset || !self.replied {
            self.replied = true;
            self.event.code = if reset { FlowEvent::RESET } else { FlowEvent::RESPONSE };
            scope.record(self.event);
        }
    }

    pub fn reuse(&mut self, scope: &mut Scope) {
        if self.replied && !self.reused && self.event.code != FlowEvent::RESET {
            self.reused = true;
            self.event.code = FlowEvent::REUSED;
            scope.record(self.event);
        }
    }
}

#[derive(Default)]
pub(super) struct Scope {
    // Revocation retains the authenticated name tag, but no routing authority.
    aliases: HashMap<IpAddr, Alias>,
    slots: HashMap<(u16, bool), IpAddr>,
    // A scoped alias must never turn its public peer into a direct exception.
    peers: BTreeSet<(IpAddr, u64, u16)>,
    pending: VecDeque<Held>,
    resumable: bool,
    history: VecDeque<FlowEvent>,
    unanswered: VecDeque<(FlowEvent, u64)>,
    direct: HashMap<Tuple, (FlowEvent, u64)>,
    direct_history: VecDeque<FlowEvent>,
    salt: RandomState,
    sequence: u16,
    next_port: Option<u16>,
}

impl Scope {
    fn connection_ids(&self, payload: &[u8]) -> Option<(u64, u64)> {
        let dst_len = usize::from(*payload.get(5)?);
        if dst_len > 20 { return None; }
        let src_len = usize::from(*payload.get(6 + dst_len)?);
        if src_len > 20 || dst_len + src_len == 0 { return None; }
        let version = &payload[1..5];
        let dst = &payload[6..6 + dst_len];
        let src = payload.get(7 + dst_len..7 + dst_len + src_len)?;
        Some((self.salt.hash_one((version, dst)), self.salt.hash_one((version, src))))
    }

    pub fn initial(&self, payload: &[u8]) -> Option<Opener> {
        let (destination, client) = self.connection_ids(payload)?;
        Some(Opener::Initial { destination, client })
    }

    pub fn install(
        &mut self,
        lease: Lease,
        now: u64,
        free: impl FnOnce(IpAddr) -> bool,
    ) -> Option<IpAddr> {
        let Lease {
            slot,
            peer,
            until,
            tag,
            ..
        } = lease;
        if tag == 0
            || until <= now
            || until - now > 60_000
            || !crate::client_hello::public(peer)
            || crate::automatic::known_block_page(peer)
        {
            return None;
        }
        let key = (slot, peer.is_ipv6());
        if let Some(other) = self.slots.get(&(slot, !peer.is_ipv6()))
            && self.aliases[other].lease()?.tag != tag {
            return None;
        }
        let alias = if let Some(&ip) = self.slots.get(&key) {
            if self.aliases[&ip].lease()?.tag != tag || !free(ip) { return None; }
            ip
        } else {
            let ip = (0..32).find_map(|probe| {
                let bits = self.salt.hash_one((tag, probe));
                let ip = if peer.is_ipv4() {
                    let address = Ipv4Addr::from_bits(0xc612_0000 | (bits as u32 & 0x1_ffff));
                    if matches!(address.octets()[3], 0 | 255) { return None; }
                    IpAddr::V4(address)
                } else {
                    IpAddr::V6(Ipv6Addr::from_bits((0x2001_0002u128 << 96) | u128::from(bits)))
                };
                match self.aliases.get(&ip) {
                    Some(Alias::Revoked(old)) if *old == tag => Some(ip),
                    None if self.aliases.len() < MAX_ALIASES => Some(ip),
                    _ => None,
                }
            })?;
            if !free(ip) { return None; }
            self.slots.insert(key, ip);
            ip
        };
        if let Some(Alias::Live(old)) = self.aliases.insert(alias, Alias::Live(lease)) {
            self.peers.remove(&(old.peer, old.until, old.slot));
        }
        self.peers.insert((peer, until, slot));
        self.resumable |= !self.pending.is_empty();
        Some(alias)
    }

    pub fn has_peer(&self, ip: IpAddr, now: u64) -> bool {
        self.peers
            .range((ip, now, u16::MAX)..)
            .next()
            .is_some_and(|entry| entry.0 == ip)
    }

    pub fn slot(&self, ip: IpAddr) -> Option<u16> {
        Some(self.aliases.get(&ip)?.lease()?.slot)
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(addr) if !matches!(addr.octets(), [198, 18..=19, ..]) => false,
            IpAddr::V6(addr) if addr.to_bits() >> 80 != 0x2001_0002_0000 => false,
            _ => self.aliases.contains_key(&ip),
        }
    }

    pub fn active(&self, now: u64, mask: &mut crate::automatic::bridge::SlotMask) {
        for held in &self.pending {
            if held.end > now { mask.insert(usize::from(held.event.slot)); }
        }
    }

    pub fn forget(&mut self, slot: Option<u16>) {
        self.slots.retain(|&(id, _), ip| {
            if slot.is_some_and(|s| s != id) { return true; }
            if let Some(alias) = self.aliases.get_mut(ip) && let Alias::Live(lease) = *alias {
                self.peers.remove(&(lease.peer, lease.until, lease.slot));
                *alias = Alias::Revoked(lease.tag);
            }
            false
        });
        self.pending.retain(|p| slot.is_some_and(|s| p.event.slot != s));
        self.history.retain(|e| slot.is_some_and(|s| e.slot != s));
        self.unanswered.retain(|(e, _)| slot.is_some_and(|s| e.slot != s));
        if slot.is_none() {
            self.direct.clear();
            self.direct_history.clear();
        }
    }

    pub fn forget_owners(&mut self, excluded: &mut impl FnMut(Owner) -> bool) {
        self.pending.retain(|held| !excluded(held.owner));
    }

    fn record(&mut self, event: FlowEvent) {
        if matches!(event.code, FlowEvent::RESPONSE | FlowEvent::RESET) {
            self.unanswered.retain(|(e, _)| e.tag != event.tag || e.detail != event.detail);
        }
        if self.history.len() == HISTORY { self.history.pop_front(); }
        self.history.push_back(event);
    }

    // Never infer a name from a public IP, even when there is one matching
    // target today. Keep direct observations separate from the renewal queue.
    pub fn direct_open(&mut self, now: u64, tuple: Tuple, owner: Owner) {
        if self.direct.len() == HISTORY {
            self.direct.retain(|_, (_, until)| now < *until);
            if self.direct.len() == HISTORY { return; }
        }
        self.sequence = self.sequence.wrapping_add(1);
        let token = (self.salt.hash_one(owner) as u16).max(1);
        let event = FlowEvent {
            code: FlowEvent::DIRECT, slot: 0,
            tag: self.salt.hash_one((tuple, owner, self.sequence)).max(1),
            detail: u64::from(tuple.protocol) | ((if tuple.remote.is_ipv6() { 6 } else { 4 }) << 8)
                | (4 << 24) | (u64::from(token) << 32) | (u64::from(self.sequence) << 48),
        };
        self.direct.insert(tuple, (event, now.saturating_add(30_000)));
        if self.direct_history.len() == HISTORY { self.direct_history.pop_front(); }
        self.direct_history.push_back(event);
    }

    pub fn direct_packet(&mut self, now: u64, tuple: Tuple, inbound: bool, reset: bool) {
        if self.direct.is_empty() { return; }
        let Some((event, until)) = self.direct.get_mut(&tuple) else { return };
        if *until <= now {
            self.direct.remove(&tuple);
            return;
        }
        event.code = match (event.code, inbound, reset) {
            (_, _, true) => FlowEvent::DIRECT_RESET,
            (FlowEvent::DIRECT, true, _) => FlowEvent::DIRECT_RESPONSE,
            (FlowEvent::DIRECT_RESPONSE, false, _) => FlowEvent::DIRECT_REUSE,
            _ => return,
        };
        if self.direct_history.len() == HISTORY { self.direct_history.pop_front(); }
        self.direct_history.push_back(*event);
        if reset || !inbound { self.direct.remove(&tuple); }
    }

    pub fn poll(&mut self, now: u64) -> Option<FlowEvent> {
        while self.unanswered.front().is_some_and(|(_, end)| now >= *end) {
            let (mut event, _) = self.unanswered.pop_front()?;
            event.code = FlowEvent::UNVERIFIED;
            self.record(event);
        }
        while self.pending.front().is_some_and(|p| p.end <= now) {
            let mut event = self.pending.pop_front()?.event;
            event.code = FlowEvent::UNVERIFIED;
            self.record(event);
        }
        // The control request is independent of the lossy diagnostic ring.
        if let Some(first) = self.pending.iter().find(|p| !p.requested) {
            let event = first.event;
            let alias = first.tuple.remote.ip();
            for p in &mut self.pending {
                if p.tuple.remote.ip() == alias { p.requested = true; }
            }
            return Some(event);
        }
        self.history.pop_front().or_else(|| self.direct_history.pop_front())
    }

    pub fn take_ready(&mut self, now: u64) -> Option<Held> {
        if !self.resumable { return None; }
        let Some(index) = self.pending.iter().position(|p| p.end > now && self.aliases
            .get(&p.tuple.remote.ip()).and_then(Alias::lease).is_some_and(|lease|
                lease.tag == p.event.tag && lease.slot == p.event.slot && lease.until > now)) else {
            self.resumable = false;
            return None;
        };
        self.pending.remove(index)
    }

    pub fn admit<A>(
        &mut self,
        frame: Frame<'_>,
        tuple: Tuple,
        opener: Opener,
        owner: Option<Owner>,
        convert: impl FnOnce(IpAddr) -> Option<A>,
        mut occupied: impl FnMut(A, u16) -> bool,
    ) -> Result<(u16, Translation<A>), Decision>
    where
        A: Copy,
    {
        let Frame { now, iface, packet } = frame;
        let alias = tuple.remote.ip();
        let Some(lease) = self.aliases.get(&alias).and_then(Alias::lease) else { return Err(Decision::Drop) };
        let Some(peer) = convert(lease.peer) else { return Err(Decision::Drop) };
        let mut requested = false;
        if let Some(index) = self.pending.iter().position(|p|
            p.end > now && p.tuple == tuple && p.iface == iface) {
            let cached = &self.pending[index];
            if Some(cached.owner) == owner && cached.opener == opener {
                return Err(Decision::Held);
            }
            requested = cached.requested;
            self.pending.remove(index);
        }
        self.sequence = self.sequence.wrapping_add(1);
        let token = owner.map_or(0, |id| (self.salt.hash_one(id) as u16).max(1));
        let detail = u64::from(tuple.protocol) | ((if alias.is_ipv4() { 4 } else { 6 }) << 8)
            | (lease.until.saturating_sub(now).div_ceil(1000) << 16)
            | (u64::from(lease.source) << 24) | (u64::from(token) << 32) | (u64::from(self.sequence) << 48);
        let mut event = FlowEvent { code: FlowEvent::AMBIGUOUS, slot: lease.slot, tag: lease.tag, detail };
        let Some(owner) = owner else {
            self.record(event);
            return Err(Decision::Drop);
        };
        if now >= lease.until {
            if self.pending.len() == WAITERS {
                event.code = FlowEvent::UNVERIFIED;
                self.record(event);
                return Err(Decision::Drop);
            }
            event.code = FlowEvent::RENEW;
            let requested = requested || self.pending.iter()
                .any(|p| p.end > now && p.tuple.remote.ip() == alias && p.requested);
            self.pending.push_back(Held { packet: packet.into(), iface, tuple, owner,
                end: now.saturating_add(HOLD_MS), opener, event, requested });
            return Err(Decision::Held);
        }
        // Distinct peers can share a local UDP port. Never route a late return
        // for the last owner to its replacement on a recycled browser socket.
        // Stay below the Windows default ephemeral range used by TLS probes.
        // Advance past the actual selected port, including occupied probes.
        // Diagnostic event churn must not recycle a displaced wire tuple.
        let offset = self.next_port.unwrap_or_else(|| self.salt.hash_one(lease.tag) as u16);
        let Some(port) = (0..64u16).map(|i| 16384 + (offset.wrapping_add(i) & 0x7fff))
            .find(|port| !occupied(peer, *port)) else {
            self.record(event);
            return Err(Decision::Drop);
        };
        self.next_port = Some(port - 16384 + 1);
        event.code = FlowEvent::NEW;
        if self.unanswered.len() == HISTORY { self.unanswered.pop_front(); }
        self.unanswered.push_back((event, now.saturating_add(15_000)));
        self.record(event);
        Ok((lease.slot, Translation { peer, port, opener, server: None, event, replied: false, reused: false }))
    }
}
