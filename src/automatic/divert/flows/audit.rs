// SPDX-License-Identifier: AGPL-3.0-only
//! Ephemeral, passive evidence for explicitly registered controller sockets.
use super::{Tuple, parse};
use std::net::{IpAddr, Ipv6Addr};

const TTL: u64 = 30_000;
#[derive(Clone, Copy)]
struct Entry {
    peer: IpAddr,
    port: u16,
    until: u64,
    socket: Option<(Tuple, u32)>,
    bits: u8,
    ambiguous: bool,
}
#[derive(Default)]
pub(in crate::automatic::divert) struct Audit([Option<Entry>; 4]);

fn packet(bytes: &[u8]) -> Option<(Tuple, u8, u32)> {
    if bytes.first()? >> 4 == 4 {
        let p = parse(bytes)?;
        if p.protocol != 6 { return None; }
        return Some((Tuple { local: (p.src, p.source_port).into(),
            remote: (p.dst, p.destination_port).into(), protocol: 6 }, p.flags,
            u32::from_be_bytes(bytes[p.header + 4..p.header + 8].try_into().ok()?)));
    }
    if bytes.len() < 60 || bytes[0] >> 4 != 6 || bytes[6] != 6
        || usize::from(u16::from_be_bytes([bytes[4], bytes[5]])) + 40 != bytes.len() { return None; }
    let h = usize::from(bytes[52] >> 4) * 4;
    if h < 20 || 40 + h > bytes.len() { return None; }
    let local = Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[8..24]).ok()?);
    let remote = Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[24..40]).ok()?);
    Some((Tuple { local: (local, u16::from_be_bytes([bytes[40], bytes[41]])).into(),
        remote: (remote, u16::from_be_bytes([bytes[42], bytes[43]])).into(), protocol: 6 },
        bytes[53], u32::from_be_bytes(bytes[44..48].try_into().ok()?)))
}
impl Audit {
    pub fn change(&mut self, index: u8, endpoint: Option<(IpAddr, u16)>, now: u64) -> u32 {
        let i = usize::from(index);
        let previous = self.0[i].take();
        if let Some((peer, port)) = endpoint {
            let conflict = self.0.iter().flatten().any(|e| e.until > now && e.peer == peer && e.port == port);
            if conflict {
                for e in self.0.iter_mut().flatten().filter(|e| e.peer == peer && e.port == port) {
                    e.ambiguous = true;
                }
            }
            self.0[i] = Some(Entry { peer, port, until: now.saturating_add(TTL), socket: None, bits: 0, ambiguous: conflict });
            0
        } else {
            previous.filter(|e| e.until > now && !e.ambiguous).map_or(0, |e| {
                (u32::from(e.bits & 1 != 0) << (8 + i)) |
                (u32::from(e.bits & 2 != 0) << (12 + i)) |
                (u32::from(e.bits & 4 != 0) << (16 + i))
            })
        }
    }
    pub fn matches(&self, bytes: &[u8], now: u64, outbound: bool) -> bool {
        if self.0.iter().all(Option::is_none) { return false; }
        let Some((mut tuple, _, _)) = packet(bytes) else { return false };
        if !outbound { std::mem::swap(&mut tuple.local, &mut tuple.remote); }
        tuple.remote.port() == 443 && self.0.iter().flatten().any(|e|
            e.until > now && e.peer == tuple.remote.ip() && e.port == tuple.local.port())
    }
    pub fn record(&mut self, bytes: &[u8], now: u64, controller: (u32, u64),
                  identify: impl FnOnce(Tuple) -> Option<(u32, u64, u32)>, bit: u8) {
        if self.0.iter().all(Option::is_none) { return; }
        let Some((tuple, flags, seq)) = packet(bytes) else { return };
        if tuple.remote.port() != 443 || !self.0.iter().flatten().any(|e|
            e.until > now && e.peer == tuple.remote.ip() && e.port == tuple.local.port()) { return; }
        let owner = identify(tuple);
        for e in self.0.iter_mut().flatten().filter(|e| e.until > now && e.peer == tuple.remote.ip() && e.port == tuple.local.port()) {
            if owner.map(|o| (o.0, o.1)) != Some(controller) { e.ambiguous = true; continue; }
            let opening = flags & 0x17 == 2;
            match e.socket {
                None if opening => e.socket = Some((tuple, seq)),
                Some((old, old_seq)) if old != tuple || (opening && old_seq != seq) => e.ambiguous = true,
                None => continue,
                _ => (),
            }
            e.bits |= bit;
            if e.bits & 3 == 3 { e.ambiguous = true; }
        }
    }
}
