// SPDX-License-Identifier: AGPL-3.0-only
//! Only an explicit port-unreachable quoting an observed public QUIC Initial
//! can suppress one matching retransmission. No decryption, timers or probes.
use super::Scope;

const WINDOW: u64 = 3_000;
const CAP: usize = 32;
pub const PREFIX: usize = 64;


#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Path {
    pub interface: u64,
    pub compartment: u32,
    pub family: u16,
    pub local_port: u16,
    pub local: [u8; 16],
    pub remote: [u8; 16],
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Initial {
    version: u32,
    destination_len: u8,
    source_len: u8,
    ids: [u8; 40],
    size: u16,
}

impl Path {
    // Only ordinary, tokenless, non-coalesced v1/v2 Initials. The packet
    // number and low bits of the first byte are protected and never compared.
    fn initial(&self, bytes: &[u8], size: u16) -> Option<Initial> {
        let [p, q, 1, 187, a, b, _, _, flags, v, w, x, y, d, rest @ ..] = bytes.get(..PREFIX)?
        else {
            return None;
        };
        if !(1208..=1480).contains(&size)
            || size != u16::from_be_bytes([*a, *b])
            || u16::from_be_bytes([*p, *q]) != self.local_port
            || !(8..=20).contains(d)
        {
            return None;
        }
        let version = u32::from_be_bytes([*v, *w, *x, *y]);
        if !matches!((version, flags & 0xf0), (1, 0xc0) | (0x6b33_43cf, 0xd0)) {
            return None;
        }
        let (dcid, rest) = rest.split_at_checked(*d as usize)?;
        let (s, rest) = rest.split_first()?;
        if *s > 20 {
            return None;
        }
        let (scid, rest) = rest.split_at_checked(*s as usize)?;
        let [0, high @ 0x40..=0x7f, low, ..] = rest else {
            return None;
        };
        let length = u16::from_be_bytes([high & 0x3f, *low]);
        if length + 18 + u16::from(*d) + u16::from(*s) != size {
            return None;
        }
        let mut ids = [0; 40];
        for (out, byte) in ids.iter_mut().zip(dcid.iter().chain(scid)) {
            *out = *byte;
        }
        Some(Initial {
            version,
            destination_len: *d,
            source_len: *s,
            ids,
            size,
        })
    }

    // WFP indicates the inner IP header. Reject truncated quotations, IPv4
    // fragments/options, IPv6 extension chains and errors from intermediaries.
    fn quotation(&self, kind: u16, code: u16, packet: &[u8]) -> Option<Initial> {
        let (udp, size) = match (self.family, kind, code) {
            (4, 3, 3) => {
                let (header, udp) = packet.split_at_checked(20)?;
                let [0x45, _, a, b, _, _, 0 | 0x40, 0, _, 17, ..] = header else {
                    return None;
                };
                if header.get(12..16)? != self.local.get(..4)?
                    || header.get(16..20)? != self.remote.get(..4)?
                {
                    return None;
                }
                (udp, u16::from_be_bytes([*a, *b]).checked_sub(20)?)
            }
            (6, 1, 4) => {
                let (header, udp) = packet.split_at_checked(40)?;
                let [0x60..=0x6f, _, _, _, a, b, 17, ..] = header else {
                    return None;
                };
                if header.get(8..24)? != self.local || header.get(24..40)? != self.remote {
                    return None;
                }
                (udp, u16::from_be_bytes([*a, *b]))
            }
            _ => return None,
        };
        self.initial(udp, size)
    }
}

#[derive(Clone, Copy)]
struct Attempt {
    id: u64,
    path: Path,
    until: u64,
    first: Option<Initial>,
    rejected: bool,
}

pub struct Pool {
    slots: [Option<Attempt>; CAP],
    occupied: u32,
    pub blocked: u32,
}

#[derive(Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Action {
    Pass,
    Observe,
    Block,
}

impl Pool {
    pub const fn new() -> Self {
        Self {
            slots: [None; CAP],
            occupied: 0,
            blocked: 0,
        }
    }

    pub fn expire(&mut self, now: u64) {
        if self.occupied == 0 {
            return;
        }
        for slot in &mut self.slots {
            if slot.is_some_and(|item| now >= item.until) {
                *slot = None;
                self.occupied -= 1;
            }
        }
    }

    // A slot belongs to one WFP flow, not to all connections to a CDN IP.
    // The adapter admits only the controller's logon, outbound UDP/443.
    pub fn open(&mut self, scope: &Scope, path: &Path, id: u64, now: u64) -> u16 {
        if self.occupied as usize == CAP
            || id == 0
            || scope.port != 443
            || !scope.eligible()
            || path.interface != scope.interface
            || path.compartment != scope.compartment
            || path.family != scope.family
            || path.remote != scope.address
            || path.local_port == 0
            || path.local == [0; 16]
        {
            return 0;
        }
        for (i, slot) in self.slots.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(Attempt {
                    id,
                    path: *path,
                    until: now.saturating_add(WINDOW),
                    first: None,
                    rejected: false,
                });
                self.occupied += 1;
                return i as u16 + 1;
            }
        }
        0
    }

    pub(crate) fn rejected(&self, now: u64) -> impl Iterator<Item = (Path, u64)> + '_ {
        self.slots
            .iter()
            .flatten()
            .filter_map(move |a| (a.rejected && now < a.until).then_some((a.path, a.until)))
    }

    pub fn close(&mut self, index: u16, id: u64) {
        if let Some(slot) = self.slots.get_mut(index.wrapping_sub(1) as usize)
            && slot.is_some_and(|a| a.id == id)
        {
            *slot = None;
            self.occupied -= 1;
        }
    }

    pub fn error(&mut self, path: &Path, now: u64, kind: u16, code: u16, packet: &[u8]) {
        if self.occupied == 0 {
            return;
        }
        let Some(initial) = path.quotation(kind, code, packet) else {
            return;
        };
        let mut matches = self
            .slots
            .iter_mut()
            .flatten()
            .filter(|a| now < a.until && a.path == *path && a.first == Some(initial));
        if let Some(first) = matches.next() {
            first.rejected = true;
            for other in matches {
                // An ambiguity can also appear after a previous error.
                first.rejected = false;
                other.rejected = false;
            }
        }
    }

    // No sample means a reply, ambiguous packet or lost attribution. Any of
    // those revokes the entire decision; silence alone can never arm it.
    pub fn datagram(
        &mut self,
        index: u16,
        id: u64,
        now: u64,
        sample: Option<(&Path, &[u8], u16)>,
    ) -> Action {
        let Some(Some(a)) = self.slots.get_mut(index.wrapping_sub(1) as usize) else {
            return Action::Pass;
        };
        if a.id != id {
            return Action::Pass;
        }
        let mut action = Action::Pass;
        if now < a.until
            && let Some((path, bytes, size)) = sample
            && *path == a.path
            && let Some(initial) = path.initial(bytes, size)
        {
            match a.first {
                None => {
                    a.first = Some(initial);
                    return Action::Observe;
                }
                Some(first) if first == initial && a.rejected => {
                    // A second client may have begun between the error and
                    // this repeat. Do not act on a now-ambiguous quotation.
                    if !self.slots.iter().flatten().any(|other| {
                        other.id != id
                            && now < other.until
                            && other.path == *path
                            && other.first == Some(initial)
                    }) {
                        self.blocked = self.blocked.saturating_add(1);
                        action = Action::Block;
                    }
                }
                _ => {}
            }
        }
        self.close(index, id);
        action
    }
}
