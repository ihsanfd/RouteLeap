// SPDX-License-Identifier: AGPL-3.0-only
//! Discord-format IP discovery only. No RTP, probing, address translation or replay.
use super::{Ip, Tuple, ip, number, transport_tuple};
use std::net::IpAddr;

const WINDOW: u64 = 5_000;
const GAP: u64 = 250;
const EF: u8 = 46;
type Owner = (u32, u64, u32);

#[derive(Clone, Copy)]
struct Attempt {
    tuple: Tuple,
    interface: u64,
    owner: Owner,
    ssrc: u32,
    expires: u64,
    stage: Stage,
}

#[derive(Clone, Copy)]
enum Stage {
    First(u64),
    Armed(u64),
    ObserveOnly,
    Answered,
}

#[derive(Default)]
pub(in crate::automatic) struct Discovery {
    slots: [Option<Attempt>; 4],
    pub(in crate::automatic) requests: u32,
    pub(in crate::automatic) replies: u32,
    pub(in crate::automatic) adjusted: u32,
}

// Only read the external address to check its syntax. Never keep it or the port.
fn parse(ip: &Ip<'_>, outbound: bool) -> Option<(Tuple, u32)> {
    let data = ip.packet.get(ip.header..)?;
    if ip.protocol != 17 || data.len() != 82 || data[4..6] != [0, 82] {
        return None;
    }
    let p = &data[8..];
    let tuple = transport_tuple(ip, outbound)?;
    if tuple.remote.port() < 1024 || !crate::client_hello::public(tuple.remote.ip().to_canonical())
    {
        return None;
    }
    Some((tuple, discovery_ssrc(p, outbound)?))
}

pub(in crate::automatic) fn discovery_ssrc(p: &[u8], outbound: bool) -> Option<u32> {
    if p.len() != 74 || p[..4] != [0, if outbound { 1 } else { 2 }, 0, 70] {
        return None;
    }
    let ssrc = number(&p[4..8]);
    if ssrc == 0 {
        return None;
    }
    if outbound {
        if p[8..].iter().any(|&x| x != 0) {
            return None;
        }
    } else {
        let address = &p[8..72];
        let end = address.iter().position(|&x| x == 0)?;
        if p[72..] == [0, 0] || address[end..].iter().any(|&x| x != 0) {
            return None;
        }
        std::str::from_utf8(&address[..end])
            .ok()?
            .parse::<IpAddr>()
            .ok()?;
    }
    Some(ssrc)
}

fn expedited(ip: &Ip<'_>) -> bool {
    let traffic_class = if ip.header == 20 {
        ip.packet[1]
    } else {
        (ip.packet[0] << 4) | (ip.packet[1] >> 4)
    };
    traffic_class >> 2 == EF
}

impl Discovery {
    pub(super) fn invalidate(&mut self) {
        self.slots.fill(None);
    }

    pub(in crate::automatic) fn expire(&mut self, now: u64) {
        for slot in &mut self.slots {
            if slot.is_some_and(|s| now >= s.expires) {
                *slot = None;
            }
        }
    }

    pub(in crate::automatic) fn armed(
        &self,
        now: u64,
    ) -> impl Iterator<Item = (Tuple, u64, u64)> + '_ {
        self.slots.iter().flatten().filter_map(move |s| {
            (now < s.expires && matches!(s.stage, Stage::Armed(_))).then_some((
                s.tuple,
                s.interface,
                s.expires,
            ))
        })
    }

    pub(super) fn observe(
        &mut self,
        now: u64,
        interface: u64,
        outbound: bool,
        ip: &Ip<'_>,
        identify: &mut impl FnMut(Tuple) -> Option<Owner>,
    ) {
        let Some((tuple, ssrc)) = parse(ip, outbound) else {
            return;
        };
        let existing = self
            .slots
            .iter_mut()
            .flatten()
            .find(|s| now < s.expires && s.tuple == tuple && s.interface == interface);
        if let Some(s) = existing {
            if matches!(s.stage, Stage::Answered) {
                return;
            }
            if s.ssrc != ssrc || identify(tuple) != Some(s.owner) {
                // An ambiguous socket or a new conversation cancels this window.
                s.stage = Stage::Answered;
                return;
            }
            if !outbound {
                self.replies = self.replies.saturating_add(1);
                s.stage = Stage::Answered;
            } else if !expedited(ip) {
                s.stage = Stage::ObserveOnly;
            } else if let Stage::First(first) = s.stage
                && now >= first.saturating_add(GAP)
            {
                s.stage = Stage::Armed(now);
            }
            return;
        }
        if !outbound {
            return;
        }
        let Some(slot) = self
            .slots
            .iter_mut()
            .find(|s| s.is_none_or(|s| now >= s.expires))
        else {
            return;
        };
        let Some(owner) = identify(tuple) else {
            return;
        };
        *slot = Some(Attempt {
            tuple,
            interface,
            ssrc,
            owner,
            expires: now.saturating_add(WINDOW),
            stage: if expedited(ip) {
                Stage::First(now)
            } else {
                Stage::ObserveOnly
            },
        });
        self.requests = self.requests.saturating_add(1);
    }

    // Called only on a held outgoing copy. Never act from the passive observer.
    pub(in crate::automatic) fn retry(
        &mut self,
        now: u64,
        interface: u64,
        bytes: &[u8],
        output: &mut [u8],
        identify: impl FnOnce(Tuple) -> Option<Owner>,
    ) -> Option<usize> {
        let ip = ip(bytes)?;
        let (tuple, ssrc) = parse(&ip, true)?;
        let s = self
            .slots
            .iter_mut()
            .flatten()
            .find(|s| now < s.expires && s.tuple == tuple && s.interface == interface)?;
        let Stage::Armed(second) = s.stage else {
            return None;
        };
        if s.ssrc != ssrc || identify(tuple) != Some(s.owner) || !expedited(&ip) {
            s.stage = Stage::ObserveOnly;
            return None;
        }
        if now < second.saturating_add(GAP) {
            return None;
        }
        s.stage = Stage::ObserveOnly;
        let out = output.get_mut(..bytes.len())?;
        out.copy_from_slice(bytes);
        // Preserve ECN, IPv6 flow label and every transport byte. Repair the
        // IPv4 checksum at handoff; never mutate the original on any error.
        if ip.header == 20 {
            out[1] &= 3;
        } else {
            out[0] &= 0xf0;
            out[1] &= 0x3f;
        }
        Some(out.len())
    }
}
