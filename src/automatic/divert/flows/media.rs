// SPDX-License-Identifier: AGPL-3.0-only
//! Passive IPv4 measurements only. Never used for routing or authorization.
use super::{Tuple, owner, parse};
use crate::automatic::{bridge::MEDIA_COUNTS, packet::discovery_ssrc};

const LIMIT: usize = 64;
const IDLE: u64 = 30_000;
type Identity = (u32, u64, u32);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::automatic::divert) enum Path {
    TunnelOut,
    TunnelIn,
    DirectOut,
    DirectIn,
}

struct Attribution {
    tuple: Tuple,
    until: u64,
    identity: Option<Identity>,
    discord: bool,
}

struct Discovery {
    tuple: Tuple,
    owner: Identity,
    lane: usize,
    ssrc: u32,
    started: u64,
    responded: bool,
}

struct Stream {
    tuple: Tuple,
    owner: Identity,
    path: Path,
    ssrc: u32,
    seq: u16,
    clock: u32,
    consecutive: u8,
    last: u64,
    // RFC 3550 interarrival jitter in 48 kHz ticks, scaled by 16.
    jitter: u64,
}

pub(in crate::automatic::divert) struct Media {
    // Only transient stream identifiers and fixed-size counters, never audio.
    owners: Vec<Attribution>,
    discoveries: Vec<Discovery>,
    streams: Vec<Stream>,
    last_second: [Option<u64>; 4],
    pub(in crate::automatic::divert) counts: [u32; MEDIA_COUNTS],
}

impl Default for Media {
    fn default() -> Self {
        Self {
            owners: Vec::new(),
            discoveries: Vec::new(),
            streams: Vec::new(),
            last_second: [None; 4],
            counts: [0; MEDIA_COUNTS],
        }
    }
}

// These are recognizable headers, not proof of a codec or decoded speech.
fn rtp(data: &[u8]) -> Option<(u8, u32, u16, u32)> {
    if data.len() < 33 || data[0] >> 6 != 2 {
        return None;
    }
    let pt = data[1] & 0x7f;
    if !(96..=127).contains(&pt) || (192..=223).contains(&data[1]) {
        return None;
    }
    let header = 12 + 4 * usize::from(data[0] & 15) + if data[0] & 0x10 != 0 { 4 } else { 0 };
    if data.len() <= header + 20 {
        return None;
    }
    let ssrc = u32::from_be_bytes(data[8..12].try_into().ok()?);
    (ssrc != 0).then(|| {
        (
            pt,
            ssrc,
            u16::from_be_bytes([data[2], data[3]]),
            u32::from_be_bytes(data[4..8].try_into().unwrap()),
        )
    })
}

fn rtcp(data: &[u8]) -> bool {
    if data.len() < 8 || data[0] >> 6 != 2 || !(192..=223).contains(&data[1]) {
        return false;
    }
    let len = (usize::from(u16::from_be_bytes([data[2], data[3]])) + 1) * 4;
    len >= 8 && len <= data.len()
}

impl Media {
    fn attribution(&mut self, now: u64, tuple: Tuple) -> &Attribution {
        self.owners.retain(|a| now < a.until);
        if let Some(i) = self.owners.iter().position(|a| a.tuple == tuple) {
            return &self.owners[i];
        }
        let identity = owner::identify(tuple);
        let discord = identity.is_some_and(owner::discord);
        if self.owners.len() == LIMIT {
            self.owners.swap_remove(0);
        }
        self.owners.push(Attribution {
            tuple,
            until: now + 1000,
            identity,
            discord,
        });
        self.owners.last().unwrap()
    }

    pub(in crate::automatic::divert) fn observe(&mut self, now: u64, path: Path, packet: &[u8]) {
        if packet.get(9) != Some(&17) {
            return;
        }
        let Some(p) = parse(packet) else { return };
        let data = &packet[p.header + 8..];
        let outbound = matches!(path, Path::TunnelOut | Path::DirectOut);
        let header = rtp(data);
        let discovery = discovery_ssrc(data, outbound);
        let control = rtcp(data);
        if header.is_none() && discovery.is_none() && !control {
            return;
        }
        let source = (p.src, p.source_port).into();
        let destination = (p.dst, p.destination_port).into();
        let (local, remote) = if outbound {
            (source, destination)
        } else {
            (destination, source)
        };
        let tuple = Tuple {
            local,
            remote,
            protocol: 17,
        };
        if !crate::client_hello::public(tuple.remote.ip()) {
            return;
        }
        self.discoveries
            .retain(|d| now.saturating_sub(d.started) < IDLE);
        self.streams.retain(|s| now.saturating_sub(s.last) < IDLE);
        let i = path as usize;
        let lane = i / 2;
        let attribution = self.attribution(now, tuple);
        let identity = attribution.identity;
        let discord = attribution.discord;
        // A missing inbound owner lookup may use only a recent outbound
        // discovery or confirmed stream on the same tuple and path lane.
        let owner = if identity.is_none() && !outbound {
            self.discoveries
                .iter()
                .find(|d| d.tuple == tuple && d.lane == lane)
                .map(|d| d.owner)
                .or_else(|| {
                    self.streams
                        .iter()
                        .find(|s| {
                            s.tuple == tuple && s.path as usize / 2 == lane && s.consecutive >= 3
                        })
                        .map(|s| s.owner)
                })
        } else if discord {
            identity
        } else {
            None
        };
        let Some(owner) = owner else {
            if identity.is_none() && header.is_some_and(|h| h.0 == 120) {
                self.counts[12 + usize::from(!outbound)] += 1;
            }
            return;
        };
        if let Some(ssrc) = discovery {
            self.counts[8 + i] += 1;
            if outbound {
                if let Some(d) = self.discoveries.iter_mut().find(|d| {
                    d.tuple == tuple && d.lane == lane && d.ssrc == ssrc && d.owner == owner
                }) {
                    // Preserve the first request time across retransmissions.
                    if d.responded {
                        d.started = now;
                        d.responded = false;
                    }
                } else {
                    if self.discoveries.len() == LIMIT {
                        self.discoveries.swap_remove(0);
                    }
                    self.discoveries.push(Discovery {
                        tuple,
                        owner,
                        lane,
                        ssrc,
                        started: now,
                        responded: false,
                    });
                }
            } else if let Some(d) = self.discoveries.iter_mut().find(|d| {
                d.tuple == tuple
                    && d.lane == lane
                    && d.ssrc == ssrc
                    && d.owner == owner
                    && !d.responded
            }) {
                d.responded = true;
                self.counts[38 + i] = self.counts[38 + i]
                    .saturating_add(now.saturating_sub(d.started).min(u64::from(u32::MAX)) as u32);
                self.counts[42 + i] = self.counts[42 + i].saturating_add(1);
            }
            return;
        }
        if control {
            self.counts[22 + i] = self.counts[22 + i].saturating_add(1);
            return;
        }
        let Some((pt, ssrc, seq, clock)) = header else {
            return;
        };
        if pt != 120 {
            self.counts[18 + i] = self.counts[18 + i].saturating_add(1);
            return;
        }
        self.counts[14 + i] += 1;
        let Some(s) = self
            .streams
            .iter_mut()
            .find(|s| s.tuple == tuple && s.owner == owner && s.path == path && s.ssrc == ssrc)
        else {
            if self.streams.len() == LIMIT {
                self.streams.swap_remove(0);
            }
            self.streams.push(Stream {
                tuple,
                owner,
                path,
                ssrc,
                seq,
                clock,
                consecutive: 1,
                last: now,
                jitter: 0,
            });
            return;
        };
        let step = seq.wrapping_sub(s.seq);
        if step == 0 {
            return;
        }
        if step >= 0x8000 {
            if s.consecutive >= 3 {
                self.counts[30 + i] = self.counts[30 + i].saturating_add(1);
            }
            return;
        }
        let ticks = clock.wrapping_sub(s.clock);
        let elapsed = now.saturating_sub(s.last);
        s.seq = seq;
        s.clock = clock;
        s.last = now;
        if step > 64 || ticks == 0 || ticks > 48_000 * 30 || !ticks.is_multiple_of(120) {
            s.consecutive = 1;
            s.jitter = 0;
            return;
        }
        s.consecutive = s.consecutive.saturating_add(1);
        if s.consecutive < 3 {
            return;
        }
        self.counts[i] += if s.consecutive == 3 { 3 } else { 1 };
        self.counts[26 + i] = self.counts[26 + i].saturating_add(u32::from(step - 1));
        let delta = (elapsed.saturating_mul(48) as i64 - i64::from(ticks)).unsigned_abs();
        s.jitter = s
            .jitter
            .saturating_add(delta)
            .saturating_sub((s.jitter + 8) / 16);
        // Sum rounded jitter in microseconds and samples, allowing an average.
        let micros = s.jitter.saturating_mul(1000) / (16 * 48);
        self.counts[34 + i] =
            self.counts[34 + i].saturating_add(micros.min(u64::from(u32::MAX)) as u32);
        self.counts[46 + i] = self.counts[46 + i].saturating_add(1);
        let second = now / 1000;
        if self.last_second[i] != Some(second) {
            self.counts[4 + i] += 1;
            self.last_second[i] = Some(second);
        }
    }
}
