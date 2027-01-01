// SPDX-License-Identifier: AGPL-3.0-only
//! Fixed-size messages carried only by the authenticated supervisor pipes.
use crate::routing::AppRule;
use std::{io, net::{IpAddr, Ipv4Addr, Ipv6Addr}};

pub(crate) const SLOTS: usize = 2048;
const MAX_NAME: usize = 253;
pub(crate) const COMMAND: u8 = 11;
pub(crate) const REQUEST_LEN: usize = 12 + MAX_NAME;
const MASK_BYTES: usize = SLOTS / 8;
const SIGNAL_START: usize = 2 * MASK_BYTES + 8;
const LABEL_START: usize = SIGNAL_START + 21 + MAX_NAME;
const HASH_START: usize = LABEL_START + MAX_NAME;
const OBS_START: usize = HASH_START + 65;
const FLOW_START: usize = OBS_START + 25;
const ALIAS_START: usize = FLOW_START + 19;
pub(crate) const FEEDBACK_LEN: usize = ALIAS_START + 17;

// No host, address, PID, process name or content in flow telemetry.
// Bits 0..7: protocol, 8..15: family, 16..23: lease seconds, 24..27:
// source, 28..31: rule (controller), 32..47: owner, 48..63: flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FlowEvent {
    pub code: u8,
    pub slot: u16,
    pub tag: u64,
    pub detail: u64,
}
impl FlowEvent {
    pub const NEW: u8 = 1;
    pub const RESPONSE: u8 = 2;
    pub const REUSED: u8 = 3;
    pub const DIRECT: u8 = 4;
    pub const RENEW: u8 = 5;
    pub const AMBIGUOUS: u8 = 6;
    pub const UNVERIFIED: u8 = 7;
    pub const RESET: u8 = 8;
    pub const DIRECT_RESPONSE: u8 = 9;
    pub const DIRECT_REUSE: u8 = 10;
    pub const DIRECT_RESET: u8 = 11;
    // Local journal only: the controller binds these signals to a current rule.
    pub const PUBLIC_ADDRESS: u8 = 12;
    pub const PUBLIC_RESET: u8 = 13;

    pub fn anonymous(&self) -> bool {
        matches!(self.code, Self::DIRECT | Self::DIRECT_RESPONSE | Self::DIRECT_REUSE | Self::DIRECT_RESET)
    }
}

fn put_ip(bytes: &mut [u8], ip: IpAddr) {
    match ip {
        IpAddr::V4(ip) => {
            bytes[0] = 4;
            bytes[1..5].copy_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            bytes[0] = 6;
            bytes[1..17].copy_from_slice(&ip.octets());
        }
    }
}

fn get_ip(bytes: &[u8]) -> io::Result<IpAddr> {
    match bytes[0] {
        4 if bytes[5..17] == [0; 12] =>
            Ok(Ipv4Addr::from(<[u8; 4]>::try_from(&bytes[1..5]).unwrap()).into()),
        6 => Ok(Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[1..17]).unwrap()).into()),
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

// A lookup accelerator only: admission requires the canonical SHA-256 digest,
// PID, process creation time and authenticated logon. No path crosses the pipe.
pub(crate) fn image_tag(name: &str) -> u64 {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let mut h = DefaultHasher::new();
    name.hash(&mut h);
    h.finish()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Observation {
    pub nonce: u64,
    pub running: bool,
    pub uncertain: bool,
    pub direct: bool,
    pub tunnel: bool,
    pub tcp_out: u32,
    pub tcp_in: u32,
    pub udp_out: u32,
    pub udp_in: u32,
}

pub(crate) fn valid_application(name: &str) -> bool {
    name.len() <= MAX_NAME && name.trim() == name
        && name.strip_suffix(".exe").is_some_and(|stem| !stem.is_empty())
        && !name.chars().any(|c| c.is_control() || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|'))
}

pub(crate) fn exact(name: &str) -> bool {
    let Some((_, tld)) = name.rsplit_once('.') else {
        return false;
    };
    name.len() <= MAX_NAME
        && tld.bytes().any(|c| c.is_ascii_lowercase())
        && !matches!(
            tld,
            "local"
                | "localhost"
                | "internal"
                | "localdomain"
                | "intranet"
                | "corp"
                | "example"
                | "lan"
                | "home"
                | "arpa"
                | "invalid"
                | "onion"
                | "test"
        )
        && name.split('.').all(|s| {
            (1..=63).contains(&s.len())
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
}

#[derive(PartialEq, Eq)]
pub(crate) struct Signal {
    pub name: String,
    pub app: u64,
    pub ip: Ipv4Addr,
    pub reason: u8,
    pub at: u64,
}
impl Signal {
    // 12 is reserved for a controller-local comparison (early TLS EOF).
    pub const PUBLIC_RESET: u8 = 13;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SlotMask([u64; SLOTS / 64]);
impl Default for SlotMask {
    fn default() -> Self { Self([0; SLOTS / 64]) }
}
impl SlotMask {
    pub(crate) fn contains(&self, slot: usize) -> bool {
        slot < SLOTS && self.0[slot / 64] & (1u64 << (slot % 64)) != 0
    }
    pub(crate) fn insert(&mut self, slot: usize) {
        if slot < SLOTS { self.0[slot / 64] |= 1u64 << (slot % 64); }
    }
    pub(crate) fn remove(&mut self, slot: usize) {
        if slot < SLOTS { self.0[slot / 64] &= !(1u64 << (slot % 64)); }
    }
    pub(crate) fn count_ones(&self) -> u32 {
        self.0.iter().map(|word| word.count_ones()).sum()
    }
    pub(crate) fn union(&mut self, other: &Self) {
        for (a, b) in self.0.iter_mut().zip(other.0) { *a |= b; }
    }
    fn encode(&self, out: &mut [u8]) {
        for (word, bytes) in self.0.iter().zip(out.as_chunks_mut::<8>().0) {
            *bytes = word.to_le_bytes();
        }
    }
    fn decode(bytes: &[u8]) -> Self {
        let mut result = Self::default();
        for (word, bytes) in result.0.iter_mut().zip(bytes.as_chunks::<8>().0) {
            *word = u64::from_le_bytes(*bytes);
        }
        result
    }
}

#[derive(Default, PartialEq, Eq)]
pub(crate) struct Feedback {
    pub active: SlotMask,
    pub installed: SlotMask,
    pub probes: u32,
    pub promoted: u32,
    pub signal: Option<Signal>,
    pub app_label: Option<String>,
    pub app_hash: Option<[u8; 32]>,
    pub app_root: Option<[u8; 32]>,
    pub observation: Option<Observation>,
    pub flow: Option<FlowEvent>,
    pub alias: Option<IpAddr>,
    pub conflict: bool,
}
impl std::fmt::Debug for Feedback {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Feedback")
            .field("rules", &self.installed.count_ones())
            .field("promoted", &self.promoted)
            .finish_non_exhaustive()
    }
}

fn decode_name(bytes: &[u8]) -> io::Result<&str> {
    let len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let text = std::str::from_utf8(&bytes[..len]).map_err(|_| io::ErrorKind::InvalidData)?;
    if !exact(text) || bytes[len..].iter().any(|&b| b != 0) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(text)
}
impl Feedback {
    pub(crate) fn encode(&self, buf: &mut [u8]) -> io::Result<()> {
        buf[FLOW_START..].fill(0);
        if let Some(event) = self.flow {
            buf[FLOW_START] = event.code;
            buf[FLOW_START + 1..FLOW_START + 3].copy_from_slice(&event.slot.to_le_bytes());
            buf[FLOW_START + 3..FLOW_START + 11].copy_from_slice(&event.tag.to_le_bytes());
            buf[FLOW_START + 11..ALIAS_START].copy_from_slice(&event.detail.to_le_bytes());
        }
        if let Some(ip) = self.alias {
            put_ip(&mut buf[ALIAS_START..], ip);
        }
        self.active.encode(&mut buf[..MASK_BYTES]);
        self.installed.encode(&mut buf[MASK_BYTES..2 * MASK_BYTES]);
        buf[2 * MASK_BYTES..2 * MASK_BYTES + 4].copy_from_slice(&self.probes.to_le_bytes());
        buf[2 * MASK_BYTES + 4..SIGNAL_START].copy_from_slice(&self.promoted.to_le_bytes());
        // Map replies never carry a passive signal (only Poll can do so).
        buf[SIGNAL_START] = if self.conflict { 255 } else { 0 };
        if let Some(s) = &self.signal {
            if !exact(&s.name) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            buf[SIGNAL_START] = s.reason;
            buf[SIGNAL_START + 1..SIGNAL_START + 9].copy_from_slice(&s.app.to_le_bytes());
            buf[SIGNAL_START + 9..SIGNAL_START + 13].copy_from_slice(&s.ip.octets());
            buf[SIGNAL_START + 13..SIGNAL_START + 21].copy_from_slice(&s.at.to_le_bytes());
            buf[SIGNAL_START + 21..SIGNAL_START + 21 + s.name.len()].copy_from_slice(s.name.as_bytes());
            if let Some(label) = self.app_label.as_deref().filter(|name| valid_application(name)) {
                buf[LABEL_START..LABEL_START + label.len()].copy_from_slice(label.as_bytes());
            }
        }
        if let Some(hash) = self.app_hash {
            buf[HASH_START] |= 1;
            buf[HASH_START + 1..HASH_START + 33].copy_from_slice(&hash);
        }
        if let Some(root) = self.app_root {
            buf[HASH_START] |= 2;
            buf[HASH_START + 33..OBS_START].copy_from_slice(&root);
        }
        if let Some(o) = self.observation {
            buf[OBS_START] = 1 | (u8::from(o.running) << 1) | (u8::from(o.uncertain) << 2)
                | (u8::from(o.direct) << 3) | (u8::from(o.tunnel) << 4);
            buf[OBS_START + 1..OBS_START + 9].copy_from_slice(&o.nonce.to_le_bytes());
            for (i, count) in [o.tcp_out, o.tcp_in, o.udp_out, o.udp_in].iter().enumerate() {
                buf[OBS_START + 9 + i * 4..OBS_START + 13 + i * 4].copy_from_slice(&count.to_le_bytes());
            }
        }
        Ok(())
    }
    pub(crate) fn decode(buf: &[u8]) -> io::Result<Self> {
        let signal = match buf[SIGNAL_START] {
            0 | 255 => None,
            reason @ (1..=4 | 7 | 9..=11 | Signal::PUBLIC_RESET) => Some(Signal {
                name: decode_name(&buf[SIGNAL_START + 21..LABEL_START])?.to_owned(),
                reason,
                app: u64::from_le_bytes(buf[SIGNAL_START + 1..SIGNAL_START + 9].try_into().unwrap()),
                ip: Ipv4Addr::from(<[u8; 4]>::try_from(&buf[SIGNAL_START + 9..SIGNAL_START + 13]).unwrap()),
                at: u64::from_le_bytes(buf[SIGNAL_START + 13..SIGNAL_START + 21].try_into().unwrap()),
            }),
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        Ok(Self {
            signal,
            app_label: if buf[LABEL_START] == 0 {
                None
            } else {
                let label = std::str::from_utf8(&buf[LABEL_START..HASH_START])
                    .map_err(|_| io::ErrorKind::InvalidData)?.trim_end_matches('\0');
                if !valid_application(label) {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                Some(label.to_owned())
            },
            app_hash: (buf[HASH_START] & 1 != 0).then(|| buf[HASH_START + 1..HASH_START + 33].try_into().unwrap()),
            app_root: (buf[HASH_START] & 2 != 0).then(|| buf[HASH_START + 33..OBS_START].try_into().unwrap()),
            observation: (buf[OBS_START] & 1 != 0).then(|| {
                let flags = buf[OBS_START];
                let count = |i: usize| {
                    let start = OBS_START + 9 + i * 4;
                    u32::from_le_bytes(buf[start..start + 4].try_into().unwrap())
                };
                Observation {
                    nonce: u64::from_le_bytes(buf[OBS_START + 1..OBS_START + 9].try_into().unwrap()),
                    running: flags & 2 != 0, uncertain: flags & 4 != 0,
                    direct: flags & 8 != 0, tunnel: flags & 16 != 0,
                    tcp_out: count(0), tcp_in: count(1), udp_out: count(2), udp_in: count(3),
                }
            }),
            flow: match buf[FLOW_START] {
                0 => None,
                code @ 1..=11 => {
                    let slot = u16::from_le_bytes(buf[FLOW_START + 1..FLOW_START + 3].try_into().unwrap());
                    let tag = u64::from_le_bytes(buf[FLOW_START + 3..FLOW_START + 11].try_into().unwrap());
                    if usize::from(slot) >= SLOTS || tag == 0 {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    Some(FlowEvent { code, slot, tag,
                        detail: u64::from_le_bytes(buf[FLOW_START + 11..ALIAS_START].try_into().unwrap()) })
                }
                _ => return Err(io::ErrorKind::InvalidData.into()),
            },
            alias: if buf[ALIAS_START] == 0 { None } else { Some(get_ip(&buf[ALIAS_START..])?) },
            conflict: buf[SIGNAL_START] == 255,
            active: SlotMask::decode(&buf[..MASK_BYTES]),
            installed: SlotMask::decode(&buf[MASK_BYTES..2 * MASK_BYTES]),
            probes: u32::from_le_bytes(buf[2 * MASK_BYTES..2 * MASK_BYTES + 4].try_into().unwrap()),
            promoted: u32::from_le_bytes(buf[2 * MASK_BYTES + 4..SIGNAL_START].try_into().unwrap()),
        })
    }
}

// One startup message; no paths or wildcard matching in the elevated process.
#[derive(Default, Clone)]
pub(crate) struct Routing {
    pub game: bool,
    pub direct: Vec<String>,
}

impl Routing {
    pub(crate) fn add(&mut self, filename: &str) -> io::Result<()> {
        let Some(stem) = filename.strip_suffix(".exe") else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        if !stem.bytes().any(|b| b.is_ascii_alphanumeric())
            || !stem.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-.".contains(&b))
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if self.direct.iter().any(|v| v == filename) {
            return Ok(());
        }
        if self.direct.iter().map(|s| s.len() + 1).sum::<usize>() + filename.len() > MAX_NAME {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.direct.push(filename.to_owned());
        Ok(())
    }
}

pub(crate) enum Change {
    Routing(Routing),
    Poll,
    Probe(u8, Option<(Ipv4Addr, u16)>),
    Probe6(u8, Option<(Ipv6Addr, u16)>),
    Audit(u8, Option<(IpAddr, u16)>),
    Add(u16, String, u64),
    Associate(u16, u64),
    Map(u16, Ipv4Addr, u32, u64),
    // Absolute GetTickCount64 deadline: IPC stalls cannot add to the proof TTL.
    Answer(u16, IpAddr, u64, u64, u8),
    Remove(u16),
    // Ordinary observations veto tunneling. Only an explicit rule supplies
    // an absolute, non-renewable-in-transit GetTickCount64 deadline.
    Direct(Ipv4Addr, u32, u64, Option<u64>),
    Direct6(Ipv6Addr, u32, u64, Option<u64>),
    RevokeDirect(u64),
    Reset,
    Exclude(u16),
    AppException(String, bool),
    Application([u8; 32], Option<AppRule>),
    ExactException([u8; 32], bool),
    Observe(u64, Option<([u8; 32], u64)>),
    Repair(Option<u16>),
    Learning(bool),
}
impl Change {
    pub(crate) fn encode(&self) -> io::Result<[u8; REQUEST_LEN]> {
        let mut b = [0; REQUEST_LEN];
        b[0] = COMMAND;
        let (op, slot, value) = match self {
            Self::Poll => (0, 0, 0),
            Self::Application(hash, rule) => {
                b[12..44].copy_from_slice(hash);
                let mode = match rule {
                    None => 0,
                    Some(AppRule::Manual) => 1,
                    Some(AppRule::Learned) => 2,
                };
                (11, mode, 0)
            }
            Self::ExactException(hash, enabled) => {
                b[12..44].copy_from_slice(hash);
                (14, u16::from(*enabled), 0)
            }
            Self::Observe(nonce, target) => {
                if let Some((hash, tag)) = target {
                    b[12..44].copy_from_slice(hash);
                    b[44..52].copy_from_slice(&tag.to_le_bytes());
                }
                (15, u16::from(target.is_some()), *nonce)
            }
            Self::Repair(slot) => (12, slot.unwrap_or(0), u64::from(slot.is_some())),
            Self::Learning(enabled) => (13, u16::from(*enabled), 0),
            Self::Reset => (8, 0, 0),
            Self::Exclude(slot) => (9, *slot, 0),
            Self::Routing(rules) => {
                let names = rules.direct.join("\n");
                b[12..].get_mut(..names.len()).ok_or(io::ErrorKind::InvalidInput)?
                    .copy_from_slice(names.as_bytes());
                (7, u16::from(rules.game), names.len() as u64)
            }
            Self::Audit(index, endpoint) => {
                if *index >= 4 { return Err(io::ErrorKind::InvalidInput.into()); }
                if let Some((ip, port)) = endpoint {
                    if *port == 0 || !crate::client_hello::public(*ip) || super::known_block_page(*ip) {
                        return Err(io::ErrorKind::InvalidInput.into());
                    }
                    put_ip(&mut b[12..29], *ip);
                    (20, u16::from(*index), u64::from(*port))
                } else {
                    (20, u16::from(*index), 0)
                }
            }
            Self::Probe(index, endpoint) => {
                if *index >= 4 {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                let value = if let Some((ip, port)) = endpoint {
                    if *port == 0
                        || !crate::client_hello::public((*ip).into())
                        || super::known_block_page((*ip).into())
                    {
                        return Err(io::ErrorKind::InvalidInput.into());
                    }
                    u64::from(ip.to_bits()) | (u64::from(*port) << 32)
                } else {
                    0
                };
                (1, u16::from(*index), value)
            }
            Self::Probe6(index, endpoint) => {
                if *index >= 4 { return Err(io::ErrorKind::InvalidInput.into()); }
                if let Some((ip, port)) = endpoint {
                    if *port == 0 || !crate::client_hello::public((*ip).into())
                        || super::known_block_page((*ip).into()) {
                        return Err(io::ErrorKind::InvalidInput.into());
                    }
                    b[12..28].copy_from_slice(&ip.octets());
                    (18, u16::from(*index), u64::from(*port))
                } else {
                    (18, u16::from(*index), 0)
                }
            }
            Self::Add(slot, name, app) => {
                if !exact(name) {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                b[12..12 + name.len()].copy_from_slice(name.as_bytes());
                (2, *slot, *app)
            }
            Self::Associate(slot, app) => (3, *slot, *app),
            Self::Map(slot, ip, ttl, tag) => {
                b[12..20].copy_from_slice(&tag.to_le_bytes());
                (4, *slot, u64::from(ip.to_bits()) | (u64::from(*ttl) << 32))
            }
            Self::Answer(slot, ip, until, tag, source) => {
                if !crate::client_hello::public(*ip) || super::known_block_page(*ip)
                    || *until == 0 || *tag == 0 || !matches!(source, 1 | 2 | 5) {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                b[12..20].copy_from_slice(&tag.to_le_bytes());
                put_ip(&mut b[20..37], *ip);
                b[37] = *source;
                (19, *slot, *until)
            }
            Self::Direct(_, ttl, tag, exception) | Self::Direct6(_, ttl, tag, exception) => {
                let ip = match self {
                    Self::Direct(ip, ..) => IpAddr::V4(*ip),
                    Self::Direct6(ip, ..) => IpAddr::V6(*ip),
                    _ => unreachable!(),
                };
                if !crate::client_hello::public(ip)
                    || super::known_block_page(ip)
                    || !(1..=86_400).contains(ttl)
                    || exception.is_some_and(|end| end == 0 || *tag == 0)
                {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                b[12..20].copy_from_slice(&tag.to_le_bytes());
                put_ip(&mut b[20..37], ip);
                if let Some(end) = exception {
                    b[37..45].copy_from_slice(&end.to_le_bytes());
                }
                (6, u16::from(exception.is_some()), u64::from(*ttl))
            }
            Self::RevokeDirect(tag) => {
                if *tag == 0 {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                (21, 0, *tag)
            }
            Self::Remove(slot) => (5, *slot, 0),
            Self::AppException(name, blocked) => {
                if !valid_application(name) {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                b[12..12 + name.len()].copy_from_slice(name.as_bytes());
                (10, u16::from(*blocked), name.len() as u64)
            }
        };
        b[1] = op;
        if usize::from(slot) >= SLOTS { return Err(io::ErrorKind::InvalidInput.into()); }
        b[2..4].copy_from_slice(&slot.to_le_bytes());
        b[4..12].copy_from_slice(&value.to_le_bytes());
        Ok(b)
    }
    pub(crate) fn decode(b: &[u8; REQUEST_LEN]) -> io::Result<Self> {
        if b[0] != COMMAND { return Err(io::ErrorKind::InvalidData.into()); }
        let change = Self::decode_inner(b)?;
        if change.encode().map_err(|_| io::ErrorKind::InvalidData)? != *b {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(change)
    }

    fn decode_inner(b: &[u8; REQUEST_LEN]) -> io::Result<Self> {
        let slot = u16::from_le_bytes(b[2..4].try_into().unwrap());
        if slot as usize >= SLOTS {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let value = u64::from_le_bytes(b[4..12].try_into().unwrap());
        let tag = u64::from_le_bytes(b[12..20].try_into().unwrap());
        let ip = Ipv4Addr::from_bits(value as u32);
        let public = crate::client_hello::public(ip.into()) && !super::known_block_page(ip.into());
        let ip6 = Ipv6Addr::from(<[u8; 16]>::try_from(&b[12..28]).unwrap());
        let public6 = crate::client_hello::public(ip6.into()) && !super::known_block_page(ip6.into());
        match b[1] {
            20 if slot < 4 && value == 0 && b[12..29].iter().all(|&v| v == 0) =>
                Ok(Self::Audit(slot as u8, None)),
            20 if slot < 4 && (1..=65535).contains(&value) =>
                Ok(Self::Audit(slot as u8, Some((get_ip(&b[12..29])?, value as u16)))),
            21 if slot == 0 && value != 0 => Ok(Self::RevokeDirect(value)),
            18 if slot < 4 && value == 0 && ip6.is_unspecified() => Ok(Self::Probe6(slot as u8, None)),
            18 if slot < 4 && public6 && (1..=65535).contains(&value) =>
                Ok(Self::Probe6(slot as u8, Some((ip6, value as u16)))),
            0 => Ok(Self::Poll),
            11 if value == 0 && b[44..].iter().all(|&v| v == 0) => {
                let rule = match slot {
                    0 => None,
                    1 => Some(AppRule::Manual),
                    2 => Some(AppRule::Learned),
                    _ => return Err(io::ErrorKind::InvalidData.into()),
                };
                Ok(Self::Application(b[12..44].try_into().unwrap(), rule))
            }
            14 if slot <= 1 && value == 0 && b[44..].iter().all(|&v| v == 0) =>
                Ok(Self::ExactException(b[12..44].try_into().unwrap(), slot == 1)),
            15 if value != 0 && slot <= 1 && b[52..].iter().all(|&v| v == 0)
                && (slot == 1 || b[12..52].iter().all(|&v| v == 0)) =>
                Ok(Self::Observe(value, (slot == 1).then(|| (b[12..44].try_into().unwrap(),
                    u64::from_le_bytes(b[44..52].try_into().unwrap()))))),
            12 if value <= 1 && (value == 1 || slot == 0) && b[12..].iter().all(|&v| v == 0) =>
                Ok(Self::Repair((value == 1).then_some(slot))),
            13 if slot <= 1 && value == 0 && b[12..].iter().all(|&v| v == 0) =>
                Ok(Self::Learning(slot == 1)),
            8 if slot == 0 && value == 0 => Ok(Self::Reset),
            9 if value == 0 => Ok(Self::Exclude(slot)),
            7 if slot <= 1 && value <= MAX_NAME as u64 => {
                let (names, tail) = b[12..].split_at(value as usize);
                if tail.iter().any(|&b| b != 0) {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                let mut rules = Routing { game: slot == 1, ..Default::default() };
                if !names.is_empty() {
                    let names = std::str::from_utf8(names).map_err(|_| io::ErrorKind::InvalidData)?;
                    for name in names.split('\n') {
                        rules.add(name)?;
                    }
                }
                Ok(Self::Routing(rules))
            }
            1 if slot < 4 && value == 0 => Ok(Self::Probe(slot as u8, None)),
            1 if slot < 4 && value >> 48 == 0 && (value >> 32) != 0 && public => {
                Ok(Self::Probe(slot as u8, Some((ip, (value >> 32) as u16))))
            }
            2 => Ok(Self::Add(slot, decode_name(&b[12..])?.to_owned(), value)),
            3 if value != 0 => Ok(Self::Associate(slot, value)),
            19 => Ok(Self::Answer(slot, get_ip(&b[20..37])?, value, tag, b[37])),
            4 if public && (1..=60).contains(&(value >> 32)) => {
                Ok(Self::Map(slot, ip, (value >> 32) as u32, tag))
            }
            5 => Ok(Self::Remove(slot)),
            6 if slot <= 1 && (1..=86_400).contains(&value) => {
                let exception =
                    (slot == 1).then(|| u64::from_le_bytes(b[37..45].try_into().unwrap()));
                match get_ip(&b[20..37])? {
                    IpAddr::V4(ip) => Ok(Self::Direct(ip, value as u32, tag, exception)),
                    IpAddr::V6(ip) => Ok(Self::Direct6(ip, value as u32, tag, exception)),
                }
            }
            10 if slot <= 1 && value > 0 && value <= MAX_NAME as u64 => {
                let (name, tail) = b[12..].split_at(value as usize);
                if tail.iter().any(|&byte| byte != 0) {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                let name = std::str::from_utf8(name).map_err(|_| io::ErrorKind::InvalidData)?;
                if !valid_application(name) {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                Ok(Self::AppException(name.to_owned(), slot == 1))
            }
            _ => Err(io::ErrorKind::InvalidInput.into()),
        }
    }
}
