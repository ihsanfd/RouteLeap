// SPDX-License-Identifier: AGPL-3.0-only
//! Fixed-size messages carried only by the authenticated supervisor pipes.
use std::{io, net::Ipv4Addr};

pub(crate) const SLOTS: usize = 2048;
const MAX_NAME: usize = 253;
pub(crate) const COMMAND: u8 = 11;
pub(crate) const REQUEST_LEN: usize = 12 + MAX_NAME;
const MASK_BYTES: usize = SLOTS / 8;
const SIGNAL_START: usize = 2 * MASK_BYTES + 8;
const LABEL_START: usize = SIGNAL_START + 21 + MAX_NAME;
pub(crate) const FEEDBACK_LEN: usize = LABEL_START + MAX_NAME;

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
        Ok(())
    }
    pub(crate) fn decode(buf: &[u8]) -> io::Result<Self> {
        let signal = match buf[SIGNAL_START] {
            0 | 255 => None,
            reason @ (1..=4 | 7 | 9..=11) => Some(Signal {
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
                let label = std::str::from_utf8(&buf[LABEL_START..])
                    .map_err(|_| io::ErrorKind::InvalidData)?.trim_end_matches('\0');
                if !valid_application(label) {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                Some(label.to_owned())
            },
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
    Add(u16, String, u64),
    Associate(u16, u64),
    Map(u16, Ipv4Addr, u32, u64),
    Remove(u16),
    Direct(Ipv4Addr, u32, u64),
    Reset,
    Exclude(u16),
    AppException(String, bool),
    ManualApp([u8; 32], bool),
    Repair(Option<u16>),
    Learning(bool),
}
impl Change {
    pub(crate) fn encode(&self) -> io::Result<[u8; REQUEST_LEN]> {
        let mut b = [0; REQUEST_LEN];
        b[0] = COMMAND;
        let (op, slot, value) = match self {
            Self::Poll => (0, 0, 0),
            Self::ManualApp(hash, enabled) => {
                b[12..44].copy_from_slice(hash);
                (11, u16::from(*enabled), 0)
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
            Self::Remove(slot) => (5, *slot, 0),
            Self::Direct(ip, ttl, tag) => {
                b[12..20].copy_from_slice(&tag.to_le_bytes());
                (6, 0, u64::from(ip.to_bits()) | (u64::from(*ttl) << 32))
            }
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
        let slot = u16::from_le_bytes(b[2..4].try_into().unwrap());
        if slot as usize >= SLOTS {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let value = u64::from_le_bytes(b[4..12].try_into().unwrap());
        let tag = u64::from_le_bytes(b[12..20].try_into().unwrap());
        let ip = Ipv4Addr::from_bits(value as u32);
        let public = crate::client_hello::public(ip.into()) && !super::known_block_page(ip.into());
        match b[1] {
            0 => Ok(Self::Poll),
            11 if slot <= 1 && value == 0 && b[44..].iter().all(|&v| v == 0) =>
                Ok(Self::ManualApp(b[12..44].try_into().unwrap(), slot == 1)),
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
            4 if public && (1..=60).contains(&(value >> 32)) => {
                Ok(Self::Map(slot, ip, (value >> 32) as u32, tag))
            }
            5 => Ok(Self::Remove(slot)),
            6 if slot == 0 && public && (1..=86_400).contains(&(value >> 32)) => {
                Ok(Self::Direct(ip, (value >> 32) as u32, tag))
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
