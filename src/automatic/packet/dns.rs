// SPDX-License-Identifier: AGPL-3.0-only
//! Passive, bounded A-record evidence. No socket, send path or exported names.
use super::Tuple;
use crate::automatic::known_block_page;
use std::net::IpAddr;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Key {
    interface: u64,
    tuple: Tuple,
    id: u16,
    target: usize,
}

#[derive(Default)]
pub(in crate::automatic) struct Observations {
    pending: [Option<(Key, u64)>; 16],
    pub(in crate::automatic) counts: [u32; 2],
}

// The existing fixed diagnostic counters stay separate from the optional
// session-local learning path. Never interpret a dot inside a wire label.
#[cfg(all(windows, feature = "dev-live"))]
pub(super) fn dynamic_question(msg: &[u8]) -> Option<(String, usize)> {
    let mut pos = 12;
    let mut name = String::new();
    loop {
        let n = usize::from(*msg.get(pos)?);
        pos += 1;
        if n == 0 {
            break;
        }
        if n > 63 || name.len() + n > 253 {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        let label = msg.get(pos..pos + n)?;
        if label.contains(&b'.') {
            return None;
        }
        name.push_str(std::str::from_utf8(label).ok()?);
        pos += n;
    }
    name.make_ascii_lowercase();
    (msg.get(pos..pos + 4)? == [0, 1, 0, 1]
        && crate::client_hello::valid_name(name.as_bytes())
        && crate::automatic::bridge::exact(&name))
    .then_some((name, pos + 4))
}

fn word(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}

// Require an uncompressed question. Compare in place; never retain arbitrary
// queries, or accept a substring/suffix as an approved name.
fn question(body: &[u8]) -> Option<(usize, &[u8])> {
    crate::automatic::DIAGNOSTIC_HOSTS
        .iter()
        .enumerate()
        .find_map(|(target, host)| {
            let mut rest = body;
            for label in host.as_bytes().split(|c| *c == b'.') {
                let (&size, tail) = rest.split_first()?;
                if usize::from(size) != label.len()
                    || !tail.get(..label.len())?.eq_ignore_ascii_case(label)
                {
                    return None;
                }
                rest = &tail[label.len()..];
            }
            Some((target, rest.strip_prefix(&[0, 0, 1, 0, 1])?))
        })
}

// Only direct IN A answers for the question count. Alias chains, unsolicited
// records, truncation and unknown compression are not evidence of redirection.
fn answers(body: &[u8], mut rest: &[u8], count: u16) -> Option<bool> {
    if !(1..=32).contains(&count) {
        return None;
    }
    let qname = &body[..body.len() - rest.len() - 4];
    let mut blocked = false;
    for _ in 0..count {
        rest = rest
            .strip_prefix(&[0xc0, 0x0c])
            .or_else(|| rest.strip_prefix(qname))?;
        let record = rest.get(..14)?;
        if record[..4] != [0, 1, 0, 1] || record[8..10] != [0, 4] {
            return None;
        }
        let addr = IpAddr::from([record[10], record[11], record[12], record[13]]);
        if !crate::client_hello::public(addr) {
            return None;
        }
        blocked |= known_block_page(addr);
        rest = &rest[14..];
    }
    Some(blocked)
}

impl Observations {
    pub(super) fn expire(&mut self, now: u64) {
        for slot in &mut self.pending {
            if slot.is_some_and(|(_, end)| end <= now) {
                *slot = None;
            }
        }
    }

    pub(super) fn observe(
        &mut self,
        now: u64,
        interface: u64,
        tuple: Tuple,
        outbound: bool,
        msg: &[u8],
    ) {
        if !(17..=1232).contains(&msg.len())
            || tuple.local.port() < 1024
            || word(&msg[4..]) != 1
            || (msg[2] & 0x80 != 0) == outbound
            || word(&msg[2..]) & 0x7a4f != 0
        {
            return;
        }
        let Some((target, rest)) = question(&msg[12..]) else {
            return;
        };
        let key = Key {
            interface,
            tuple,
            id: word(msg),
            target,
        };
        self.expire(now);
        let current = self
            .pending
            .iter()
            .position(|s| s.is_some_and(|(k, _)| k == key));
        if outbound {
            if current.is_none()
                && word(&msg[6..]) == 0
                && let Some(slot) = self.pending.iter_mut().find(|s| s.is_none())
            {
                *slot = Some((key, now.saturating_add(3000)));
            }
        } else if let Some(index) = current {
            self.pending[index] = None;
            if let Some(blocked) = answers(&msg[12..], rest, word(&msg[6..])) {
                self.counts[0] = self.counts[0].saturating_add(1);
                self.counts[1] = self.counts[1].saturating_add(u32::from(blocked));
            }
        }
    }
}
