// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded packet policy. The WinDivert worker serializes state transitions.
use crate::client_hello;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub mod quic;

const LEASE_MS: u64 = 5_000;
const RESET_MS: u64 = 5_000;
const RETRY_MS: u64 = 10_000;
const COOLDOWN_MS: u64 = 30_000;

// The process creation time prevents a reused PID from inheriting an entry.
#[repr(C)]
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub pid: u64,
    pub incarnation: u64,
    pub interface: u64,
    pub compartment: u32,
    pub port: u16,
    pub family: u16,
    pub address: [u8; 16],
}

impl Scope {
    fn eligible(self) -> bool {
        let ip = match self.family {
            4 => {
                let [a, b, c, d, ..] = self.address;
                IpAddr::V4(Ipv4Addr::new(a, b, c, d))
            }
            6 => IpAddr::V6(Ipv6Addr::from(self.address)).to_canonical(),
            _ => return false,
        };
        self.pid > 4
            && self.interface != 0
            && self.compartment != 0
            && self.port != 0
            && client_hello::public(ip)
    }
}

#[repr(C)]
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Name([u8; 254]);

impl Name {
    pub fn parse(record: &[u8]) -> Option<(Self, usize)> {
        let (sni, split) = client_hello::automatic(record)?;
        let mut result = Self([0; 254]);
        for (slot, byte) in result.0.iter_mut().zip(sni) {
            *slot = byte.to_ascii_lowercase();
        }
        Some((result, split))
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Key {
    scope: Scope,
    name: Name,
}

#[derive(Clone, Copy)]
struct Entry {
    key: Key,
    reset_order: u64,
    until: u64,
    armed: bool,
}

#[derive(PartialEq)]
enum Phase {
    New,
    Parsing,
    AwaitingReset,
    DirectCheck,
    Reading(usize),
    Prepared(usize),
    Done,
}

pub struct Flow {
    generation: u64,
    opened: u64,
    deadline: u64,
    key: Key,
    phase: Phase,
}

pub struct Policy {
    lease: u64,
    generation: u64,
    order: u64,
    resets: u32,
    retries: u32,
    retired: u32,
    pub quic: quic::Pool,
    used: usize,
    entries: [Option<Entry>; 128],
}

impl Policy {
    pub const fn new() -> Self {
        Self {
            lease: 0,
            generation: 0,
            order: 0,
            resets: 0,
            retries: 0,
            retired: 0,
            quic: quic::Pool::new(),
            used: 0,
            entries: [None; 128],
        }
    }

    pub fn invalidate(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.quic.expire(u64::MAX);
        for slot in self.entries.iter_mut().take(self.used) {
            *slot = None;
        }
        self.used = 0;
    }

    pub fn clear(&mut self) {
        self.invalidate();
        self.resets = 0;
        self.retries = 0;
        self.retired = 0;
        self.quic.blocked = 0;
    }

    pub fn start(&mut self, now: u64) {
        self.clear();
        self.lease = now.saturating_add(LEASE_MS);
    }

    pub fn stop(&mut self) {
        self.lease = 0;
        self.clear();
    }

    pub fn active(&self, now: u64) -> bool {
        now < self.lease
    }

    // The passive cleanup timer is advisory. Per-packet decisions always
    // enforce the original deadline, even when the timer is delayed.
    pub fn remaining(&self, now: u64) -> u32 {
        self.lease.saturating_sub(now).min(LEASE_MS) as u32
    }

    pub fn heartbeat(&mut self, now: u64) -> bool {
        if now >= self.lease {
            self.stop();
            return false;
        }
        self.lease = now.saturating_add(LEASE_MS);
        true
    }

    pub fn stats(&mut self, now: u64) -> [u32; 5] {
        self.quic.expire(now);
        let mut pending = 0;
        let mut used = 0;
        for (index, slot) in self.entries.iter_mut().take(self.used).enumerate() {
            if let Some(entry) = slot {
                if now >= entry.until {
                    *slot = None;
                } else {
                    used = index + 1;
                    pending += u32::from(entry.armed);
                }
            }
        }
        self.used = used;
        [
            self.resets,
            self.retries,
            pending,
            self.quic.blocked,
            self.retired,
        ]
    }

    // Packet interception is permitted only while an exact ticket exists.
    pub(crate) fn armed(&self, now: u64) -> impl Iterator<Item = (Scope, u64)> + '_ {
        self.entries[..self.used]
            .iter()
            .flatten()
            .filter_map(move |e| (e.armed && now < e.until).then_some((e.key.scope, e.until)))
    }

    pub fn open(&self, now: u64, scope: Scope) -> Option<Flow> {
        if !self.active(now) || !scope.eligible() {
            return None;
        }
        Some(Flow {
            generation: self.generation,
            opened: self.order,
            deadline: 0,
            key: Key {
                scope,
                name: Name([0; 254]),
            },
            phase: Phase::New,
        })
    }

    fn current(&self, flow: &Flow, now: u64) -> bool {
        now < self.lease && flow.generation == self.generation
    }

    // Only an inbound, empty TCP reset directly following a whole ordinary
    // ClientHello is a candidate. Even a single reply byte ends observation.
    pub fn event(&mut self, flow: &mut Flow, now: u64, first_send: bool, reset: bool) -> bool {
        let phase = core::mem::replace(&mut flow.phase, Phase::Done);
        if !self.current(flow, now) {
            return false;
        }
        if phase == Phase::New && first_send {
            flow.phase = Phase::Parsing;
            return true;
        }
        if phase == Phase::AwaitingReset && reset && now < flow.deadline {
            self.resets = self.resets.saturating_add(1);
            let mut free = None;
            for (index, slot) in self.entries.iter_mut().enumerate() {
                match slot {
                    Some(entry) if now < entry.until => {
                        if entry.key == flow.key {
                            return false;
                        }
                    }
                    _ if free.is_none() => free = Some((index, slot)),
                    _ => {}
                }
                if index >= self.used {
                    break;
                }
            }
            if let Some((index, slot)) = free {
                self.used = self.used.max(index + 1);
                self.order = self.order.wrapping_add(1);
                *slot = Some(Entry {
                    key: flow.key,
                    reset_order: self.order,
                    until: now.saturating_add(RETRY_MS),
                    armed: true,
                });
            }
        }
        false
    }

    // WDK constants are checked in stream.h. Classify under the policy lock:
    // 0 = pass and detach, 1 = inspect greeting, 2 = copy ServerHello prefix.
    pub fn indication(&mut self, flow: &mut Flow, now: u64, flags: u32, len: usize) -> u32 {
        const RECEIVE: u32 = 0x01;
        const ABORT: u32 = 0x08;
        const PUSH: u32 = 0x10;
        const SEND: u32 = 0x1_0000;
        const NODELAY: u32 = 0x4_0000;
        if flags & !PUSH != RECEIVE || len < 47 {
            let send = flags & !NODELAY == SEND && (9..=16_389).contains(&len);
            let reset = flags == (RECEIVE | ABORT) && len == 0;
            return u32::from(self.event(flow, now, send, reset));
        }
        // Claim before copying outside the lock. A reset racing the copy
        // is no longer a reset before the first server byte.
        let phase = core::mem::replace(&mut flow.phase, Phase::Done);
        if self.used == 0 || now >= flow.deadline || !self.current(flow, now) {
            return 0;
        }
        // A miss at parse time remains a miss until another reset inserts
        // a key. Unrelated entries need neither a copy nor a second scan.
        match phase {
            Phase::DirectCheck => (),
            Phase::AwaitingReset if flow.opened != self.order => (),
            _ => return 0,
        }
        for (index, slot) in self.entries.iter().take(self.used).enumerate() {
            if let Some(entry) = slot
                && now < entry.until
                && (phase != Phase::DirectCheck || entry.reset_order == flow.opened)
                && entry.key == flow.key
            {
                flow.opened = entry.reset_order;
                flow.phase = Phase::Reading(index);
                return 2;
            }
        }
        0
    }

    pub fn reply(&mut self, flow: &mut Flow, now: u64, prefix: &[u8], bytes: usize) {
        let Phase::Reading(index) = core::mem::replace(&mut flow.phase, Phase::Done) else {
            return;
        };
        if self.current(flow, now)
            && now < flow.deadline
            && client_hello::server_hello_size(prefix).is_some_and(|size| bytes >= size)
            && let Some(slot) = self.entries.get_mut(index)
            && slot
                .as_ref()
                .is_some_and(|e| now < e.until && e.reset_order == flow.opened)
        {
            *slot = None;
            self.retired = self.retired.saturating_add(1);
            while self.used != 0 && self.entries.get(self.used - 1).is_some_and(Option::is_none) {
                self.used -= 1;
            }
        }
    }

    // 0: pass and detach, 1: pass and wait for one indication, 2: try to
    // replace just this record. A competing flow opened before the reset
    // cannot spend a ticket, even if its first bytes arrived later.
    pub fn parsed(&mut self, flow: &mut Flow, now: u64, name: &Name) -> u32 {
        if flow.phase != Phase::Parsing || !self.current(flow, now) {
            return 0;
        }
        flow.key.name = *name;
        for (index, slot) in self.entries.iter_mut().take(self.used).enumerate() {
            if let Some(entry) = slot
                && now < entry.until
                && entry.key == flow.key
            {
                if !entry.armed || flow.opened < entry.reset_order {
                    flow.phase = Phase::DirectCheck;
                    flow.opened = entry.reset_order;
                    flow.deadline = now.saturating_add(RESET_MS);
                    return 1;
                }
                // Reserve once. Building the replacement happens outside
                // the lock and can race pause, exit or a direct success.
                entry.armed = false;
                flow.phase = Phase::Prepared(index);
                flow.deadline = entry.until;
                flow.opened = entry.reset_order;
                return 2;
            }
        }
        flow.phase = Phase::AwaitingReset;
        flow.opened = self.order;
        flow.deadline = now.saturating_add(RESET_MS);
        1
    }

    // The final handoff is irrevocable. Keep the original record on any
    // mismatch; a newer retry on the same endpoint cannot revive an old one.
    pub fn dispatch(&mut self, flow: &mut Flow, now: u64) -> bool {
        let Phase::Prepared(index) = core::mem::replace(&mut flow.phase, Phase::Done) else {
            return false;
        };
        if self.current(flow, now)
            && now < flow.deadline
            && let Some(Some(entry)) = self.entries.get_mut(index)
            && entry.reset_order == flow.opened
            && !entry.armed
        {
            entry.until = now.saturating_add(COOLDOWN_MS);
            self.retries = self.retries.saturating_add(1);
            return true;
        }
        false
    }
}
