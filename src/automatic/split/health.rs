// SPDX-License-Identifier: AGPL-3.0-only
//! Monotonic milliseconds. A stale handshake or one failed site never implies an outage.
use std::time::Instant;
use crate::routing::Outcome;

const CHECKS: [&str; 3] = [super::CONNECT_CHECK, "www.microsoft.com", "www.mozilla.org"];
const IDLE: u64 = 120_000;
const SILENCE: u64 = 8_000;
const SINGLE_RETRY: u64 = 30_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Verdict { Continue, Offline, Tunnel }

#[derive(Default)]
pub(super) struct Monitor {
    next: u64,
    cursor: usize,
    active: Option<usize>,
    probe_proof: Option<Instant>,
    failed: u8,
    no_path: u8,
    comparing: bool,
    previous: [u64; 2],
    silent_since: Option<u64>,
    proof: Option<Instant>,
    last_rx: u64,
}

impl Monitor {
    pub fn sample(&mut self, time: u64, bytes: [u64; 2], proof: Option<Instant>) {
        let [tx, rx] = std::mem::replace(&mut self.previous, bytes);
        if proof.is_some() && proof != self.proof {
            self.success(time, proof);
        }
        if bytes[1] > rx {
            self.last_rx = time;
            self.silent_since = None;
            if self.proof.is_some() && self.active.is_none() && !self.comparing {
                self.next = time + IDLE;
                self.failed = 0;
                self.no_path = 0;
            }
        } else if bytes[0] > tx {
            self.silent_since.get_or_insert(time);
        }
        if self.failed == 0 && self.silent_since.is_some_and(|t| time.saturating_sub(t) >= SILENCE) {
            self.next = self.next.min(time);
        }
    }

    pub fn due(&mut self, time: u64, excluded: impl Fn(&str) -> bool) -> Option<&'static str> {
        if self.active.is_some() || self.comparing || time < self.next { return None; }
        let mut eligible = 0u8;
        for (index, name) in CHECKS.iter().enumerate() {
            if !excluded(name) { eligible |= 1 << index; }
        }
        self.failed &= eligible;
        self.no_path &= eligible;
        for _ in CHECKS {
            let index = self.cursor;
            self.cursor = (index + 1) % CHECKS.len();
            if eligible & (1 << index) != 0 {
                self.active = Some(index);
                self.probe_proof = self.proof;
                return Some(CHECKS[index]);
            }
        }
        self.next = time + IDLE;
        None
    }

    pub fn name(&self) -> &'static str { CHECKS[self.active.expect("reserved connectivity probe")] }

    fn success(&mut self, time: u64, proof: Option<Instant>) {
        self.failed = 0;
        self.no_path = 0;
        self.next = time + IDLE;
        self.proof = proof;
        self.silent_since = None;
    }

    // Only an authenticated, worker-confirmed route resets the verification clock.
    pub fn result(&mut self, time: u64, status: Outcome, proof: Option<Instant>) -> bool {
        let Some(index) = self.active.take() else { return false };
        // sample() may have consumed the concurrent proof already. Compare
        // against admission, not against the last heartbeat.
        if status == Outcome::Verified || (proof.is_some() && proof != self.probe_proof) {
            self.success(time, proof);
            return false;
        }
        // Compare the latest observation of each path, not every failure
        // since startup. A newer DNS/TLS result supersedes an old silence.
        let bit = 1 << index;
        if self.failed.count_ones() >= 2 {
            self.failed = 0;
            self.no_path = 0;
        }
        let repeated = self.failed == bit;
        self.failed |= bit;
        self.no_path &= !bit;
        if status == Outcome::NoPath { self.no_path |= bit; }
        self.comparing = self.failed.count_ones() >= 2;
        // Try a different control promptly, but do not poll a sole eligible
        // name every second when all other controls are excluded.
        self.next = time + if self.comparing { 10_000 } else if repeated { SINGLE_RETRY } else { 1_000 };
        self.comparing
    }

    pub fn physical(&mut self, time: u64, healthy: bool, proof: Option<Instant>) -> Verdict {
        self.comparing = false;
        if self.failed.count_ones() < 2 || (proof.is_some() && proof != self.proof)
            || (self.last_rx != 0 && time.saturating_sub(self.last_rx) < SILENCE) {
            return Verdict::Continue;
        }
        // TLS refusal or DNS failure with a working data path is not tunnel loss.
        if self.no_path.count_ones() < 2 && self.proof.is_some() {
            // Independent DNS failures without a packet test cannot establish
            // tunnel loss. But a failed physical control plus unanswered demand
            // is an outage even when resolution failed before the TLS probe.
            return if !healthy && self.silent_since.is_some_and(|t| time.saturating_sub(t) >= SILENCE) {
                Verdict::Offline
            } else { Verdict::Continue };
        }
        if healthy { Verdict::Tunnel } else { Verdict::Offline }
    }
}
