// SPDX-License-Identifier: AGPL-3.0-only
//! Address scheduling for independent, read-free TLS handshakes. Time is monotonic.
use std::{net::IpAddr, time::Duration};

pub(super) const LIMIT: usize = 4;
const WIDTH: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Verdict {
    Verified,
    Reset,
    Closed,
    Certificate,
    Inconclusive,
    Timeout,
}

pub(super) struct Race {
    candidates: Vec<IpAddr>,
    next: usize,
    active: [Option<(IpAddr, Duration)>; WIDTH],
    width: usize,
    stagger: Duration,
    connect_delay: Duration,
    check_connect: Option<(IpAddr, Duration)>,
    start_after: Duration,
    end: Duration,
    last: Option<Verdict>,
    winner: Option<IpAddr>,
    exhausted: bool,
}

impl Race {
    /// The observed handshake is an estimate, not a timer at which to
    /// duplicate it. Leave room for jitter, but still fit the next wave.
    pub(super) fn estimated(
        peers: impl IntoIterator<Item = IpAddr>,
        budget: Duration,
        estimate: Duration,
    ) -> Self {
        let margin = (estimate / 4).max(Duration::from_millis(30));
        let stagger =
            (estimate + margin).clamp(Duration::from_millis(40), Duration::from_millis(240));
        let mut race = Self::new(peers, budget, stagger, WIDTH);
        // The estimate includes both TCP and TLS. Check for an unanswered
        // connect after roughly one round trip plus scheduling jitter. This
        // is NOT a socket timeout: the first peer can still win.
        race.connect_delay = (estimate / 2 + margin / 2)
            .clamp(Duration::from_millis(40), Duration::from_millis(110));
        race
    }

    pub(super) fn new(
        peers: impl IntoIterator<Item = IpAddr>,
        budget: Duration,
        stagger: Duration,
        width: usize,
    ) -> Self {
        let mut candidates = Vec::with_capacity(LIMIT);
        for ip in peers {
            if candidates.len() < LIMIT {
                if !candidates.contains(&ip) {
                    candidates.push(ip);
                }
            } else if ip.is_ipv4() != candidates[0].is_ipv4() {
                if candidates.iter().all(|p| p.is_ipv4() != ip.is_ipv4()) {
                    candidates[LIMIT - 1] = ip;
                }
                break;
            }
        }
        // Preserve resolver preference and put the first alternative family second.
        if let Some(first) = candidates.first()
            && let Some(i) = candidates
                .iter()
                .position(|p| p.is_ipv4() != first.is_ipv4())
        {
            candidates[1..=i].rotate_right(1);
        }
        Self {
            candidates,
            next: 0,
            active: [None; WIDTH],
            width: width.clamp(1, WIDTH),
            stagger,
            connect_delay: stagger,
            check_connect: None,
            start_after: Duration::ZERO,
            end: budget,
            last: None,
            winner: None,
            exhausted: false,
        }
    }
    pub(super) fn pending(&self) -> usize {
        self.active.iter().flatten().count()
    }
    pub(super) fn done(&self) -> bool {
        self.exhausted || self.winner.is_some()
    }
    pub(super) fn winner(&self) -> Option<IpAddr> {
        self.winner
    }
    pub(super) fn verdict(&self) -> Verdict {
        self.last.unwrap_or(Verdict::Inconclusive)
    }
    pub(super) fn deadline(&self, ip: IpAddr) -> Duration {
        self.active
            .iter()
            .flatten()
            .find(|(peer, _)| *peer == ip)
            .map_or(Duration::ZERO, |v| v.1)
    }
    pub(super) fn wake(&self) -> Duration {
        let expiry = self
            .active
            .iter()
            .flatten()
            .map(|v| v.1)
            .min()
            .unwrap_or(self.end);
        if self.next < self.candidates.len() && self.pending() < self.width {
            self.check_connect
                .map_or(self.start_after, |(_, at)| at.min(self.start_after))
                .min(expiry)
        } else {
            expiry
        }
    }
    fn expire(&mut self, elapsed: Duration) {
        if self.done() {
            return;
        }
        for slot in &mut self.active {
            if slot.is_some_and(|(_, end)| elapsed >= end) {
                *slot = None;
                self.start_after = elapsed;
                // A partial time slice is not conclusive evidence against this peer.
                self.last = Some(Verdict::Inconclusive);
            }
        }
        if elapsed >= self.end {
            self.last = Some(Verdict::Timeout);
            self.exhausted = true;
        } else if self.pending() == 0 && self.next == self.candidates.len() {
            self.exhausted = true;
        }
    }
    pub(super) fn start(
        &mut self,
        elapsed: Duration,
        connecting: impl FnOnce(IpAddr) -> bool,
    ) -> Option<IpAddr> {
        self.expire(elapsed);
        if self.done() || self.pending() >= self.width {
            return None;
        }
        if elapsed < self.start_after {
            let (ip, at) = self.check_connect?;
            if elapsed < at {
                return None;
            }
            self.check_connect = None;
            // Only a socket still inside connect() justifies an early hedge.
            // No transport evidence (or an established TCP stream) retains
            // the original handshake deadline, without another timer wake.
            if !connecting(ip) {
                return None;
            }
        }
        let Some(&ip) = self.candidates.get(self.next) else {
            self.exhausted = self.pending() == 0;
            return None;
        };
        // Reserve time only for peers that cannot fit into this wave. A full
        // pair of silent sockets must not consume the entire visit budget.
        let waves = (self.candidates.len() - self.next).div_ceil(self.width);
        let slice = (self.end - elapsed) / waves as u32;
        let end = elapsed + slice;
        *self.active.iter_mut().find(|v| v.is_none())? = Some((ip, end));
        self.next += 1;
        self.start_after = elapsed + self.stagger.min(slice - slice / 8);
        let check = elapsed + self.connect_delay;
        self.check_connect = (self.next < self.candidates.len()
            && self.pending() < self.width
            && check < self.start_after)
            .then_some((ip, check));
        Some(ip)
    }
    pub(super) fn complete(&mut self, elapsed: Duration, ip: IpAddr, verdict: Verdict) -> bool {
        self.expire(elapsed);
        let Some(slot) = self
            .active
            .iter_mut()
            .find(|v| v.is_some_and(|a| a.0 == ip))
        else {
            return false;
        };
        *slot = None;
        if verdict == Verdict::Verified {
            self.active.fill(None);
            self.winner = Some(ip);
            self.last = Some(verdict);
        } else {
            // Never convert an uncertain member of an RRset into conclusive failure.
            if !matches!(self.last, Some(Verdict::Inconclusive | Verdict::Timeout))
                && (self.last != Some(Verdict::Closed)
                    || matches!(verdict, Verdict::Inconclusive | Verdict::Timeout))
            {
                self.last = Some(verdict);
            }
            self.start_after = elapsed;
            self.exhausted = self.pending() == 0 && self.next == self.candidates.len();
        }
        true
    }
}
