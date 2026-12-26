// SPDX-License-Identifier: AGPL-3.0-only
//! Opt-in counters; no payloads or addresses leave the worker.
use super::{Tuple, owner, parse};
use crate::automatic::bridge::Observation;

type Process = (u32, u64, u32);

pub(in crate::automatic::divert) struct Watch {
    digest: [u8; 32],
    tag: u64,
    until: u64,
    next_scan: u64,
    selected: Option<Process>,
    flows: Vec<(Tuple, u64, bool)>,
    result: Observation,
}

impl Watch {
    pub(in crate::automatic::divert) fn new(
        nonce: u64,
        digest: [u8; 32],
        tag: u64,
        now: u64,
    ) -> Self {
        Self {
            digest,
            tag,
            until: now.saturating_add(60_000),
            next_scan: 0,
            selected: None,
            flows: Vec::new(),
            result: Observation {
                nonce,
                ..Default::default()
            },
        }
    }

    pub(in crate::automatic::divert) fn nonce(&self) -> u64 {
        self.result.nonce
    }

    fn process(&mut self, current: Option<Process>, ambiguous: bool) {
        if self.selected.is_some() && current != self.selected || ambiguous {
            // A process restart, PID reuse or multiple candidates cannot inherit proof.
            self.flows.clear();
            self.result = Observation {
                nonce: self.nonce(),
                uncertain: true,
                ..Default::default()
            };
        }
        self.selected = current;
        self.result.running = current.is_some();
    }

    pub(in crate::automatic::divert) fn snapshot(&mut self, now: u64) -> Observation {
        if now >= self.next_scan {
            let (current, ambiguous) = owner::observation_running(self.digest, self.tag);
            self.process(current, ambiguous);
            if now >= self.until {
                self.next_scan = u64::MAX;
                self.flows.clear();
            } else {
                self.next_scan = now.saturating_add(1_000).min(self.until);
            }
        }
        self.result
    }

    pub(in crate::automatic::divert) fn packet(
        &mut self,
        now: u64,
        interface: u64,
        bytes: &[u8],
        outbound: bool,
        tunnel: bool,
    ) {
        if now >= self.until || self.result.uncertain {
            return;
        }
        let Some(selected) = self.selected else {
            return;
        };
        let Some(p) = parse(bytes) else { return };
        let (local, remote) = if outbound {
            (
                (p.src, p.source_port).into(),
                (p.dst, p.destination_port).into(),
            )
        } else {
            (
                (p.dst, p.destination_port).into(),
                (p.src, p.source_port).into(),
            )
        };
        let tuple = Tuple {
            local,
            remote,
            protocol: p.protocol,
        };
        let flow = (tuple, interface, tunnel);
        let known = self.flows.contains(&flow);
        if !known && !outbound {
            return;
        }
        if owner::identify(tuple) != Some(selected) {
            if known {
                self.process(None, true);
            }
            return;
        }
        if !known {
            if self.flows.len() == 256 {
                self.process(None, true);
                return;
            }
            self.flows.push(flow);
        }
        // An inbound reset isn't a successful TCP exchange.
        if p.protocol == 6 && p.flags & 4 != 0 {
            return;
        }
        self.record(p.protocol, outbound, tunnel);
    }

    fn record(&mut self, protocol: u8, outbound: bool, tunnel: bool) {
        self.result.tunnel |= tunnel;
        self.result.direct |= !tunnel;
        let count = match (protocol, outbound) {
            (6, true) => &mut self.result.tcp_out,
            (6, false) => &mut self.result.tcp_in,
            (17, true) => &mut self.result.udp_out,
            (17, false) => &mut self.result.udp_in,
            _ => return,
        };
        *count = count.saturating_add(1);
    }
}
