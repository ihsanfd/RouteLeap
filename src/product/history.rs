// SPDX-License-Identifier: AGPL-3.0-only
//! Aggregate counters only. No disk store, hostnames, endpoints or timestamps.
use super::{State, tr};
use crate::daily::Snapshot;
use std::{collections::VecDeque, fmt::Write, time::Instant};

pub(super) fn bytes(n: u64) -> String {
    let unit = ((n.max(1).ilog2() / 10) as usize).min(4);
    if unit == 0 {
        return format!("{n} B");
    }
    format!(
        "{:.1} {}",
        n as f64 / (1u64 << (unit * 10)) as f64,
        ["B", "KiB", "MiB", "GiB", "TiB"][unit]
    )
}

struct Period {
    end: u64,
    traffic: u64,
    drops: u64,
    reconnects: u32,
}

#[derive(Default)]
pub(super) struct History {
    started: Option<Instant>,
    periods: VecDeque<Period>,
    totals: (u64, u64, u32),
}

impl History {
    pub(super) fn update(&mut self, view: Snapshot) {
        if view.state != State::Active {
            if view.state == State::Starting {
                self.periods.clear();
            }
            self.started = None;
            return;
        }
        if self.started.is_none() {
            self.periods.clear();
            self.totals = (0, 0, 0);
        }
        let seconds = self
            .started
            .get_or_insert_with(Instant::now)
            .elapsed()
            .as_secs();
        let s = view.session;
        let traffic = s.tx.saturating_add(s.rx);
        if self
            .periods
            .back()
            .is_none_or(|p| p.end / 60 != seconds / 60)
        {
            if self.periods.len() == 5 {
                self.periods.pop_front();
            }
            self.periods.push_back(Period {
                end: seconds,
                traffic: 0,
                drops: 0,
                reconnects: 0,
            });
        }
        let p = self.periods.back_mut().unwrap();
        p.end = seconds;
        p.traffic += traffic.saturating_sub(self.totals.0);
        p.drops += s.drops.saturating_sub(self.totals.1);
        p.reconnects += s.reconnects.saturating_sub(self.totals.2);
        self.totals = (traffic, s.drops, s.reconnects);
    }

    pub(super) fn describe(&self, out: &mut String) {
        if self.periods.is_empty() {
            return;
        }
        out.push_str(tr(
            "\n\nDakika · Trafik / Düşen / Yeniden bağlantı",
            "\n\nMinute · Traffic / Drops / Reconnects",
        ));
        for p in &self.periods {
            let _ = write!(
                out,
                "\n{}  ·  {} / {} / {}",
                p.end / 60 + 1,
                bytes(p.traffic),
                p.drops,
                p.reconnects
            );
        }
    }
}
