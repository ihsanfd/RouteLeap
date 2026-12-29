// SPDX-License-Identifier: AGPL-3.0-only
//! Aggregate counters only. No disk store, hostnames, endpoints or timestamps.
use super::{State, tr};
use crate::daily::Snapshot;
use std::{collections::VecDeque, fmt::Write, time::{Duration, Instant}};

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

const WINDOW: Duration = Duration::from_secs(5 * 60);

#[derive(Clone, Copy, Default)]
struct Counts {
    tx: u64,
    rx: u64,
    drops: u64,
    reconnects: u32,
}

impl Counts {
    fn add(&mut self, other: Self) {
        self.tx = self.tx.saturating_add(other.tx);
        self.rx = self.rx.saturating_add(other.rx);
        self.drops = self.drops.saturating_add(other.drops);
        self.reconnects = self.reconnects.saturating_add(other.reconnects);
    }
}

// Keep deltas, not cumulative totals. Coalesce paint/timer samples in the same
// second; the five minute rows are relative to the last sample, not the clock.
#[derive(Default)]
struct Window {
    samples: VecDeque<(Instant, Counts)>,
}

impl Window {
    fn sample(&mut self, now: Instant, delta: Counts) {
        while self.samples.front().is_some_and(|(t, _)| now.duration_since(*t) >= WINDOW) {
            self.samples.pop_front();
        }
        if let Some((t, counts)) = self.samples.back_mut()
            && now.duration_since(*t) < Duration::from_secs(1)
        {
            counts.add(delta);
        } else {
            self.samples.push_back((now, delta));
        }
    }

    fn summary(&self, end: Instant) -> [Option<Counts>; 5] {
        let mut minutes = [None; 5];
        for &(time, delta) in &self.samples {
            let age = end.duration_since(time).as_secs() / 60;
            if let Some(row) = minutes.get_mut(age as usize) {
                row.get_or_insert_with(Counts::default).add(delta);
            }
        }
        minutes
    }
}

#[derive(Default)]
pub(super) struct History {
    generation: Option<u64>,
    totals: Counts,
    current: Window,
    previous: Option<(Instant, [Option<Counts>; 5])>,
}

impl History {
    pub(super) fn update(&mut self, view: Snapshot) {
        self.sample(view, Instant::now());
    }

    fn sample(&mut self, view: Snapshot, now: Instant) {
        if self.previous.as_ref().is_some_and(|(end, _)| now.duration_since(*end) >= WINDOW) {
            self.previous = None;
        }
        // A nested native prompt can return an older snapshot after a retry.
        if self.generation.is_some_and(|g| view.generation.wrapping_sub(g) > u64::MAX / 2) {
            return;
        }
        let active = view.state == State::Active;
        if self.generation != Some(view.generation) {
            // Between panel ticks the worker can go straight from Active to
            // Active in another generation. Never subtract across that edge.
            self.freeze(now);
            self.generation = Some(view.generation);
            self.totals = Counts::default();
        }
        if !active && self.current.samples.is_empty() {
            return;
        }
        let s = view.session;
        let old = self.totals;
        // An empty heartbeat can transiently clear a worker's counters. Only
        // a generation boundary resets our baseline, not a missing sample.
        let delta = Counts {
            tx: s.tx.saturating_sub(old.tx),
            rx: s.rx.saturating_sub(old.rx),
            drops: s.drops.saturating_sub(old.drops),
            reconnects: s.reconnects.saturating_sub(old.reconnects),
        };
        self.totals.add(delta);
        // After a long sleep there is no way to assign the gap to a minute.
        if self.current.samples.back().is_some_and(|(t, _)| now.duration_since(*t) >= WINDOW) {
            self.current.samples.clear();
        } else {
            self.current.sample(now, delta);
        }
        if !active {
            self.freeze(now);
        }
    }

    fn freeze(&mut self, end: Instant) {
        if let Some(&(last, _)) = self.current.samples.back() {
            if end.duration_since(last) < WINDOW {
                self.previous = Some((end, self.current.summary(end)));
            }
            self.current.samples.clear();
        }
    }

    pub(super) fn describe(&self, out: &mut String) {
        self.describe_at(out, Instant::now());
    }

    fn describe_at(&self, out: &mut String, now: Instant) {
        let mut section = |label: &str, minutes: &[Option<Counts>; 5]| {
            if minutes.iter().all(Option::is_none) { return; }
            let _ = write!(out, "\n\n{label}\n{}", tr(
                "Dakika önce · Trafik / Düşen / Yeniden bağlantı",
                "Minutes before · Traffic / Drops / Reconnects",
            ));
            for (i, row) in minutes.iter().enumerate().rev() {
                if let Some(p) = row {
                    let _ = write!(out, "\n{i}–{}  ·  {} / {} / {}", i + 1,
                        bytes(p.tx.saturating_add(p.rx)), p.drops, p.reconnects);
                }
            }
        };
        section(tr("Etkin oturum", "Current session"), &self.current.summary(now));
        if let Some((end, minutes)) = &self.previous
            && now.duration_since(*end) < WINDOW
        {
            section(tr("Son kopmadan önce", "Before last disconnect"), minutes);
        }
    }
}
