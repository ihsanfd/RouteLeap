// SPDX-License-Identifier: AGPL-3.0-only
//! The user sees local application labels. The clipboard only sees an enum.
use super::{Duration, Instant, State, Status, changed, routing, state};
use crate::automatic::bridge::{Change, Observation, image_tag};

pub(super) struct AppCheck {
    key: routing::Key,
    nonce: u64,
    until: Instant,
    started: bool,
    finished: bool,
    sample: Option<Observation>,
}

impl AppCheck {
    pub(super) fn new(key: routing::Key, nonce: u64, now: Instant) -> Self {
        Self {
            key,
            nonce,
            until: now + Duration::from_secs(60),
            started: false,
            finished: false,
            sample: None,
        }
    }

    fn update(&mut self, sample: Observation, now: Instant) -> bool {
        if self.finished
            || !self.started
            || sample.nonce != self.nonce
            || now >= self.until
            || self.sample == Some(sample)
        {
            return false;
        }
        self.sample = Some(sample);
        true
    }

    fn command(&mut self, now: Instant) -> Option<Change> {
        if self.finished {
            return None;
        }
        if now >= self.until {
            self.finished = true;
            return Some(Change::Observe(self.nonce, None));
        }
        if self.started {
            return None;
        }
        self.started = true;
        Some(Change::Observe(
            self.nonce,
            Some((self.key.hash?, image_tag(&self.key.name))),
        ))
    }

    pub(super) fn text(&self, english: bool, ready: bool) -> String {
        let tr = |tr, en| if english { en } else { tr };
        let state = if self.finished {
            tr("Gözlem bitti", "Observation complete")
        } else {
            tr("Gözlem sürüyor · 60 sn", "Observing · 60 s")
        };
        let observed = match self.sample {
            None if !self.finished => tr("Henüz örnek yok", "Waiting for evidence").to_owned(),
            None
            | Some(Observation {
                uncertain: true, ..
            }) => tr("Eşleşme belirsiz", "Identity uncertain").to_owned(),
            Some(o) if !o.running => {
                tr("Uygulama çalışmıyor", "Application not running").to_owned()
            }
            Some(o) => {
                let path = match (o.direct, o.tunnel) {
                    (true, true) => tr("Karma", "Mixed"),
                    (true, false) => tr("Doğrudan", "Direct"),
                    (false, true) => tr("Tünel", "Tunnel"),
                    _ => tr("Trafik görülmedi", "No traffic observed"),
                };
                let status = |sent, received| match (sent, received) {
                    (0, 0) => tr("Trafik görülmedi", "No traffic observed"),
                    (0, _) => tr("Eşleşme belirsiz", "Identity uncertain"),
                    (_, 0) => tr("Yanıt gözlenmedi", "No reply observed"),
                    _ => tr("Çift yönlü", "Bidirectional"),
                };
                format!(
                    "{path}\r\nTCP: {} · UDP: {}",
                    status(o.tcp_out, o.tcp_in),
                    status(o.udp_out, o.udp_in)
                )
            }
        };
        let health = if ready {
            tr("Tünel hazır", "Tunnel ready")
        } else {
            tr("Genel TLS doğrulanmadı", "General TLS not verified")
        };
        let preferred = tr("Tercih: Tünel · Gözlenen", "Preferred: Tunnel · Observed");
        let unconfirmed = tr(
            "Uygulama işlevi ve ses kalitesi kullanıcı tarafından doğrulanmadı.",
            "Application functionality and voice quality have not been confirmed by the user.",
        );
        format!(
            "{health} · {state}\r\n{}\r\n{preferred}: {observed}\r\n{unconfirmed}",
            self.key.label()
        )
    }
}

impl State {
    pub(super) fn stop_observation(&mut self) {
        if let Some(check) = self.observation.take() {
            if check.started && !check.finished {
                self.stop = Some(check.nonce);
            }
            self.status = Status::Cancelled;
        }
    }

    fn accept(&mut self, sample: Observation, now: Instant) -> bool {
        let Some(check) = self.observation.as_mut() else {
            return false;
        };
        if !check.update(sample, now) {
            return false;
        }
        // Transport counters cannot clear an application-level TLS/HTTP warning.
        true
    }
}

pub fn observing() -> bool {
    state()
        .observation
        .as_ref()
        .is_some_and(|check| !check.finished)
}

pub fn cancel_observation() {
    state().stop_observation();
    changed();
}

pub(crate) fn observation_command() -> Option<Change> {
    let mut s = state();
    if let Some(nonce) = s.stop.take() {
        return Some(Change::Observe(nonce, None));
    }
    let check = s.observation.as_mut()?;
    let cmd = check.command(Instant::now())?;
    if check.finished {
        s.status = Status::Observed;
        changed();
    }
    Some(cmd)
}

pub(crate) fn sample(sample: Observation) {
    if state().accept(sample, Instant::now()) {
        changed();
    }
}
