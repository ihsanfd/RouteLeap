// SPDX-License-Identifier: AGPL-3.0-only
//! A successful tunnel route, a control target and the physical network are
//! independent observations. Never infer Windows resolver health from any of them.
use std::{sync::{LazyLock, RwLock}, time::{Duration, Instant}};
#[cfg(feature = "desktop")]
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Outcome { Verified, Dns, Tls, NoPath, DirectFailed }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Check {
    pub at: Instant,
    pub outcome: Outcome,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Connectivity {
    pub network: u64,
    pub proof: Option<Instant>,
    pub last_check: Option<Check>,
    pub direct: Option<Check>,
    pub last_failure: Option<Check>,
}

impl Connectivity {
    pub(crate) fn observe(&mut self, check: Check, direct: bool) {
        let slot = if direct { &mut self.direct } else { &mut self.last_check };
        if slot.is_some_and(|prev| prev.at > check.at) { return; }
        *slot = Some(check);
        if check.outcome == Outcome::Verified {
            if !direct { self.proof = self.proof.max(Some(check.at)); }
        } else if self.last_failure.is_none_or(|last| check.at >= last.at) {
            self.last_failure = Some(check);
        }
    }

    pub fn proven(self) -> bool {
        self.proof.is_some_and(|t| t.elapsed() < Duration::from_secs(300))
    }

    pub fn problem(self) -> bool {
        [self.last_check, self.direct].into_iter().flatten().any(|c| c.outcome != Outcome::Verified)
    }

    pub fn description(self, english: bool) -> String {
        use std::fmt::Write;
        let tr = |tr, en| if english { en } else { tr };
        let now = Instant::now();
        let mut result = format!("{} #{}", tr("Ağ oturumu", "Network session"), self.network);
        for (label, check, empty) in [
            (tr("Son tünel doğrulaması", "Last tunnel proof"), self.proof.map(|at| Check { at, outcome: Outcome::Verified }), tr("yok", "none")),
            (tr("Tünel kontrolü", "Tunnel check"), self.last_check, tr("ölçülmedi", "not measured")),
            (tr("Normal internet", "Direct internet"), self.direct, tr("ölçülmedi", "not measured")),
            (tr("Son başarısız kontrol", "Last failed check"), self.last_failure, tr("yok", "none")),
        ] {
            let _ = write!(result, "\r\n{label}: ");
            if let Some(check) = check {
                let state = match check.outcome {
                    Outcome::Verified => tr("doğrulandı", "verified"),
                    Outcome::Dns => tr("tünel hedefi çözümlenemedi", "tunnel target resolution failed"),
                    Outcome::Tls => tr("TLS doğrulanamadı", "TLS not verified"),
                    Outcome::NoPath => tr("tünel dönüşü görülmedi", "no tunnel return"),
                    Outcome::DirectFailed => tr("doğrudan kontrol başarısız", "direct check failed"),
                };
                let _ = write!(result, "{state} · {} {}", now.saturating_duration_since(check.at).as_secs(), tr("sn önce", "s ago"));
            } else {
                result.push_str(empty);
            }
        }
        result
    }
}

static CURRENT: LazyLock<RwLock<Connectivity>> = LazyLock::new(Default::default);

pub fn connectivity() -> Connectivity {
    let snapshot = *CURRENT.read().unwrap_or_else(|e| e.into_inner());
    let network = super::revisions().1;
    if snapshot.network == network { snapshot } else { Connectivity { network, ..Default::default() } }
}

#[cfg(feature = "desktop")]
pub(crate) fn publish(health: Connectivity, stop: &AtomicBool) -> bool {
    let mut current = CURRENT.write().unwrap_or_else(|e| e.into_inner());
    if stop.load(Ordering::Acquire) || super::revisions().1 != health.network { return false; }
    *current = health;
    true
}

#[cfg(feature = "desktop")]
pub fn clear_connectivity() {
    *CURRENT.write().unwrap_or_else(|e| e.into_inner()) = Connectivity::default();
}
