// SPDX-License-Identifier: AGPL-3.0-only
//! One presentation for the panel, tray, notifications and session report.
use super::{Failure, Snapshot, State, failure_text, io, tr};
use std::time::SystemTime;

pub(super) fn idle(state: State) -> bool {
    matches!(state, State::Off | State::Failed)
}

pub(super) fn recovery(snapshot: Snapshot) -> bool {
    if snapshot.reconciliation == Some(false) {
        return matches!(snapshot.state, State::Off | State::Failed | State::Blocked | State::Waiting | State::Retrying);
    }
    matches!(snapshot.state, State::Blocked | State::Failed)
        && matches!(snapshot.failure, Failure::Cleanup | Failure::RollbackUnconfirmed)
}

// A retained diagnostic can outlive its failed attempt. Only promote an
// outstanding fault to the top of Home, Doctor and the session report.
pub(super) fn current_fault(snapshot: Snapshot) -> Option<Failure> {
    if recovery(snapshot) {
        return Some(match snapshot.last_error {
            Some((_, _, _, cause)) => cause,
            None if snapshot.failure == Failure::Other => Failure::RollbackUnconfirmed,
            None => snapshot.failure,
        });
    }
    if !matches!(snapshot.state, State::Failed | State::Blocked | State::Retrying | State::Waiting)
        || snapshot.error == Some(io::ErrorKind::Interrupted) {
        return None;
    }
    if snapshot.error.is_some() || snapshot.failure != Failure::Other {
        Some(snapshot.failure)
    } else {
        None
    }
}

fn paused(snapshot: Snapshot) -> bool {
    snapshot.state == State::Blocked
        && snapshot.retry_secs.is_none()
        && matches!(
            snapshot.failure,
            Failure::Access | Failure::HttpsAccess | Failure::Uncertain
        )
}

fn unscheduled(snapshot: Snapshot) -> bool {
    snapshot.wanted
        && snapshot.retry_secs.is_none()
        && matches!(
            snapshot.state,
            State::Waiting | State::Retrying | State::Blocked
        )
}

pub(super) fn can_retry(snapshot: Snapshot) -> bool {
    snapshot.wanted
        && !recovery(snapshot)
        && matches!(
            snapshot.state,
            State::Waiting | State::Retrying | State::Blocked
        )
}

pub(super) fn verified(snapshot: Snapshot) -> bool {
    snapshot.state == State::Active
        && snapshot.recent
        && snapshot.session.health.proof.is_some()
        && !issues(snapshot)
}

// Bind a click to the displayed action, including the intent to save a stop.
pub(super) fn primary(snapshot: Snapshot) -> usize {
    match snapshot.state {
        _ if recovery(snapshot) => super::RECOVER,
        State::Failed if snapshot.failure == Failure::Storage && snapshot.manually_stopped => {
            super::STOP
        }
        State::Off | State::Failed => super::TOGGLE,
        State::Blocked if snapshot.failure == Failure::Profile => super::STOP,
        _ if can_retry(snapshot) && (snapshot.state == State::Blocked || unscheduled(snapshot)) => {
            super::TRY_NOW
        }
        _ => super::STOP,
    }
}

pub(super) fn title(snapshot: Snapshot) -> String {
    let label = match snapshot.state {
        _ if recovery(snapshot) => tr("Kurtarma tamamlanamadı", "Recovery incomplete"),
        _ if paused(snapshot) => tr("Bağlantı duraklatıldı", "Connection paused"),
        _ if unscheduled(snapshot) => tr("İşlem gerekiyor", "Action required"),
        State::Off if snapshot.manually_stopped => tr("Elle durduruldu", "Stopped by user"),
        State::Off => tr("Bağlantı kapalı", "Disconnected"),
        State::Starting => tr("Bağlanıyor…", "Connecting…"),
        State::Waiting => tr("Ağ bekleniyor", "Waiting for network"),
        State::Retrying => tr("Yeniden denenecek", "Retrying in"),
        State::Active if !verified(snapshot) => tr("Tünel açık", "Tunnel open"),
        State::Active => tr("Bağlı", "Connected"),
        State::Stopping if snapshot.wanted => tr("Bağlantı kesildi", "Connection lost"),
        State::Stopping => tr("Kapatılıyor…", "Disconnecting…"),
        State::Failed if snapshot.failure == Failure::Storage => {
            tr("Tercih kaydedilemedi", "Preference not saved")
        }
        State::Blocked | State::Failed => tr("İşlem gerekiyor", "Action required"),
    };
    match (snapshot.state, snapshot.retry_secs) {
        (State::Retrying, Some(seconds)) => {
            format!("{label}{} {seconds} {}", tr(" ·", ""), tr("sn", "s"))
        }
        _ => label.to_owned(),
    }
}

fn issues(snapshot: Snapshot) -> bool {
    snapshot.session.health.problem() || snapshot.checks.problem() || snapshot.checks.mixed
}

pub(super) fn detail(snapshot: Snapshot, profile: bool, saved: bool) -> &'static str {
    match snapshot.state {
        _ if recovery(snapshot) && snapshot.failure == Failure::Storage => tr(
            "Durdurma kararı kaydedilemedi ve temizlik doğrulanamadı. İnternetimi geri getir’i seç.",
            "Stop preference not saved and cleanup unverified. Select Restore my internet.",
        ),
        _ if recovery(snapshot) => failure_text(io::ErrorKind::Other, Failure::Cleanup),
        State::Off if snapshot.checks.cleanup == Some(true) => match () {
            _ if snapshot.checks.problem()
                || snapshot.checks.mixed
                || snapshot
                    .checks
                    .internet
                    .is_some_and(|h| !h.outcome.verified()) =>
            {
                tr(
                    "Temizlik tamam · DNS veya HTTPS kontrolü başarısız. Doktor’u aç.",
                    "Cleanup complete · DNS or HTTPS check failed. Open Doctor.",
                )
            }
            _ if snapshot
                .checks
                .internet
                .is_some_and(|h| h.outcome.verified()) =>
            {
                tr(
                    "Temizlik tamam · HTTPS yanıt verdi.",
                    "Cleanup complete · HTTPS responded.",
                )
            }
            _ => tr(
                "Temizlik tamam · İnternet kontrol edilmedi. Doktor’u aç.",
                "Cleanup complete · Internet not checked. Open Doctor.",
            ),
        },
        State::Off if !profile && saved => tr(
            "Devam etmek için kayıtlı bir profil seç.",
            "Choose a saved profile to continue.",
        ),
        State::Off if !profile => tr(
            "Bağlan'ı seçerek profil oluştur veya kendi .conf dosyanı kullan.",
            "Select Connect to create a profile or use your own .conf file.",
        ),
        State::Off => tr(
            "Yalnızca ihtiyaç duyan bağlantılar tüneli kullanır.",
            "Only connections that need the tunnel will use it.",
        ),
        State::Active | State::Starting if snapshot.checks.problem() || snapshot.checks.mixed => {
            snapshot.checks.detail(super::EN.get())
        }
        State::Active | State::Starting if snapshot.session.health.problem() => {
            use routeleap::routing::Outcome;
            match snapshot.session.health.last_check.map(|c| c.outcome) {
                Some(Outcome::Dns) => tr("Tünel kontrolü: hedef çözümlenemedi. Doktor’dan Windows DNS’ini sına.",
                    "Tunnel check: target resolution failed. Test Windows DNS in Doctor."),
                Some(Outcome::Tls) => tr("Kontrol hedefinde TLS doğrulanamadı. Diğer yollar çalışabilir.",
                    "TLS check failed for one target. Other routes may still work."),
                Some(Outcome::NoPath) => tr("Son kontrol tünelden yanıt almadı. Diğer yollar çalışabilir.",
                    "No tunnel reply to the last check. Other routes may still work."),
                _ => tr("Normal internet kontrolü başarısız. Bağlantı Doktoru’nu aç.",
                    "Direct internet check failed. Open Connection Doctor."),
            }
        }
        State::Starting => tr("Ağ hizmeti ve tünel doğrulanıyor.", "Checking the network service and tunnel."),
        State::Active if !verified(snapshot) => tr("Güncel tünel doğrulaması yok. Son doğrulama aşağıda.",
            "No recent tunnel verification. See the last proof below."),
        State::Active if snapshot.checks.internet.is_some_and(|h| !h.outcome.verified()) =>
            snapshot.checks.detail(super::EN.get()),
        State::Active if snapshot.session.health.direct.is_some() =>
            tr("Tünel doğrulandı · Son doğrudan kontrol başarılı", "Tunnel verified · Last direct check passed"),
        State::Active => snapshot.checks.detail(super::EN.get()),
        State::Stopping => tr("Geçici ağ kuralları kaldırılıyor.", "Removing temporary network rules."),
        State::Waiting | State::Retrying if snapshot.failure == Failure::DnsActivation => tr(
            "DNS etkinleştirilemedi. Geçici değişiklik kalmadı; internet erişimi doğrulanmadı.",
            "DNS activation failed. No temporary changes remain; internet access not verified.",
        ),
        State::Waiting | State::Retrying if snapshot.failure == Failure::Profile => tr(
            "Seçili profil bekleniyor. Başka bir profile geçilmeyecek.",
            "Waiting for the selected profile. No other profile will be used.",
        ),
        State::Waiting | State::Retrying if unscheduled(snapshot) && snapshot.failure == Failure::Other => tr(
            "Yeni deneme planlanmadı. Ağ bağlantısını kontrol et.", "No retry scheduled. Check the network connection.",
        ),
        State::Waiting | State::Retrying if snapshot.error.is_none() && snapshot.failure == Failure::Other => tr(
            "Bağlantı otomatik olarak yeniden denenecek.", "The connection will be retried automatically.",
        ),
        State::Waiting | State::Retrying | State::Blocked | State::Failed => {
            failure_text(snapshot.error.unwrap_or(io::ErrorKind::Other), snapshot.failure)
        }
    }
}

pub(super) fn action(snapshot: Snapshot, profile: bool, saved: bool) -> &'static str {
    match primary(snapshot) {
        super::RECOVER => super::restore::label(false, false),
        super::TRY_NOW => tr("Şimdi dene", "Try now"),
        super::TOGGLE if !profile && saved => tr("Profillerim", "My profiles"),
        super::TOGGLE => tr("Bağlan", "Connect"),
        _ => match snapshot.state {
            State::Failed => tr("Durdurma kararını kaydet", "Save stop preference"),
            State::Stopping if snapshot.wanted => {
                tr("Yeniden bağlanmayı iptal et", "Cancel reconnection")
            }
            State::Stopping => tr("Lütfen bekle", "Please wait"),
            State::Starting => tr("İptal et", "Cancel"),
            _ => tr("Bağlantıyı kes", "Disconnect"),
        },
    }
}

pub(super) fn timing(snapshot: Snapshot, now: SystemTime) -> String {
    let success = match snapshot.last_success {
        None => tr("yok", "none").to_owned(),
        Some(t) => match now.duration_since(t).unwrap_or_default().as_secs() {
            0..=59 => tr("az önce", "just now").to_owned(),
            n @ 60..=3599 => format!("{} {}", n / 60, tr("dk önce", "min ago")),
            n @ 3600..=86399 => format!("{} {}", n / 3600, tr("saat önce", "h ago")),
            n => format!("{} {}", n / 86400, tr("gün önce", "days ago")),
        },
    };
    let retry = match snapshot.retry_secs {
        Some(s) => format!("{s} {}", tr("sn", "s")),
        None if unscheduled(snapshot) || snapshot.state == State::Failed => {
            tr("planlanmadı", "not scheduled").to_owned()
        }
        None => "—".to_owned(),
    };
    let next = if snapshot.state == State::Blocked && snapshot.retry_secs.is_some() {
        tr("Sonraki kontrol", "Next recheck")
    } else {
        tr("Sonraki deneme", "Next retry")
    };
    format!(
        "{}: {success}  ·  {next}: {retry}",
        tr("Son tünel doğrulaması", "Last tunnel proof")
    )
}

// An outage may span several attempts. Never key its notification to the
// worker generation or to panel refreshes (e.g. after a language change).
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub(super) enum Notice {
    #[default]
    Quiet,
    Outage,
    Action,
    Cleanup,
    Recovered,
}
impl Notice {
    pub(super) fn next(self, snapshot: Snapshot) -> Self {
        match snapshot.state {
            State::Off => Self::Quiet,
            State::Stopping if !snapshot.wanted => Self::Quiet,
            State::Active if matches!(self, Self::Outage | Self::Action | Self::Cleanup) => {
                if verified(snapshot) {
                    Self::Recovered
                } else {
                    self
                }
            }
            State::Active => Self::Quiet,
            _ if recovery(snapshot) => Self::Cleanup,
            State::Blocked | State::Failed => Self::Action,
            _ if unscheduled(snapshot) => Self::Action,
            _ if !snapshot.wanted || snapshot.manually_stopped => Self::Quiet,
            _ if matches!(self, Self::Action | Self::Outage | Self::Cleanup) => self,
            _ if snapshot.outage_secs >= 60 => Self::Outage,
            _ => Self::Quiet,
        }
    }
}

pub(super) fn flow(status: Option<&str>) -> &'static str {
    match status {
        Some("tunnel") => tr("Son akış: tünel", "Last flow: tunnel"),
        Some("direct") => tr("Son akış: doğrudan", "Last flow: direct"),
        Some("pending") => tr("Doğrulama bekleniyor", "Verification pending"),
        Some("public-address") => tr("Doğrudan IP · Siteye özel adres kullanılmadı", "Direct IP · No site-specific address"),
        Some("public-reset") => tr("Doğrudan TCP sıfırlandı · Bu site için sistem DNS’ini deneyin", "Direct TCP reset · Try system DNS for this site"),
        Some("ambiguous" | "unverified") => tr(
            "Yol belirsiz · Bağımsız DNS, ECH veya belirsiz süreç kimliği hedefi gizleyebilir.",
            "Path unknown · Independent DNS, ECH or unclear process identity may hide the target.",
        ),
        _ => tr(
            "Gözlenen akış yok · Bağımsız DNS, ECH veya belirsiz süreç kimliği hedefi gizleyebilir.",
            "No observed flow · Independent DNS, ECH or unclear process identity may hide the target.",
        ),
    }
}
