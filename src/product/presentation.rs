// SPDX-License-Identifier: AGPL-3.0-only
//! One presentation for the panel, tray, notifications and session report.
use super::{Failure, Snapshot, State, failure_text, io, tr};
use std::time::SystemTime;

pub(super) fn idle(state: State) -> bool {
    matches!(state, State::Off | State::Failed)
}

pub(super) fn can_retry(snapshot: Snapshot) -> bool {
    snapshot.wanted && matches!(snapshot.state, State::Waiting | State::Retrying | State::Blocked)
}

pub(super) fn title(snapshot: Snapshot) -> String {
    let label = match snapshot.state {
        State::Off if snapshot.manually_stopped => tr("Kullanıcı durdurdu", "Stopped by user"),
        State::Off => tr("Bağlantı kapalı", "Disconnected"),
        State::Starting => tr("Bağlanıyor…", "Connecting…"),
        State::Waiting => tr("Ağ bekleniyor", "Waiting for network"),
        State::Retrying => tr("Yeniden bağlanıyor", "Reconnecting"),
        State::Active if issues(snapshot) || !snapshot.recent => tr("Tünel açık", "Tunnel open"),
        State::Active => tr("Bağlı", "Connected"),
        State::Stopping if snapshot.wanted => tr("Bağlantı kesildi", "Connection lost"),
        State::Stopping => tr("Kapatılıyor…", "Disconnecting…"),
        State::Blocked | State::Failed => tr("İşlem gerekiyor", "Action required"),
    };
    match (snapshot.state, snapshot.retry_secs) {
        (State::Retrying, Some(seconds)) => format!("{label} · {seconds} {}", tr("sn", "s")),
        _ => label.to_owned(),
    }
}

fn issues(snapshot: Snapshot) -> bool {
    snapshot.session.health.problem() || snapshot.checks.problem()
}

pub(super) fn detail(snapshot: Snapshot, profile: bool, saved: bool) -> &'static str {
    match snapshot.state {
        State::Off if snapshot.checks.cleanup == Some(true) => match () {
            _ if snapshot.checks.problem() => tr("Temizlik tamam · DNS veya HTTPS sorunlu. Doktor’u aç.", "Cleanup complete · DNS or HTTPS issue. Open Doctor."),
            _ if snapshot.checks.internet.is_some_and(|h| h.outcome.verified()) && !snapshot.checks.mixed =>
                tr("Temizlik tamam · Windows DNS ve HTTPS yanıt verdi.", "Cleanup complete · Windows DNS and HTTPS responded."),
            _ => tr("Temizlik tamam · İnternet doğrulanmadı. Doktor’u aç.", "Cleanup complete · Internet not verified. Open Doctor."),
        },
        State::Off if !profile && saved => tr("Devam etmek için kayıtlı bir profil seç.", "Choose a saved profile to continue."),
        State::Off if !profile => tr("Bağlan'ı seçerek profil oluştur veya kendi .conf dosyanı kullan.", "Select Connect to create a profile or use your own .conf file."),
        State::Off => tr("Yalnızca ihtiyaç duyan bağlantılar tüneli kullanır.", "Only connections that need the tunnel will use it."),
        State::Active | State::Starting if snapshot.checks.problem() => snapshot.checks.detail(super::EN.get()),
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
        State::Active if !snapshot.recent => tr("Güncel tünel doğrulaması yok. Son doğrulama aşağıda.",
            "No recent tunnel verification. See the last proof below."),
        State::Active if snapshot.checks.internet.is_some_and(|h| !h.outcome.verified()) =>
            snapshot.checks.detail(super::EN.get()),
        State::Active if snapshot.session.health.direct.is_some() =>
            tr("Tünel doğrulandı · Son doğrudan kontrol başarılı", "Tunnel verified · Last direct check passed"),
        State::Active => snapshot.checks.detail(super::EN.get()),
        State::Stopping => tr("Geçici ağ kuralları kaldırılıyor.", "Removing temporary network rules."),
        State::Waiting | State::Retrying if snapshot.failure == Failure::Profile => tr(
            "Seçili profil bekleniyor. Başka bir profile geçilmeyecek.",
            "Waiting for the selected profile. No other profile will be used.",
        ),
        State::Waiting | State::Retrying if snapshot.error.is_none() => tr(
            "Bağlantı otomatik olarak yeniden denenecek.", "The connection will be retried automatically.",
        ),
        State::Waiting | State::Retrying | State::Blocked | State::Failed => {
            failure_text(snapshot.error.unwrap_or(io::ErrorKind::Other), snapshot.failure)
        }
    }
}

pub(super) fn action(snapshot: Snapshot, profile: bool, saved: bool) -> &'static str {
    match snapshot.state {
        State::Stopping if snapshot.wanted => tr("Yeniden bağlanmayı iptal et", "Cancel reconnection"),
        State::Stopping => tr("Lütfen bekle", "Please wait"),
        State::Starting => tr("İptal et", "Cancel"),
        State::Off | State::Failed if !profile && saved => tr("Profillerim", "My profiles"),
        State::Off | State::Failed if !profile => tr("Bağlan", "Connect"),
        State::Failed => tr("Şimdi dene", "Try now"),
        State::Off => tr("Bağlan", "Connect"),
        _ => tr("Bağlantıyı kes", "Disconnect"),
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
        None => "—".to_owned(),
    };
    format!("{}: {success}  ·  {}: {retry}", tr("Son tünel doğrulaması", "Last tunnel proof"), tr("Sonraki deneme", "Next retry"))
}

// An outage may span several attempts. Never key its notification to the
// worker generation or to panel refreshes (e.g. after a language change).
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub(super) enum Notice {
    #[default]
    Quiet,
    Outage,
    Action,
    Recovered,
}
impl Notice {
    pub(super) fn next(self, snapshot: Snapshot) -> Self {
        match snapshot.state {
            State::Off => Self::Quiet,
            State::Stopping if !snapshot.wanted => Self::Quiet,
            State::Active if matches!(self, Self::Outage | Self::Action) => {
                if issues(snapshot) || !snapshot.recent { self } else { Self::Recovered }
            }
            State::Active => Self::Quiet,
            State::Blocked | State::Failed => Self::Action,
            _ if !snapshot.wanted || snapshot.manually_stopped => Self::Quiet,
            _ if matches!(self, Self::Action | Self::Outage) => self,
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
        Some("ambiguous") => tr("Hedef belirsiz · yol doğrulanmadı", "Ambiguous target · path unverified"),
        Some("unverified") => tr("Akış doğrulanmadı", "Flow unverified"),
        _ => tr("Gözlenen akış yok", "No observed flow"),
    }
}
