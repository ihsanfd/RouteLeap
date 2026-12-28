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
        State::Active => tr("Bağlı", "Connected"),
        State::Stopping => tr("Kapatılıyor…", "Disconnecting…"),
        State::Blocked | State::Failed => tr("İşlem gerekiyor", "Action required"),
    };
    match (snapshot.state, snapshot.retry_secs) {
        (State::Retrying, Some(seconds)) => format!("{label} · {seconds} {}", tr("sn", "s")),
        _ => label.to_owned(),
    }
}

pub(super) fn detail(snapshot: Snapshot, profile: bool, saved: bool, internet: &str) -> &'static str {
    match snapshot.state {
        State::Off if !profile && saved => tr("Devam etmek için kayıtlı bir profil seç.", "Choose a saved profile to continue."),
        State::Off if !profile => tr("Otomatik profil oluştur veya kendi .conf dosyanı seç.", "Create a profile automatically or choose your .conf file."),
        State::Off => tr("Yalnızca ihtiyaç duyan bağlantılar tüneli kullanır.", "Only connections that need the tunnel will use it."),
        State::Starting => tr("Ağ hizmeti ve tünel doğrulanıyor.", "Checking the network service and tunnel."),
        State::Active => match internet {
            "verified" => tr("Tünel hazır · İnternet doğrulandı", "Tunnel ready · Internet verified"),
            "dns-failed" => tr("İnternet kontrolü başarısız: DNS", "Internet check failed: DNS"),
            "tls-failed" => tr("İnternet kontrolü başarısız: TLS", "Internet check failed: TLS"),
            "no-path" => tr("İnternet kontrolü başarısız: yol yok", "Internet check failed: no path"),
            _ => tr("İnternet kontrol ediliyor…", "Checking internet…"),
        },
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

pub(super) fn action(state: State, profile: bool, saved: bool) -> &'static str {
    match state {
        State::Stopping => tr("Lütfen bekle", "Please wait"),
        State::Starting => tr("İptal et", "Cancel"),
        State::Off | State::Failed if !profile && saved => tr("Profillerim", "My profiles"),
        State::Off | State::Failed if !profile => tr("Otomatik profil oluştur", "Create profile automatically"),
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
    format!("{}: {success}  ·  {}: {retry}", tr("Son başarı", "Last success"), tr("Sonraki deneme", "Next retry"))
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
            State::Off | State::Stopping => Self::Quiet,
            State::Active if matches!(self, Self::Outage | Self::Action) => Self::Recovered,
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
