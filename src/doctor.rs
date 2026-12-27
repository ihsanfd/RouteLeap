// SPDX-License-Identifier: AGPL-3.0-only
//! Transient doctor state. Only enumerated outcomes may cross the clipboard boundary.
use crate::routing;
mod observation;
pub use observation::{cancel_observation, observing};
pub(crate) use observation::{observation_command, sample};
use std::{
    collections::BTreeMap,
    io,
    net::{Ipv4Addr, UdpSocket},
    sync::{
        LazyLock, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    NetworkManagement::IpHelper::{FreeMibTable, GetUnicastIpAddressTable},
    Networking::WinSock::AF_INET6,
    System::SystemInformation::OSVERSIONINFOW,
};

// Called only for explicit scope consent. Treat PSL exceptions conservatively
// and reject tenants of private suffixes as well as those suffixes themselves.
pub(crate) fn scope_safe(name: &str) -> bool {
    if !name.is_ascii()
        || name.split('.').any(|s| {
            s.is_empty()
                || s.starts_with("xn--")
                || s.contains("bank")
                || matches!(
                    s,
                    "gov"
                        | "govt"
                        | "gob"
                        | "gouv"
                        | "chase"
                        | "hsbc"
                        | "citi"
                        | "wellsfargo"
                        | "cloudfront"
                        | "akamai"
                        | "akamaiedge"
                        | "akamaized"
                        | "azureedge"
                        | "fastly"
                        | "cloudflare"
                        | "amazonaws"
                        | "googleusercontent"
                        | "cloudflarecdn"
                        | "jsdelivr"
                        | "edgekey"
                        | "edgesuite"
                        | "cdn77"
                        | "cdn"
                        | "b-cdn"
                )
        })
    {
        return false;
    }
    let within = |suffix: &str| {
        name == suffix
            || name
                .strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with('.'))
    };
    !include_str!("public-suffixes.txt").lines().any(|line| {
        let rule = line
            .trim_end()
            .trim_start_matches('!')
            .trim_start_matches("*.");
        rule.contains('.') && !rule.starts_with("//") && within(rule)
    })
}

/// Bounded, content-free result of an explicitly requested HTTPS inspection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Inspection {
    pub(crate) tls: bool,
    pub(crate) code: Option<u16>,
    pub(crate) challenge: bool,
    pub(crate) body: bool,
    pub(crate) retry_after: Option<Duration>,
    pub(crate) elapsed: Duration,
    pub(crate) first_byte: Option<Duration>,
    pub(crate) subcode: Option<u16>,
}
impl Inspection {
    pub(crate) fn tls_ok(&self) -> bool {
        self.tls
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Status {
    #[default]
    Idle,
    Inspecting,
    Observed,
    Healthy,
    #[cfg(feature = "desktop")]
    Profile,
    #[cfg(feature = "desktop")]
    Endpoint,
    Transport,
    Tls,
    Denied,
    Challenge,
    RateLimited,
    OriginError,
    HttpError,
    Redirect,
    BodyMissing,
    Busy,
    NoHttp,
    Resolution,
    Conflict,
    Cancelled,
}
impl Status {
    fn label(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Inspecting => "checking",
            Self::Observed => "observation-ended",
            Self::Healthy => "ok",
            #[cfg(feature = "desktop")]
            Self::Profile => "profile",
            #[cfg(feature = "desktop")]
            Self::Endpoint => "endpoint",
            Self::Transport => "no-return",
            Self::Tls => "tls",
            Self::Denied => "http-denied",
            Self::Challenge => "challenge",
            Self::RateLimited => "rate-limited",
            Self::OriginError => "origin-error",
            Self::HttpError => "http-error",
            Self::Redirect => "redirect",
            Self::BodyMissing => "body-unavailable",
            Self::Busy => "unavailable",
            Self::NoHttp => "no-http",
            Self::Resolution => "dns",
            Self::Conflict => "shared-ip",
            Self::Cancelled => "cancelled",
        }
    }
    fn from_http(result: Inspection, proof: bool) -> Self {
        if !proof {
            return Self::Transport;
        }
        if !result.tls_ok() {
            return Self::Tls;
        }
        if result.challenge {
            return Self::Challenge;
        }
        match result.code {
            None => Self::NoHttp,
            Some(429) => Self::RateLimited,
            Some(403 | 451) => Self::Denied,
            Some(530) => Self::OriginError,
            Some(500..=599) => Self::Busy,
            Some(300..=399) => Self::Redirect,
            Some(400..=499) => Self::HttpError,
            Some(200..=299) if result.body => Self::Healthy,
            Some(200..=299) => Self::BodyMissing,
            _ => Self::NoHttp,
        }
    }
}
#[derive(Default)]
struct State {
    connected: bool,
    pending: Option<Option<String>>,
    site: Option<String>,
    observation: Option<observation::AppCheck>,
    stop: Option<u64>,
    status: Status,
    aaaa: Option<bool>,
    tunnel6: Option<bool>,
    cooldown: Option<Instant>,
    inspection: Option<Inspection>,
    failures: BTreeMap<routing::Key, (u8, Instant)>,
}
static STATE: LazyLock<Mutex<State>> = LazyLock::new(Mutex::default);
static REV: AtomicU64 = AtomicU64::new(0);
static RETRY: AtomicBool = AtomicBool::new(false);
fn state() -> MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}
fn changed() {
    REV.fetch_add(1, Ordering::Release);
}
pub fn revision() -> u64 {
    REV.load(Ordering::Acquire)
}
#[cfg(feature = "desktop")]
pub(crate) fn session(active: bool) {
    let mut s = state();
    s.connected = active;
    if !active {
        s.pending = None;
        s.site = None;
        s.stop_observation();
        s.stop = None;
        s.aaaa = None;
        s.tunnel6 = None;
        s.inspection = None;
        s.failures.clear();
        if s.status == Status::Inspecting {
            s.status = Status::Cancelled;
        }
    }
    RETRY.store(false, Ordering::Release);
    changed();
}
pub(crate) fn ipv6_support(supported: bool) {
    state().tunnel6 = Some(supported);
    changed();
}

/// The desktop can request only an existing rule or the connection check.
pub fn request(target: Option<routing::Key>) -> io::Result<()> {
    static NONCE: AtomicU64 = AtomicU64::new(1);
    if let Some(key) = &target
        && ((key.app && key.hash.is_none())
            || !routing::snapshot().routes.iter().any(|r| r.key() == *key))
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut s = state();
    if !s.connected {
        return Err(io::ErrorKind::NotConnected.into());
    }
    if s.status == Status::Inspecting || s.cooldown.is_some_and(|until| Instant::now() < until) {
        return Err(io::ErrorKind::WouldBlock.into());
    }
    s.cooldown = None;
    s.stop_observation();
    s.site = None;
    if let Some(key @ routing::Key { app: true, .. }) = target {
        s.observation = Some(observation::AppCheck::new(
            key,
            NONCE.fetch_add(1, Ordering::Relaxed),
            Instant::now(),
        ));
    } else {
        s.site = target.map(|key| key.name);
        s.pending = Some(s.site.clone());
    }
    s.aaaa = None;
    s.inspection = None;
    s.status = Status::Inspecting;
    changed();
    Ok(())
}
pub(crate) fn next() -> Option<Option<String>> {
    state().pending.take()
}
#[cfg(feature = "desktop")]
pub(crate) fn take_reconnect() -> bool {
    RETRY.swap(false, Ordering::AcqRel)
}
#[cfg(feature = "desktop")]
pub(crate) fn port_status(value: &'static str) {
    let mut s = state();
    match value {
        "trying" => s.status = Status::Inspecting,
        "failed" => s.status = Status::Endpoint,
        "manual" => s.status = Status::Profile,
        "recovered" => s.status = Status::Idle,
        _ => return,
    }
    changed();
}
pub fn warning(key: &routing::Key) -> bool {
    state()
        .failures
        .get(key)
        .is_some_and(|(n, at)| *n >= 2 && at.elapsed() < Duration::from_secs(300))
}
pub(crate) fn failure(key: routing::Key) {
    let mut s = state();
    if s.failures.len() >= 4096 {
        s.failures
            .retain(|_, (_, at)| at.elapsed() < Duration::from_secs(300));
    }
    if s.failures.len() >= 4096 {
        return;
    }
    let (count, at) = s.failures.entry(key).or_insert((0, Instant::now()));
    if at.elapsed() > Duration::from_secs(60) {
        *count = 0;
    }
    *at = Instant::now();
    *count = count.saturating_add(1);
    if *count == 2 {
        changed();
    }
}
pub(crate) fn clear_warnings() {
    let mut s = state();
    s.stop_observation();
    s.pending = None;
    s.site = None;
    s.status = Status::Cancelled;
    s.aaaa = None;
    s.inspection = None;
    s.failures.clear();
    changed();
}
pub(crate) fn finish(
    target: Option<&str>,
    inspection: Inspection,
    proof: bool,
    aaaa: Option<bool>,
    conflict: bool,
) {
    let status = if conflict {
        Status::Conflict
    } else {
        Status::from_http(inspection, proof)
    };
    let mut s = state();
    if inspection.code == Some(429) || inspection.retry_after.is_some() {
        let now = Instant::now();
        let delay = inspection.retry_after.unwrap_or(Duration::from_secs(60));
        s.cooldown = Some(
            now.checked_add(delay)
                .unwrap_or(now + Duration::from_secs(31_536_000)),
        );
    }
    s.status = status;
    s.aaaa = aaaa;
    s.inspection = Some(inspection);
    if let Some(name) = target {
        let key = routing::Key {
            name: name.to_owned(),
            app: false,
            hash: None,
        };
        if status != Status::Healthy {
            s.failures.insert(key, (2, Instant::now()));
        } else {
            s.failures.remove(&key);
        }
    }
    changed();
}
pub(crate) fn unresolved() {
    state().status = Status::Resolution;
    changed();
}
pub(crate) fn cancel() {
    state().status = Status::Cancelled;
    changed();
}
pub(crate) fn health_failed() {
    RETRY.store(true, Ordering::Release);
}

/// Validate the actual loopback DNS response; do not infer IPv6 safety from a successful IPv4 request.
pub(crate) fn nodata(name: &str) -> bool {
    let test = || -> Option<bool> {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).ok()?;
        socket.connect((Ipv4Addr::LOCALHOST, 53)).ok()?;
        socket
            .set_read_timeout(Some(Duration::from_millis(350)))
            .ok()?;
        let mut q = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        q[..2].copy_from_slice(&socket.local_addr().ok()?.port().to_be_bytes());
        for label in name.split('.') {
            if !(1..=63).contains(&label.len()) {
                return None;
            }
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.extend_from_slice(&[0, 0, 28, 0, 1]);
        socket.send(&q).ok()?;
        let mut buf = [0; 512];
        let n = socket.recv(&mut buf).ok()?;
        Some(
            n == q.len()
                && buf[..2] == q[..2]
                && buf[2] & 0xfa == 0x80
                && buf[3] & 15 == 0
                && buf[4..n] == q[4..],
        )
    };
    test().unwrap_or(false)
}
fn global_v6() -> Option<bool> {
    let mut table = std::ptr::null_mut();
    // SAFETY: IP Helper owns a contiguous variable-length table until FreeMibTable.
    unsafe {
        if GetUnicastIpAddressTable(AF_INET6, &mut table) != 0 || table.is_null() {
            return None;
        }
        let rows=std::slice::from_raw_parts(std::ptr::addr_of!((*table).Table).cast::<windows_sys::Win32::NetworkManagement::IpHelper::MIB_UNICASTIPADDRESS_ROW>(),(*table).NumEntries as usize);
        let ok = rows
            .iter()
            .any(|r| r.ValidLifetime > 0 && r.Address.Ipv6.sin6_addr.u.Byte[0] & 0xe0 == 0x20);
        FreeMibTable(table.cast());
        Some(ok)
    }
}
#[link(name = "ntdll")]
unsafe extern "system" {
    fn RtlGetVersion(info: *mut OSVERSIONINFOW) -> i32;
}
fn windows_build() -> u32 {
    let mut version = OSVERSIONINFOW {
        dwOSVersionInfoSize: std::mem::size_of::<OSVERSIONINFOW>() as u32,
        ..Default::default()
    };
    if unsafe { RtlGetVersion(&mut version) } == 0 {
        version.dwBuildNumber
    } else {
        0
    }
}
fn flag(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "yes",
        Some(false) => "no",
        None => "unknown",
    }
}
/// No formatting of errors, user identifiers, network endpoints or request data here.
pub fn summary() -> String {
    let v6 = flag(global_v6());
    let version = env!("CARGO_PKG_VERSION");
    let build = windows_build();
    let internet = routing::internet();
    let s = state();
    let tls = if !s.connected {
        "offline"
    } else {
        match internet {
            "verified" => "verified",
            "dns-failed" => "dns-failed",
            "tls-failed" => "tls-failed",
            "no-path" => "no-path",
            _ => "pending",
        }
    };
    format!(
        "RouteLeap {version}\r\nWindows build: {build}\r\nDNS: {}\r\nIPv6 global: {v6}\r\nIPv6 tunnel support: {}\r\nAAAA NODATA: {}\r\nWireGuard: {}\r\nTLS: {tls}\r\nDoctor: {}",
        if s.connected { "local" } else { "system" },
        flag(s.tunnel6),
        flag(s.aaaa),
        if s.connected { "up" } else { "down" },
        s.status.label()
    )
}
pub fn message(english: bool) -> String {
    let ready = routing::internet() == "verified";
    let s = state();
    if let Some(check) = &s.observation {
        return check.text(english, ready);
    }
    let tr = |tr, en| if english { en } else { tr };
    let text = match s.status {
        Status::Idle | Status::Observed => {
            tr("Bağlantı denetimi hazır.", "Ready to check the connection.")
        }
        Status::Inspecting => tr("Bağlantı denetleniyor…", "Checking connection…"),
        Status::Healthy => tr(
            "TLS doğrulandı ve HTTP içeriğinin ilk baytı alındı; sayfanın görüntülendiği doğrulanmadı.",
            "TLS verified and the first HTTP body byte arrived; page rendering was not verified.",
        ),
        #[cfg(feature = "desktop")]
        Status::Profile => tr(
            "Profil doğrulanamadı. Başka bir WireGuard profili deneyin.",
            "Profile unavailable. Try another WireGuard profile.",
        ),
        #[cfg(feature = "desktop")]
        Status::Endpoint => tr(
            "Yedek bağlantı kurulamadı. Profilinizi ve ağı kontrol edin.",
            "Alternate connection failed. Check the network and profile.",
        ),
        Status::Transport => tr("Tünelden yanıt alınamadı.", "No reply through the tunnel."),
        Status::Tls => tr(
            "Güvenli bağlantı doğrulanamadı. Sertifika koruması açık.",
            "TLS could not be verified. Certificate checks remain enabled.",
        ),
        Status::Denied => tr(
            "TLS geçerli. Site bu çıkış IP’sini engelliyor olabilir. Doğrudan deneyin veya farklı bir WireGuard profili seçin.",
            "TLS valid. This exit may be blocked. Try direct access or another WireGuard profile.",
        ),
        Status::Challenge => tr(
            "Site bir güvenlik doğrulaması istedi; doğrulama aşılmadı.",
            "The site requested a security challenge; it was not bypassed.",
        ),
        Status::RateLimited => tr(
            "Site istekleri sınırladı. Yeniden denemeden önce bekleyin.",
            "The site rate-limited the request. Wait before retrying.",
        ),
        Status::OriginError => tr(
            "Site HTTP 530 döndürdü; kaynak sunucu veya ağ yapılandırmasını kontrol edin.",
            "The site returned HTTP 530; check the origin server or network configuration.",
        ),
        Status::HttpError => tr(
            "Site bir HTTP istemci hatası döndürdü.",
            "The site returned an HTTP client error.",
        ),
        Status::Redirect => tr(
            "Site yönlendirme döndürdü; yönlendirme izlenmedi.",
            "The site returned a redirect; it was not followed.",
        ),
        Status::BodyMissing => tr(
            "TLS ve HTTP başlıkları alındı ancak içerik baytı alınamadı.",
            "TLS and HTTP headers arrived, but no body byte arrived.",
        ),
        Status::Busy => tr(
            "TLS geçerli ancak sunucu geçici olarak hizmet veremiyor.",
            "TLS valid, server temporarily unavailable.",
        ),
        Status::NoHttp => tr(
            "TLS geçerli ancak HTTP yanıtı yok.",
            "TLS valid, no HTTP response.",
        ),
        Status::Resolution => tr(
            "Adres çözülemedi. DNS veya profilinizi kontrol edin.",
            "Cannot resolve address. Check DNS or your profile.",
        ),
        Status::Conflict => tr(
            "Bu adres doğrudan bağlantıyla paylaşılıyor. Güvenlik için yol değiştirilmedi.",
            "Address shared with a direct connection. Route unchanged.",
        ),
        Status::Cancelled => tr("Denetim durduruldu.", "Check cancelled."),
    };
    let aaaa = s.aaaa;
    let tunnel6 = s.tunnel6;
    let inspection = s.inspection;
    let mut msg = s
        .site
        .as_ref()
        .map_or_else(|| text.to_string(), |site| format!("{site}: {text}"));
    drop(s);
    if let Some(check) = inspection {
        if let Some(code) = check.code {
            msg.push_str(&format!(" HTTP {code}"));
            if let Some(value) = check.subcode {
                msg.push_str(&format!("/{value}"));
            }
            msg.push('.');
        }
        if let Some(first) = check.first_byte {
            msg.push_str(&format!(
                " {} {} ms.",
                tr("İlk bayt:", "First byte:"),
                first.as_millis()
            ));
        }
        msg.push_str(&format!(
            " {} {} ms.",
            tr("Süre:", "Elapsed:"),
            check.elapsed.as_millis()
        ));
    }
    if let Some(ok) = aaaa
        && tunnel6 != Some(true)
    {
        msg.push_str(if ok {
            tr(" AAAA boş.", " AAAA empty.")
        } else {
            tr(" AAAA güvencesi yok.", " AAAA unverified.")
        });
    }
    if tunnel6 == Some(false) {
        msg.push_str(tr(
            " Bu tünel IPv6'yı desteklemiyor; IPv6 trafiği tünelden geçmez.",
            " This tunnel does not support IPv6; IPv6 traffic does not pass through it.",
        ));
    }
    if global_v6() == Some(true) {
        msg.push_str(tr(
            " Genel IPv6 var; özel DNS tüneli atlayabilir.",
            " Global IPv6 present; private DNS can bypass routing.",
        ));
    }
    msg
}
