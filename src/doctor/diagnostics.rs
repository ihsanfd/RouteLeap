// SPDX-License-Identifier: AGPL-3.0-only
//! Measurements are process-local and scoped to one network and session. The
//! local path has no ordinary name lookup and does not enqueue a tunnel probe.
use super::{
    Duration, Instant, Status, changed,
    comparison::{self, Batch, Round, Scope},
    io, state, trace,
};
use crate::automatic::{self, nrpt};
use std::fmt::Write;
use windows_sys::Win32::Foundation::{
    ERROR_REVISION_MISMATCH, ERROR_SERVICE_DISABLED, ERROR_SERVICE_DOES_NOT_EXIST,
    ERROR_SERVICE_NOT_ACTIVE,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timed<T> {
    pub outcome: T,
    pub at: Instant,
    pub elapsed: Duration,
}
impl<T> Timed<T> {
    fn measure(f: impl FnOnce() -> T) -> Self {
        let start = Instant::now();
        let outcome = f();
        let at = Instant::now();
        Self { outcome, at, elapsed: at.duration_since(start) }
    }

    fn with<U>(&self, outcome: U) -> Timed<U> {
        Timed { outcome, at: self.at, elapsed: self.elapsed }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowsDns {
    Resolved,
    Denied,
    NoReply,
    Failed,
    Unsafe,
    Negative,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Https { Verified, Denied, NoReply, Tcp, Tls, Redirect, HttpError, Invalid, Challenge }
impl Https {
    /// TLS and a successful HTTP status, not proof of the route or a rendered page.
    pub fn verified(self) -> bool {
        self == Self::Verified
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkFailure { Dns(WindowsDns), Control(Https) }

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetworkChecks {
    pub network: u64,
    pub generation: u64,
    pub windows_dns: Option<Timed<WindowsDns>>,
    pub internet: Option<Timed<Https>>,
    pub last_failure: Option<Timed<NetworkFailure>>,
    pub cleanup: Option<bool>,
    pub direct_pair: bool,
    pub mixed: bool,
    pub transport_loss: bool,
}

fn tr(english: bool, turkish: &'static str, en: &'static str) -> &'static str {
    if english { en } else { turkish }
}

fn line<T>(
    out: &mut String, english: bool, title: &str, sample: Option<Timed<T>>,
    label: impl FnOnce(T, bool) -> &'static str,
) {
    if !out.is_empty() { out.push_str("\r\n"); }
    out.push_str(title);
    out.push_str(": ");
    if let Some(sample) = sample {
        let _ = write!(out, "{} ({} ms · {} {})", label(sample.outcome, english),
            sample.elapsed.as_millis(), sample.at.elapsed().as_secs(), tr(english, "sn önce", "s ago"));
    } else {
        out.push_str(tr(english, "ölçülmedi", "not checked"));
    }
}

impl WindowsDns {
    pub(super) fn lookup_failed(self) -> bool {
        matches!(self, Self::NoReply | Self::Failed)
    }
    fn is_error(self) -> bool {
        !matches!(self, Self::Resolved | Self::Negative)
    }
    pub(super) fn label(self, en: bool) -> &'static str {
        match self {
            Self::Resolved => tr(en, "çözüldü", "resolved"),
            Self::Denied => tr(en, "yetki yetersiz", "access denied"),
            Self::NoReply => tr(en, "yanıt yok", "no reply"),
            Self::Failed => tr(en, "çözülemedi", "lookup failed"),
            Self::Unsafe => tr(en, "uygun genel adres yok", "no safe public answer"),
            Self::Negative => tr(en, "ad veya kayıt yok", "no such name or record"),
        }
    }
}
impl Https {
    pub(super) fn label(self, en: bool) -> &'static str {
        match self {
            Self::Verified => tr(en, "TLS ve HTTP başarılı", "TLS and HTTP successful"),
            Self::Denied => tr(en, "hedef isteği reddetti", "request denied by host"),
            Self::NoReply => tr(en, "yanıt yok", "no reply"),
            Self::Tcp => tr(en, "TCP bağlantısı kurulamadı", "TCP connection failed"),
            Self::Tls => tr(en, "TLS doğrulanamadı", "TLS not verified"),
            Self::Redirect => tr(en, "yönlendirme izlenmedi", "redirect not followed"),
            Self::HttpError => tr(en, "HTTP hatası", "HTTP error"),
            Self::Invalid => tr(en, "geçersiz yanıt", "invalid response"),
            Self::Challenge => tr(en, "doğrulama istendi", "authentication challenge"),
        }
    }
}

impl NetworkChecks {
    fn record_dns(&mut self, dns: Timed<WindowsDns>) {
        self.windows_dns = Some(dns);
        self.internet = None;
        if dns.outcome.is_error() {
            self.last_failure = Some(dns.with(NetworkFailure::Dns(dns.outcome)));
        }
    }

    fn record_https(&mut self, https: Timed<Https>) {
        self.internet = Some(https);
        if !https.outcome.verified() {
            self.last_failure = Some(https.with(NetworkFailure::Control(https.outcome)));
        }
    }

    fn apply(&mut self, round: &Round) {
        let rows = &round.rows;
        let best = rows
            .iter()
            .filter_map(|s| Some((s, s.dns?)))
            .max_by_key(|(s, d)| {
                (
                    s.verified(),
                    s.resolved(),
                    d.outcome.lookup_failed(),
                    d.outcome.is_error(),
                    s.path == comparison::Path::Direct,
                    d.at,
                )
            });
        let Some((best, dns)) = best else { return };
        self.record_dns(dns);
        if let Some(h) = best.https { self.record_https(h); }
        self.direct_pair = (0..2).any(|f| round.direct(f));
        self.mixed = round.mixed();
        self.transport_loss = !best.verified() && (0..2).any(|f| round.transport_loss(f));
        for row in rows {
            let failure = row
                .dns
                .filter(|d| d.outcome.is_error())
                .map(|d| d.with(NetworkFailure::Dns(d.outcome)))
                .or_else(|| {
                    row.https
                        .filter(|h| !h.outcome.verified())
                        .map(|h| h.with(NetworkFailure::Control(h.outcome)))
                });
            if let Some(f) = failure
                && self.last_failure.is_none_or(|old| f.at >= old.at)
            {
                self.last_failure = Some(f);
            }
        }
    }

    pub fn problem(&self) -> bool {
        self.transport_loss
            || self
                .windows_dns
                .is_some_and(|dns| dns.outcome.lookup_failed())
    }

    pub fn detail(&self, en: bool) -> &'static str {
        if self.mixed { return tr(en, "Bazı kontroller başarısız · Doktor’u aç", "Some checks failed · Open Doctor"); }
        if self.direct_pair { return tr(en, "İki doğrudan HTTPS kontrolü başarılı", "Both direct HTTPS checks passed"); }
        if self.transport_loss { return tr(en, "İki HTTPS hedefi yanıt vermiyor", "Both HTTPS controls unresponsive"); }
        match self.windows_dns.map(|d| d.outcome) {
            Some(WindowsDns::Denied) => tr(en, "DNS için yetki yetersiz", "DNS access denied"),
            Some(WindowsDns::NoReply) => tr(en, "DNS yanıt vermiyor", "DNS not responding"),
            Some(WindowsDns::Failed) => tr(en, "DNS çözülemedi", "DNS lookup failed"),
            Some(WindowsDns::Unsafe) => tr(en, "DNS yanıtı uygun değil", "DNS answer unusable"),
            Some(WindowsDns::Negative) => tr(
                en,
                "İstenen DNS kaydı yok",
                "Requested DNS record not found",
            ),
            _ => match self.internet.map(|h| h.outcome) {
                Some(Https::Verified) => tr(en, "HTTPS başarılı · yol belirsiz", "HTTPS OK · path unknown"),
                Some(_) => tr(en, "HTTPS doğrulanamadı", "HTTPS not verified"),
                None => tr(en, "Normal internet kontrol edilmedi", "Normal Internet not checked"),
            },
        }
    }

    pub fn description(&self, en: bool) -> String {
        let mut report = format!("{} {} · {} {}", tr(en, "Ağ", "Network"), self.network,
            tr(en, "ölçüm dönemi", "generation"), self.generation);
        if self.mixed {
            report.push_str(tr(
                en,
                "\r\nBazı kontroller başarısız; genel kesinti doğrulanmadı.",
                "\r\nSome checks failed; a general outage is not confirmed.",
            ));
        }
        line(&mut report, en, "Windows DNS", self.windows_dns, WindowsDns::label);
        line(&mut report, en, tr(en, "HTTPS (yol belirsiz)", "HTTPS (path unknown)"),
            self.internet, Https::label);
        if let Some(failure) = self.last_failure {
            match failure.outcome {
                NetworkFailure::Dns(result) => line(&mut report, en, tr(en, "Son hata · DNS", "Last failure · DNS"),
                    Some(failure.with(result)), WindowsDns::label),
                NetworkFailure::Control(result) => line(&mut report, en, tr(en, "Son hata · HTTPS", "Last failure · HTTPS"),
                    Some(failure.with(result)), Https::label),
            }
        }
        report
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Finding {
    Ok, On, Off, Missing, Busy, Starting, Denied, NoReply, Unknown, Mismatch,
    Local, LocalConflict, Other, Present, Mixed, Absent, Ambiguous, NoOwner,
}
impl Finding {
    fn label(self, en: bool) -> &'static str {
        match self {
            Self::Ok => tr(en, "başarılı", "verified"),
            Self::On => tr(en, "açık", "on"),
            Self::Off => tr(en, "kapalı", "off"),
            Self::Missing => tr(en, "kurulu değil", "not installed"),
            Self::Busy => tr(en, "çalışıyor · kanal meşgul", "running · channel busy"),
            Self::Starting => tr(en, "başlatılıyor", "starting"),
            Self::Denied => tr(en, "yetki yetersiz", "access denied"),
            Self::NoReply => tr(en, "yanıt yok", "no reply"),
            Self::Unknown => tr(en, "doğrulanamadı", "not verified"),
            Self::Mismatch => tr(en, "uyumsuz yanıt", "mismatched response"),
            Self::Local => tr(en, "yerel yanıtlayıcı", "loopback"),
            Self::LocalConflict => tr(en, "yerel · çakışma var", "loopback · conflicting rule"),
            Self::Other => tr(en, "farklı veya çakışan ilke", "other or conflicting policy"),
            Self::Present => tr(en, "var", "present"),
            Self::Mixed => tr(en, "var · ek kural belirsiz", "present · additional rule uncertain"),
            Self::Absent => tr(en, "yok", "absent"),
            Self::Ambiguous => tr(en, "sahiplik belirsiz", "ownership uncertain"),
            Self::NoOwner => tr(en, "ölçülmedi · sahiplik doğrulanmadı", "not checked · ownership unverified"),
        }
    }
    fn error(e: &io::Error) -> Self {
        match e.kind() {
            io::ErrorKind::PermissionDenied => Self::Denied,
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused | io::ErrorKind::BrokenPipe => Self::NoReply,
            _ => Self::Unknown,
        }
    }
}

fn service(result: io::Result<()>) -> Finding {
    let Err(e) = result else { return Finding::Ok };
    match e.raw_os_error().map(|v| v as u32) {
        Some(ERROR_SERVICE_DOES_NOT_EXIST) => Finding::Missing,
        Some(ERROR_SERVICE_DISABLED | ERROR_SERVICE_NOT_ACTIVE) => Finding::Off,
        Some(ERROR_REVISION_MISMATCH) => Finding::Mismatch,
        // The single authenticated pipe remains occupied during a session.
        _ if e.kind() == io::ErrorKind::AlreadyExists => Finding::Busy,
        _ if e.kind() == io::ErrorKind::WouldBlock => Finding::Starting,
        _ if e.kind() == io::ErrorKind::NotFound => Finding::NoReply,
        _ => Finding::error(&e),
    }
}

fn policy(result: io::Result<nrpt::Policy>) -> (Finding, Finding) {
    match result {
        Ok(p) => {
            let root = match (p.effective, p.conflict) {
                (true, true) => Finding::LocalConflict,
                (true, false) => Finding::Local,
                (false, true) => Finding::Other,
                (false, false) => Finding::Absent,
            };
            let rule = match (p.owned, p.ambiguous) {
                (true, true) => Finding::Mixed,
                (true, false) => Finding::Present,
                (false, true) => Finding::Ambiguous,
                (false, false) => Finding::Absent,
            };
            (root, rule)
        }
        Err(e) => (Finding::error(&e), Finding::error(&e)),
    }
}

fn responder(result: io::Result<Option<bool>>) -> Finding {
    match result {
        Ok(None) => Finding::NoOwner,
        Ok(Some(true)) => Finding::Ok,
        Ok(Some(false)) => Finding::Mismatch,
        Err(e) => Finding::error(&e),
    }
}

struct Local {
    service: Timed<Finding>,
    session: Timed<Finding>,
    root: Timed<Finding>,
    rule: Timed<Finding>,
    responder: Timed<Finding>,
    tcp: Timed<Finding>,
}
impl Local {
    fn guidance(&self, en: bool) -> &'static str {
        if self.session.outcome == Finding::On && self.tcp.outcome != Finding::Ok {
            return tr(en, "TCP yanıtı alınamadı veya meşgul. Yerel tanıyı yineleyin.",
                "TCP responder busy or not responding. Repeat the local check.");
        }
        if self.rule.outcome == Finding::Present
            && (self.session.outcome == Finding::Off || self.responder.outcome != Finding::Ok)
        {
            return tr(en, "‘İnternetimi geri getir’ ile geçici kuralları kaldırın.",
                "Use ‘Restore my Internet’ to remove temporary rules.");
        }
        if matches!(self.service.outcome, Finding::Off | Finding::Missing | Finding::Mismatch | Finding::NoReply) {
            return tr(en, "Çevrimdışı bakım aracından Onar'ı seçin.", "Choose Repair in offline maintenance.");
        }
        if [self.service.outcome, self.root.outcome, self.responder.outcome].contains(&Finding::Denied) {
            return tr(en, "Windows erişim izinlerini yöneticinizle kontrol edin.",
                "Check Windows access permissions with your administrator.");
        }
        if matches!(self.rule.outcome, Finding::Ambiguous | Finding::Mixed)
            || matches!(self.root.outcome, Finding::Other | Finding::LocalConflict) {
            return tr(en, "Diğer VPN veya kurum DNS ilkesini kontrol edin; değiştirmeyin.",
                "Review other VPN or organization DNS policies without changing them.");
        }
        if self.session.outcome == Finding::On && (self.root.outcome != Finding::Local
            || self.rule.outcome != Finding::Present || self.responder.outcome != Finding::Ok)
        {
            return tr(en, "Oturumu durdurup geçici kuralı yeniden denetleyin.",
                "Stop the session and check the temporary rule again.");
        }
        if matches!(self.root.outcome, Finding::NoReply | Finding::Unknown) {
            return tr(en, "Windows DNS istemcisini kontrol edip yerel denetimi yineleyin.",
                "Check the Windows DNS Client and repeat the local check.");
        }
        ""
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode { Local, Network }
// The displayed best answer and historical last failure cannot establish
// whether both controls agreed on the same address family in this session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Control {
    Opposed,
    Corroborated,
    Unknown,
}

impl Control {
    pub(crate) fn from_round(
        round: &Round,
        failed: usize,
        fresh: &dyn Fn(Instant) -> bool,
    ) -> Self {
        let recent = |s: &comparison::Sample| {
            s.dns.is_some_and(|d| fresh(d.at)) && s.https.is_none_or(|h| fresh(h.at))
        };
        let other = 1 - failed;
        if round.direct(other) && round.pair(other).iter().all(recent) {
            Self::Opposed
        } else if (round.dns_loss(failed) || round.transport_loss(failed))
            && round.pair(failed).iter().all(recent)
            && !round.pair(other).iter().any(|s| s.verified() && recent(s))
        {
            Self::Corroborated
        } else {
            Self::Unknown
        }
    }

    fn admitted(self, measured: u64, generation: u64, current: impl FnOnce() -> bool) -> Self {
        if self != Self::Unknown && measured == generation && current() {
            self
        } else {
            Self::Unknown
        }
    }

    pub(crate) fn outage(self, strong: bool, offline: impl FnOnce() -> bool) -> bool {
        match self {
            Self::Opposed => false,
            Self::Corroborated => true,
            Self::Unknown => strong || offline(),
        }
    }
}

#[derive(Default)]
pub(super) struct Overview {
    pub(super) visible: bool,
    running: Option<Mode>,
    local: Option<Local>,
    checks: NetworkChecks,
    previous: Option<NetworkChecks>,
    active: Option<(Scope, Round)>,
}
impl Overview {
    pub(super) fn invalidate(&mut self, network: u64) {
        self.running = None;
        self.local = None;
        self.previous = None;
        self.active = None;
        self.checks = NetworkChecks {
            network, generation: self.checks.generation.wrapping_add(1), ..Default::default()
        };
    }

    pub(super) fn generation(&self) -> u64 {
        self.checks.generation
    }

    pub(super) fn busy(&self) -> bool {
        self.running.is_some()
    }

    fn begin(&mut self, mode: Mode) {
        self.visible = true;
        self.running = Some(mode);
        // Starting another test is not a DNS recovery. Keep the previous
        // dated evidence until a new answer arrives or the context changes.
        if mode == Mode::Local {
            self.local = None;
        }
    }

    fn current(&self, generation: u64, mode: Mode) -> bool {
        self.checks.generation == generation && self.running == Some(mode)
    }

    fn measured(&mut self, round: Round, scope: Option<Scope>) {
        self.previous = None;
        self.checks.apply(&round);
        self.active = scope.map(|s| (s, round));
    }

    fn finish_network(
        &mut self,
        generation: u64,
        scope: Option<Scope>,
        result: io::Result<Option<Round>>,
    ) -> io::Result<Round> {
        if !self.current(generation, Mode::Network) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        self.running = None;
        match result {
            Ok(Some(round)) if round.measured() => {
                self.measured(round, scope);
                Ok(round)
            }
            missing => {
                // Keep the dated sample in the report, never as the answer
                // to this request or as fresh evidence on the home screen.
                self.active = None;
                if self.previous.is_none() {
                    let prior = self.checks;
                    self.previous = Some(NetworkChecks { last_failure: None, ..prior });
                    self.checks = NetworkChecks { generation, network: prior.network,
                        last_failure: prior.last_failure, ..Default::default() };
                }
                Err(missing.err().unwrap_or_else(|| io::ErrorKind::NotFound.into()))
            }
        }
    }

    pub(super) fn description(&self, en: bool, connected: bool) -> String {
        let local = self.local.as_ref();
        let session = local.map_or_else(
            || Timed::measure(|| if connected { Finding::On } else { Finding::Off }),
            |l| l.session,
        );
        let mut report = String::new();
        if let Some(mode) = self.running {
            report.push_str(match mode {
                Mode::Local => tr(en, "Yerel denetim sürüyor…", "Checking locally…"),
                Mode::Network => tr(en, "Ağ testi sürüyor…", "Checking network…"),
            });
        }
        for (title, sample) in [
            (tr(en, "Windows hizmeti", "Windows service"), local.map(|l| l.service)),
            (tr(en, "Oturum", "Session"), Some(session)),
            (tr(en, "Etkin kök DNS ilkesi", "Effective DNS root"), local.map(|l| l.root)),
            (tr(en, "RouteLeap kuralı", "RouteLeap rule"), local.map(|l| l.rule)),
            (tr(en, "Sahipli yerel UDP yanıtı", "Owned local UDP reply"), local.map(|l| l.responder)),
            (tr(en, "Sahipli yerel TCP yanıtı", "Owned local TCP reply"), local.map(|l| l.tcp)),
        ] {
            line(&mut report, en, title, sample, Finding::label);
        }
        if let Some(local) = local {
            let guidance = local.guidance(en);
            if !guidance.is_empty() {
                report.push_str("\r\n");
                report.push_str(guidance);
            }
        } else if self.running.is_none() {
            report.push_str(tr(en, "\r\nYerel denetimi yeniden başlatın.", "\r\nRun the local check again."));
        }
        report.push_str("\r\n");
        report.push_str(&self.checks.description(en));
        if let Some(previous) = self.previous {
            report.push_str(tr(en, "\r\nSon ağ testinde yeni ölçüm alınamadı.", "\r\nNo new measurement from the last network test."));
            if previous.windows_dns.is_some() {
                report.push_str(tr(en, "\r\nÖnceki ölçüm:\r\n", "\r\nPrevious measurement:\r\n"));
                report.push_str(&previous.description(en));
            }
        } else if self.checks.windows_dns.is_none() && self.running.is_none() {
            report.push_str(tr(en, "\r\nİnternet erişimini sınamak için izinli ağ testini seçin.",
                "\r\nSelect the optional network test to check Internet access."));
        } else if self.checks.windows_dns.is_some_and(|d| d.outcome.lookup_failed()) {
            report.push_str(tr(en, "\r\nWindows DNS ayarlarını ve yerel yanıtlayıcıyı denetleyin.",
                "\r\nCheck Windows DNS settings and the local responder."));
        } else if self.checks.transport_loss {
            report.push_str(tr(
                en,
                "\r\nİki HTTPS hedefi yanıt vermiyor.",
                "\r\nBoth HTTPS controls unresponsive.",
            ));
        } else if self.checks.internet.is_some_and(|h| !h.outcome.verified()) {
            report.push_str(tr(en, "\r\nTek hedef hatası kesinti kanıtı değildir. Başka bir hedefle karşılaştırın.",
                "\r\nOne host failure does not prove an outage. Compare another destination."));
        }
        report
    }
}

pub fn network_checks() -> NetworkChecks {
    let mut checks = state().overview.checks;
    checks.cleanup = trace::cleanup();
    checks
}

pub(crate) fn passive(generation: u64, failed: usize, fresh: &dyn Fn(Instant) -> bool) -> Control {
    let (scope, measured, result) = {
        let s = state();
        let Some((scope, round)) = &s.overview.active else {
            return Control::Unknown;
        };
        (
            *scope,
            s.overview.generation(),
            Control::from_round(round, failed, fresh),
        )
    };
    // Never hold the Doctor lock while reading adapter policy. Recheck the
    // grant and generation afterwards in case Stop or revocation raced it.
    result.admitted(measured, generation, || {
        if !scope.current() {
            return false;
        }
        let s = state();
        s.connected && s.overview.generation() == generation && scope.live()
    })
}

pub(crate) fn publish(generation: u64, round: Round, scope: Option<Scope>) {
    let mut s = state();
    if s.overview.checks.generation == generation && round.measured() {
        s.overview.measured(round, scope);
        changed();
    }
}

fn start(mode: Mode, consent: Option<u64>) -> io::Result<(u64, bool)> {
    let mut s = state();
    // Check inside the admission lock, not only before queuing the worker.
    if consent.is_some_and(|expected| expected != s.overview.checks.generation) {
        return Err(io::ErrorKind::Interrupted.into());
    }
    if s.overview.busy() || s.ticket.is_some()
        || (s.observation.is_some() && s.status == Status::Inspecting)
    {
        return Err(io::ErrorKind::WouldBlock.into());
    }
    s.stop_observation();
    s.status = Status::Idle;
    s.inspection = None;
    s.aaaa = None;
    s.overview.begin(mode);
    if mode == Mode::Network { comparison::approve(); }
    changed();
    Ok((s.overview.checks.generation, s.connected))
}

/// Worker thread only. No DNS name is sent to an unverified responder.
pub fn inspect_local() -> io::Result<()> {
    let (generation, connected) = start(Mode::Local, None)?;
    let session = Timed::measure(|| if connected { Finding::On } else { Finding::Off });
    let service = Timed::measure(|| service(automatic::service_health()));
    let policy = Timed::measure(|| policy(nrpt::inspect()));
    let at = Instant::now();
    let (udp, tcp) = crate::tunnel::dns::diagnostic_pair();
    let elapsed = at.elapsed();
    let tcp = Timed { outcome: responder(tcp), at: Instant::now(), elapsed };
    let responder = tcp.with(responder(udp));
    let mut s = state();
    if s.overview.current(generation, Mode::Local) {
        s.overview.local = Some(Local {
            session, service, responder, tcp,
            root: policy.with(policy.outcome.0), rule: policy.with(policy.outcome.1),
        });
        s.overview.running = None;
        changed();
    }
    Ok(())
}

/// Worker thread only, after explicit consent. A DNS failure skips HTTPS;
/// neither probe writes tunnel evidence or changes any route.
pub fn inspect_network(consent: u64) -> io::Result<()> {
    let (generation, connected) = start(Mode::Network, Some(consent))?;
    let scope = Scope::capture(false);
    let result = scope
        .ok_or_else(|| io::Error::from(io::ErrorKind::Interrupted))
        .and_then(|scope| {
            Batch::filtered(scope, connected, || {
                !state().overview.current(generation, Mode::Network)
            })
        });
    let mut s = state();
    let outcome = s
        .overview
        .finish_network(generation, scope.filter(|_| connected), result);
    if let Ok(round) = &outcome {
        trace::manual(*round);
    }
    changed();
    outcome.map(|_| ())
}
