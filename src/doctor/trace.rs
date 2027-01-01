// SPDX-License-Identifier: AGPL-3.0-only
//! Only one attempt and one manual sample are retained. Transient routing
//! identity is used to reject a late result, never formatted or persisted.
use super::{changed, comparison::{self, Batch, Path, Round, Scope}, diagnostics};
use std::{fmt::Write, sync::Mutex, time::{Duration, Instant}};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Recheck {
    #[default]
    Ready,
    AwaitingRepair,
    Scheduled,
    Unavailable,
    Closed,
}

#[derive(Clone, Copy, Default)]
struct Attempt {
    id: u64,
    started: Option<Instant>,
    retries: u32,
    // Monotonic offsets. A missing event is not a successful check.
    at: [Option<Duration>; 10],
    scope: Option<Scope>,
    baseline: Option<Round>,
    active: Option<Round>,
    repeat: Option<Round>,
    restored: Option<Round>,
    recheck: Recheck,
    manual: Option<Round>,
    preparation: Option<Duration>,
    physical: Option<bool>,
    ipv6_enabled: Option<bool>,
    ipv6_route: Option<bool>,
    dns_v6: bool,
    tunnel_v6: Option<bool>,
    counts: Option<[u32; 7]>,
    previous: [u32; 2],
    packet_too_big: u64,
    local: Option<bool>,
    effective: Option<bool>,
    exited: Option<bool>,
    released: Option<bool>,
    retried_cleanup: Option<bool>,
    reconnect: Option<bool>,
    verified: Option<Instant>,
}
static LAST: Mutex<Option<Attempt>> = Mutex::new(None);

fn set<T>(f: impl FnOnce(&mut Attempt) -> T) -> T {
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    let result = f(last.get_or_insert_with(Attempt::default));
    changed();
    result
}
fn get() -> Attempt { LAST.lock().unwrap_or_else(|e| e.into_inner()).unwrap_or_default() }
impl Attempt {
    fn mark(&mut self, i: usize) {
        if let Some(start) = self.started { self.at[i].get_or_insert_with(|| start.elapsed()); }
    }
    fn clean(self) -> Option<bool> {
        if self.retried_cleanup == Some(false) { return Some(false); }
        if self.retried_cleanup == Some(true) { return Some(true); }
        Some(self.local? && self.effective? && self.exited? && self.released?)
    }

    fn begin_restore(&mut self, connected: bool) {
        // An old attempt can remain visible while Off. Only a live session
        // whose temporary policy was actually armed can defer a return test.
        self.recheck = if connected && self.at[2].is_some() && self.recheck == Recheck::Ready
            && self.restored.is_none() {
            Recheck::AwaitingRepair
        } else {
            Recheck::Closed
        };
    }

    fn repaired(&mut self, clean: bool) -> bool {
        self.retried_cleanup = Some(clean);
        if clean { self.local = Some(true); self.effective = Some(true); }
        let deferred = clean && self.recheck == Recheck::AwaitingRepair && self.restored.is_none();
        if !deferred { self.recheck = Recheck::Closed; }
        self.restored = None;
        self.at[9] = None;
        self.mark(8);
        deferred
    }

    fn reserve(&mut self, source: Recheck) -> bool {
        if self.recheck != source || self.at[2].is_none() || self.clean() != Some(true)
            || self.restored.is_some() { return false; }
        self.recheck = Recheck::Scheduled;
        true
    }

    fn complete(&mut self, id: u64, round: Option<Round>) -> bool {
        if self.id != id || self.recheck != Recheck::Scheduled { return false; }
        self.restored = round;
        self.recheck = if round.is_some() {
            self.mark(9);
            Recheck::Closed
        } else { Recheck::Unavailable };
        true
    }
}

pub fn begin_attempt(id: u64, retries: u32) {
    comparison::cancel();
    set(|a| *a = Attempt { id, retries, started: Some(Instant::now()), ..Default::default() });
}
pub(crate) fn preparing(scope: Option<Scope>) { set(|a| { a.scope = scope; a.mark(0); }); }
pub(crate) fn handshake() { set(|a| a.mark(1)); }
pub(crate) fn before(round: Round, delay: Duration) {
    set(|a| { a.baseline = Some(round); a.preparation = Some(delay); });
}
pub(crate) fn armed() { set(|a| a.mark(2)); }
pub(crate) fn active(round: Round, repeat: bool) {
    set(|a| if repeat { a.repeat = Some(round); } else { a.active = Some(round); });
}
pub(crate) fn physical(ok: bool) { set(|a| a.physical = Some(ok)); }
pub(crate) fn network(enabled: Option<bool>, route: bool) {
    set(|a| {
        a.ipv6_enabled = enabled;
        a.ipv6_route = Some(route);
        a.dns_v6 = false;
        if let Some(c) = a.counts {
            a.previous = [c[0], c[1]];
        }
        a.scope = None;
        a.baseline = None;
        a.active = None;
        a.repeat = None;
        a.manual = None;
        a.physical = None;
    });
}
pub(crate) fn prepared_dns(v6: bool, supported: bool) {
    set(|a| {
        a.dns_v6 = v6;
        a.tunnel_v6 = Some(supported);
    });
}
pub(crate) fn traffic(counts: [u32; 7], ptb: u64, v6_dns: bool) {
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    let Some(a) = last.as_mut() else { return };
    if a.counts != Some(counts) || a.packet_too_big != ptb || (v6_dns && !a.dns_v6) {
        a.counts = Some(counts);
        a.packet_too_big = ptb;
        a.dns_v6 |= v6_dns;
        changed();
    }
}
pub(crate) fn issue() { set(|a| a.mark(3)); }
pub fn manual_stop(id: u64) { set(|a| if a.id == id { a.mark(4); }); }
pub(crate) fn policy(clean: bool) {
    set(|a| {
        if clean { a.local = Some(true); a.effective = Some(true); }
        a.mark(5);
    });
}
pub(crate) fn worker(exited: bool, released: bool) {
    set(|a| { a.exited = Some(exited); a.released = Some(released); a.mark(6); });
}
pub(crate) fn tunnel(at: Instant) { set(|a| a.verified = Some(at)); }
pub(crate) fn after(round: Round) { set(|a| { a.restored = Some(round); a.mark(9); }); }
pub(super) fn manual(round: Round) { set(|a| a.manual = Some(round)); }
pub(super) fn cleanup() -> Option<bool> { get().clean() }

// A delayed recheck cannot hold up Stop, uninstall, the retry controller or
// a new connection. Do not start a second check on duplicate Stop/restore.
fn recheck(id: u64, source: Recheck) -> bool {
    let Some(scope) = Scope::capture(false) else { return false };
    let generation = super::network_checks().generation;
    if !set(|a| a.id == id && a.scope.is_none_or(|old| old.same_network(scope)) && a.reserve(source)) {
        return false;
    }
    let job = std::thread::Builder::new().name("routeleap-after".into()).spawn(move || {
        let cancelled = || {
            let a = get();
            a.id != id || a.recheck != Recheck::Scheduled || super::network_checks().generation != generation
        };
        let round = Batch::filtered(scope, false, cancelled).ok().flatten();
        if set(|a| a.complete(id, round)) && let Some(round) = round {
            diagnostics::publish(generation, round, None);
        }
    });
    if job.is_err() { set(|a| a.complete(id, None)); }
    job.is_ok()
}

pub fn finish_connection_attempt(id: u64, reconciliation: Option<bool>, manual: bool, scheduled: bool) {
    set(|a| if a.id == id {
        a.mark(7);
        a.reconnect = Some(scheduled);
        // Restore may already have finished after the controller drained.
        if a.recheck == Recheck::Ready {
            a.retried_cleanup = reconciliation;
            if reconciliation == Some(true) { a.local = Some(true); a.effective = Some(true); }
        }
        a.mark(8);
    });
    let a = get();
    if a.id == id && a.recheck == Recheck::Ready && reconciliation == Some(false) {
        // A lost acknowledgement isn't enough to say which side failed.
        inspect_residuals(id);
    }
    if a.recheck == Recheck::Ready && let Some(round) = a.restored && a.id == id && !scheduled
        && let (Some(before), Some(now)) = (a.scope, Scope::capture(false)) && before.same_network(now) {
        diagnostics::publish(super::network_checks().generation, round, None);
    }
    if manual && !scheduled && a.recheck == Recheck::Ready { recheck(id, Recheck::Ready); }
}
fn inspect_residuals(id: u64) {
    let _ = std::thread::Builder::new().name("routeleap-inventory".into()).spawn(move || {
        if let Ok(p) = crate::automatic::nrpt::inspect() {
            set(|a| if a.id == id && a.retried_cleanup == Some(false) {
                a.local = Some(!p.owned && !p.ambiguous);
                a.effective = (!p.conflict).then_some(!p.effective);
            });
        }
    });
}
pub fn begin_restore() {
    let connected = super::state().connected;
    set(|a| a.begin_restore(connected));
}

/// The result indicates scheduling, not whether the Internet was reachable.
pub fn repaired(clean: bool) -> bool {
    let (id, deferred) = set(|a| (a.id, a.repaired(clean)));
    if !clean { inspect_residuals(id); }
    deferred && recheck(id, Recheck::AwaitingRepair)
}

fn yn(v: Option<bool>, en: bool) -> &'static str {
    match (v, en) { (Some(true), true) => "yes", (Some(false), true) => "no",
        (Some(true), false) => "evet", (Some(false), false) => "hayır", _ => "?" }
}
fn describe(a: &Attempt, en: bool) -> String {
    let tr = |tr, english| if en { english } else { tr };
    let mut s = format!("{} #{} · {} {} · ? = {}", tr("Deneme", "Attempt"), a.id,
        tr("yeniden deneme", "retries"), a.retries, tr("ölçülmedi / belirsiz", "not measured / unknown"));
    let names = if en { ["start", "handshake", "effective", "fault", "stop requested", "policy check", "worker check", "controller returned", "final", "return test"] }
        else { ["başlangıç", "el sıkışması", "etkin", "sorun", "kesme isteği", "ilke kontrolü", "işçi kontrolü", "denetleyici döndü", "son durum", "dönüş testi"] };
    let mut events = (0..10).filter_map(|i| a.at[i].map(|at| (at, i))).collect::<Vec<_>>();
    events.sort_unstable();
    for (at, i) in events { let _ = write!(s, " · {} +{} ms", names[i], at.as_millis()); }
    if a.at[2].is_some() {
        s.push_str(tr("\r\nBaşlangıç: yerel ve etkin kök boş · UDP + TCP hazır · geçici kök doğrulandı",
            "\r\nBefore: no local or effective root · UDP + TCP ready · temporary root verified"));
    }
    for (label, value) in [
        (tr("Yerel kayıt kaldırıldı", "Local rule removed"), a.local),
        (tr("Etkin kök bırakıldı", "Effective root released"), a.effective),
        (tr("İşçi çıktı", "Worker exited"), a.exited),
        (tr("Oturum filtreleri bırakıldı", "Session filters released"), a.released),
        (tr("Ek uzlaştırma başarılı", "Reconciliation succeeded"), a.retried_cleanup),
        (tr("Yeniden deneme planlandı", "Retry scheduled"), a.reconnect),
        (tr("Fiziksel DNS + HTTPS", "Adapter DNS + HTTPS"), a.physical),
        (tr("Windows IPv6 etkin (bağdaştırıcı)", "Windows IPv6 enabled (adapter)"), a.ipv6_enabled),
        (tr("IPv6 rotası var", "IPv6 route available"), a.ipv6_route),
        (
            tr(
                "DNS sunucusuna IPv6 üzerinden erişildi",
                "DNS server reached over IPv6",
            ),
            a.dns_v6.then_some(true),
        ),
        (
            tr(
                "Tünel IPv6 destekliyor (profil)",
                "IPv6 tunnel support (profile)",
            ),
            a.tunnel_v6,
        ),
        (
            tr(
                "Çift yönlü IPv6 tünel paketleri gözlendi",
                "Two-way IPv6 tunnel packets observed",
            ),
            a.counts
                .and_then(|c| (c[0] > a.previous[0] && c[1] > a.previous[1]).then_some(true)),
        ),
    ] {
        let _ = write!(s, "\r\n{label}: {}", yn(value, en));
    }
    if let Some([out, incoming, denied, syn, ack, tcp, udp]) = a.counts {
        let _ = write!(
            s,
            "\r\n{}: {out}/{incoming}/{denied} · MSS SYN/ACK {syn}/{ack} · {} TCP/UDP {tcp}/{udp} · ICMPv6 PTB {}",
            tr(
                "IPv6 oturumu gidiş/dönüş/desteksiz",
                "Session IPv6 out/in/unsupported"
            ),
            tr("boyut aşımı", "oversize"),
            a.packet_too_big
        );
    }
    if a.at[3].is_some() && (a.physical != Some(true) || a.restored.is_none()) {
        s.push_str(tr("\r\nNeden doğrulanamadı.", "\r\nCause not confirmed."));
    }
    let _ = write!(s, "\r\n{}: {}", tr("Bu denemede son tünel TLS", "Last tunnel TLS in attempt"),
        a.verified.map_or_else(|| "?".into(), |t| format!("{} {}", t.elapsed().as_secs(), tr("sn önce", "s ago"))));
    if let Some(delay) = a.preparation { let _ = write!(s, "\r\n{}: {} ms", tr("Hazırlığa ek bekleme", "Additional preparation wait"), delay.as_millis()); }
    for (label, stage) in [(tr("Önce", "Before"), a.baseline), (tr("Etkin", "Active"), a.active),
        (tr("Tekrar", "Repeat"), a.repeat), (tr("Geri alma sonrası", "After removal"), a.restored),
        (tr("Son elle ölçüm", "Last manual measurement"), a.manual)] {
        let _ = write!(s, "\r\n{label}: ");
        let Some(round) = stage else { s.push('?'); continue };
        let _ = write!(s, "{} ms · NCSI {}", round.elapsed.as_millis(), yn(round.hint, en));
        for (i, row) in round.rows.iter().enumerate() {
            let path = match row.path {
                Path::Unknown => "?", Path::OutsideSession => tr("oturum dışı", "outside session"),
                Path::Direct => tr("doğrudan", "direct"), Path::Tunnel => tr("tünel", "tunnel"),
                Path::Blocked => tr("engellendi", "blocked"),
            };
            let _ = write!(s, "\r\n  {} #{} · Windows DNS ", if i < 2 { "A" } else { "AAAA" }, 1 + i % 2);
            if let Some(d) = row.dns { let _ = write!(s, "{} {} ms", d.outcome.label(en), d.elapsed.as_millis()); } else { s.push('?'); }
            let _ = write!(s, " · {} {} · HTTPS ", tr("yerel varış", "local arrival"), yn(row.local, en));
            if let Some(h) = row.https { let _ = write!(s, "{} {} ms", h.outcome.label(en), h.elapsed.as_millis()); } else { s.push('?'); }
            let _ = write!(s, " · {path}");
            if row.path == Path::Direct && row.verified() && let Some(before) = a.baseline.map(|r| r.rows[i])
                && before.verified() && let (Some(pre), Some(post)) = (before.total(), row.total()) {
                let _ = write!(s, " · Δ {:+} ms", post.as_millis() as i64 - pre.as_millis() as i64);
            }
        }
    }
    if a.clean() == Some(true) {
        let result = match a.restored {
            None if a.recheck == Recheck::Scheduled =>
                tr("Temizlik tamam · DNS ve HTTPS kontrolü planlandı", "Cleanup complete · DNS and HTTPS recheck scheduled"),
            None if a.recheck == Recheck::Unavailable =>
                tr("Temizlik tamam · dönüş kontrolünde ölçüm alınamadı", "Cleanup complete · no return measurement available"),
            None => tr("Temizlik tamam · internet ölçülmedi", "Cleanup complete · Internet not measured"),
            Some(r) if !r.mixed() && (0..2).any(|f| r.pair(f).iter().all(|s| s.verified())) =>
                tr("Temizlik tamam · iki Windows DNS ve HTTPS kontrolü başarılı", "Cleanup complete · both Windows DNS and HTTPS controls passed"),
            Some(r) if r.rows.iter().all(|s| !s.resolved()) =>
                tr("Temizlik tamam · Windows DNS hâlâ doğrulanamadı", "Cleanup complete · Windows DNS still unverified"),
            Some(_) => tr("Temizlik tamam · bazı DNS veya HTTPS sonuçları eksik ya da hatalı", "Cleanup complete · incomplete or failed DNS or HTTPS controls"),
        };
        let _ = write!(s, "\r\n{result}");
    }
    s.push_str(tr("\r\nYeni istemci ölçümü; tarayıcı önbelleği, beklenen içerik, ses ve oyun işlevi sınanmadı.",
        "\r\nFresh client; browser cache, expected content, voice and game functions not tested."));
    s
}
pub(super) fn description(en: bool) -> String { describe(&get(), en) }
