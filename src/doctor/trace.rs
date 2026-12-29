// SPDX-License-Identifier: AGPL-3.0-only
//! Only one attempt and one manual sample are retained. Transient routing
//! identity is used to reject a late result, never formatted or persisted.
use super::{changed, comparison::{self, Batch, Path, Round, Scope}, diagnostics};
use std::{fmt::Write, sync::Mutex, time::{Duration, Instant}};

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
    manual: Option<Round>,
    preparation: Option<Duration>,
    physical: Option<bool>,
    local: Option<bool>,
    effective: Option<bool>,
    exited: Option<bool>,
    released: Option<bool>,
    retried_cleanup: Option<bool>,
    reconnect: Option<bool>,
    verified: Option<Instant>,
}
static LAST: Mutex<Option<Attempt>> = Mutex::new(None);

fn set(f: impl FnOnce(&mut Attempt)) {
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    f(last.get_or_insert_with(Attempt::default));
    changed();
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
fn recheck(id: u64) {
    let Some(scope) = Scope::capture(false) else { return };
    let a = get();
    if a.id != id || a.clean() != Some(true) || a.restored.is_some()
        || a.scope.is_some_and(|old| !old.same_network(scope)) { return; }
    let generation = super::network_checks().generation;
    let _ = std::thread::Builder::new().name("routeleap-after".into()).spawn(move || {
        let cancelled = || get().id != id || super::network_checks().generation != generation;
        if cancelled() || !scope.current() { return; }
        let Some(round) = Batch::begin(scope, false, |_| true).and_then(|b| b.wait(cancelled)) else { return };
        if !scope.current() || cancelled() { return; }
        set(|a| if a.id == id { a.restored = Some(round); a.mark(9); });
        diagnostics::publish(generation, round);
    });
}

pub fn finish_connection_attempt(id: u64, reconciliation: Option<bool>, manual: bool, scheduled: bool) {
    set(|a| if a.id == id {
        a.mark(7);
        a.reconnect = Some(scheduled);
        a.retried_cleanup = reconciliation;
        if reconciliation == Some(true) { a.local = Some(true); a.effective = Some(true); }
        a.mark(8);
    });
    let a = get();
    if a.id == id && reconciliation == Some(false) {
        // A lost acknowledgement isn't enough to say which side failed.
        inspect_residuals(id);
    }
    if let Some(round) = a.restored && a.id == id && !scheduled
        && let (Some(before), Some(now)) = (a.scope, Scope::capture(false)) && before.same_network(now) {
        diagnostics::publish(super::network_checks().generation, round);
    }
    if manual && !scheduled { recheck(id); }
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
pub fn repaired(clean: bool) {
    set(|a| {
        a.retried_cleanup = Some(clean);
        if clean { a.local = Some(true); a.effective = Some(true); }
        a.restored = None;
        a.mark(8);
    });
    if clean { recheck(get().id); } else { inspect_residuals(get().id); }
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
        (tr("Fiziksel DNS + TLS", "Adapter DNS + TLS"), a.physical),
    ] { let _ = write!(s, "\r\n{label}: {}", yn(value, en)); }
    let _ = write!(s, "\r\n{}: {}", tr("Bu denemede son tünel TLS", "Last tunnel TLS in attempt"),
        a.verified.map_or_else(|| "?".into(), |t| format!("{} {}", t.elapsed().as_secs(), tr("sn önce", "s ago"))));
    if let Some(delay) = a.preparation { let _ = write!(s, "\r\n{}: {} ms", tr("Hazırlığa ek bekleme", "Additional preparation wait"), delay.as_millis()); }
    for (label, stage) in [(tr("Önce", "Before"), a.baseline), (tr("Etkin", "Active"), a.active),
        (tr("Tekrar", "Repeat"), a.repeat), (tr("Geri alma sonrası", "After removal"), a.restored), (tr("Elle test", "Manual"), a.manual)] {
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
            None => tr("Temizlik tamam · internet ölçülmedi", "Cleanup complete · Internet not measured"),
            Some(r) if (0..2).any(|f| r.pair(f).iter().all(|s| s.verified())) =>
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
