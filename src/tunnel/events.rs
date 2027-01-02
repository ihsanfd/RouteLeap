// SPDX-License-Identifier: AGPL-3.0-only
//! Only fixed fields enter the local journal. No error strings, paths, addresses or names.
use super::profiles::Locked;
use std::{
    collections::VecDeque,
    fmt::Write,
    io,
    sync::{LazyLock, Mutex, mpsc},
    time::{SystemTime, UNIX_EPOCH},
};

const FILE: &str = "events.dat";
const HEADER: &[u8] = b"RLE1";
const ROW: usize = 33;
const LIMIT: usize = 192;
const MAX: usize = HEADER.len() + LIMIT * ROW;
const FLOW: u8 = 32;

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Event {
    Connect = 1, Login, Update, Recover, Stop, Shutdown, Attempt, ServiceReady,
    WorkerReady, Network, Resume, Verified, Failure, Cleanup, Retry, Blocked,
    RetryNow, Port, Stalled, Disabled, Storage, GuardFailed, Cancelled,
    DnsBound, DnsReady, DnsEffective, DnsAnswer, CheckFailed, Restore,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Row {
    time: u64,
    generation: u64,
    kind: u8,
    token: u64,
    detail: u64,
}

#[derive(Default)]
struct Journal {
    rows: VecDeque<Row>,
    last_save: u64,
    generation: u64,
    failed: bool,
}

impl Journal {
    fn push(&mut self, row: Row) {
        // A burst of browser connections must not erase the lifecycle evidence.
        if self.rows.len() == LIMIT {
            if row.kind >= FLOW {
                let replace = self.rows.iter().position(|r| r.kind >= FLOW).or_else(|| {
                    self.rows.iter().position(|r| {
                        r.kind == Event::Retry as u8 || r.kind == Event::Verified as u8
                    })
                });
                let Some(index) = replace else { return };
                self.rows.remove(index);
            } else {
                self.rows.pop_front();
            }
        }
        self.rows.push_back(row);
    }

    fn encode(&self) -> Vec<u8> {
        let mut data = Vec::with_capacity(HEADER.len() + ROW * self.rows.len());
        data.extend_from_slice(HEADER);
        for row in &self.rows {
            data.push(row.kind);
            for value in [row.time, row.generation, row.token, row.detail] {
                data.extend_from_slice(&value.to_le_bytes());
            }
        }
        data
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let rows = bytes.strip_prefix(HEADER)?;
        if !rows.len().is_multiple_of(ROW) || bytes.len() > MAX { return None; }
        let mut log = Self::default();
        for data in rows.as_chunks::<ROW>().0 {
            let mut words = data[1..]
                .as_chunks::<8>()
                .0
                .iter()
                .copied()
                .map(u64::from_le_bytes);
            log.push(Row {
                kind: data[0],
                time: words.next()?,
                generation: words.next()?,
                token: words.next()?,
                detail: words.next()?,
            });
        }
        Some(log)
    }

    fn load() -> io::Result<Self> {
        let Some(data) = Locked::events()?.read_data(FILE, MAX)? else { return Ok(Self::default()) };
        Self::decode(&data.0).ok_or(io::ErrorKind::InvalidData.into())
    }
}

static LOG: LazyLock<Mutex<Journal>> = LazyLock::new(|| Mutex::new(Journal::load()
    .unwrap_or_else(|_| Journal { failed: true, ..Default::default() })));
static WRITER: LazyLock<mpsc::SyncSender<()>> = LazyLock::new(|| {
    let (tx, rx) = mpsc::sync_channel(1);
    let _ = std::thread::Builder::new().name("routeleap-journal".into()).spawn(move || {
        while rx.recv().is_ok() { flush(); }
    });
    tx
});
static SAVING: Mutex<()> = Mutex::new(());

fn log() -> std::sync::MutexGuard<'static, Journal> {
    LOG.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn flush() {
    let _writer = SAVING.lock().unwrap_or_else(|e| e.into_inner());
    let mut bytes = log().encode();
    let result = Locked::events().and_then(|store| store.write_data(FILE, &mut bytes, MAX));
    log().failed = result.is_err();
}

fn append(kind: u8, generation: Option<u64>, token: u64, detail: u64) {
    let time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64;
    let mut journal = log();
    let generation = generation.unwrap_or(journal.generation);
    if kind == Event::Attempt as u8 { journal.generation = generation; }
    journal.push(Row { time, generation, kind, token, detail });
    if (kind >= FLOW || (kind == Event::Verified as u8 && detail == 0))
        && time.abs_diff(journal.last_save) < 5_000 { return; }
    journal.last_save = time;
    drop(journal);
    // DPAPI and write-through disk IO must not delay a worker heartbeat.
    if let Err(mpsc::TrySendError::Disconnected(())) = WRITER.try_send(()) { log().failed = true; }
}

pub fn record(event: Event, generation: u64, detail: u64) {
    append(event as u8, Some(generation), 0, detail);
}

pub(crate) fn current(event: Event, detail: u64) {
    // Only the desktop controller opens an attempt journal. An isolated
    // resolver, test or command-line listener must not create account files.
    if LazyLock::get(&LOG).is_some() {
        append(event as u8, None, 0, detail);
    }
}

pub(crate) fn flow(code: u8, token: u64, detail: u64) {
    if LazyLock::get(&LOG).is_some() && (1..=13).contains(&code) {
        append(FLOW + code, None, token, detail);
    }
}

pub fn timeline(english: bool) -> String {
    format_timeline(&log(), english)
}

fn format_timeline(journal: &Journal, english: bool) -> String {
    const LABELS: [(&str, &str); 30] = [
        ("?", "?"), ("Bağlan", "Connect"), ("Oturum açma", "Login"), ("Güncelleme", "Update"),
        ("Panel kurtarma", "Panel recovery"), ("Kullanıcı durdurdu", "Stopped by user"),
        ("Kapanış", "Shutdown"), ("Deneme / port sırası", "Attempt / port index"),
        ("Hizmet hazır", "Service ready"), ("İşçi hazır", "Worker ready"), ("Ağ değişti", "Network changed"),
        ("Uyandı", "Resumed"), ("Tünel doğrulandı (1=ilk)", "Tunnel verified (1=first)"), ("Hata", "Failure"),
        ("Temizlik (1=tamam)", "Cleanup (1=confirmed)"), ("Sonraki deneme ms", "Retry in ms"),
        ("İşlem gerekiyor", "Action required"), ("Şimdi dene", "Retry now"), ("Port başarısız", "Port failed"),
        ("Veri akışı durdu", "No tunnel traffic"), ("Sürdürme kapalı", "Resume disabled"),
        ("Kayıt hatası", "Storage error"), ("Koruma başlatılamadı", "Recovery guard unavailable"),
        ("İptal edildi", "Cancelled"),
        ("DNS soketi açıldı", "DNS socket bound"), ("Yerel DNS yanıtladı", "Local DNS answered"),
        ("DNS ilkesi etkin", "DNS policy effective"), ("İlk normal DNS yanıtı", "First regular DNS reply"),
        ("Kontrol başarısız (1=DNS 2=TLS 3=yol 4=doğrudan)", "Check failed (1=DNS 2=TLS 3=path 4=direct)"),
        ("Geçici kural temizliği (1=doğrulandı)", "Temporary rule cleanup (1=verified)"),
    ];
    const PATHS: [(&str, &str); 14] = [("?", "?"), ("Yeni tünel akışı", "New tunnel flow"),
        ("Tünel yanıtı", "Tunnel response"), ("Mevcut tünel akışı", "Reused tunnel flow"),
        ("Doğrudan", "Direct"), ("Bekliyor", "Pending"), ("Belirsiz", "Ambiguous"),
        ("Doğrulanmadı", "Unverified"), ("Sıfırlandı", "Reset"),
        ("Doğrudan yanıt", "Direct response"), ("Mevcut doğrudan akış", "Reused direct flow"),
        ("Doğrudan sıfırlandı", "Direct reset"),
        ("Siteye özel adres kullanılmadı", "No site-specific address"),
        (
            "Doğrudan TLS başlangıcında TCP sıfırlandı",
            "Direct TCP reset during TLS startup",
        ),
    ];
    const FAILURES: [&str; 22] = [
        "other",
        "WireSock",
        "NRPT",
        "busy",
        "service",
        "protocol",
        "driver",
        "cleanup",
        "profile",
        "service-stopped",
        "storage",
        "access-regression",
        "baseline-unknown",
        "rollback-unconfirmed",
        "https-access-regression",
        "wfp-filter-inventory",
        "dns-readiness",
        "dns-activation",
        "physical-dns",
        "ipv4-required",
        "tunnel-endpoint",
        "network-changed",
    ];
    let label = |pair: &(&'static str, &'static str)| if english { pair.1 } else { pair.0 };
    let mut text = String::from(if english { "Local events (UTC, newest first)\r\n" } else { "Yerel olaylar (UTC, son olay önce)\r\n" });
    if journal.failed { text.push_str(if english { "History not saved.\r\n" } else { "Geçmiş kaydedilemedi.\r\n" }); }
    let today = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() / 86_400;
    // One historical reference per code, not a recommendation to act now.
    // All unknown on-disk values share the last slot.
    let mut recorded = [false; FAILURES.len() + 1];
    for row in journal.rows.iter().rev() {
        let t = row.time;
        let day = (t / 86_400_000) as i64 - today as i64;
        let _ = write!(text, "D{day:+} {:02}:{:02}:{:02}.{:03} #{} ", t / 3_600_000 % 24,
            t / 60_000 % 60, t / 1000 % 60, t % 1000, row.generation);
        let d = row.detail;
        if row.kind > FLOW {
            let action = PATHS.get(usize::from(row.kind - FLOW)).unwrap_or(&PATHS[0]);
            let rule = ["?", "manual", "saved", "learned"].get((d >> 28 & 15) as usize).copied().unwrap_or("?");
            let source = ["?", "tunnel", "DoH", "map", "unknown", "physical"].get((d >> 24 & 15) as usize).copied().unwrap_or("?");
            if matches!(row.kind - FLOW, 12 | 13) || (row.kind - FLOW == 6 && d >> 24 & 15 == 4) {
                // A public ClientHello does not measure a DNS TTL or identify a browser.
                let _ = write!(text, "{} {:016x} {rule} DNS=? IPv{} proto={}\r\n",
                    label(action), row.token, d >> 8 & 255, d & 255);
            } else {
                let _ = write!(text, "{} {:016x} {rule} DNS={source} IPv{} proto={} TTL={}s p={} f={}\r\n",
                    label(action), row.token, d >> 8 & 255, d & 255, d >> 16 & 255, d >> 32 & 65535, d >> 48);
            }
        } else if row.kind == Event::Failure as u8 {
            let failure = FAILURES.get((d >> 32) as usize).unwrap_or(&"unknown");
            recorded[((d >> 32) as usize).min(FAILURES.len())] = true;
            let code = crate::support::connection(d >> 32);
            let _ = write!(text, "{}: {failure} ({}) · {code}\r\n", label(&LABELS[row.kind as usize]), d as u32);
        } else if row.kind == Event::Blocked as u8 {
            recorded[d.min(FAILURES.len() as u64) as usize] = true;
            let _ = write!(text, "{}: {}\r\n", label(&LABELS[row.kind as usize]), crate::support::connection(d));
        } else {
            let _ = write!(text, "{}: {d}\r\n", label(LABELS.get(row.kind as usize).unwrap_or(&LABELS[0])));
        }
    }
    if recorded.contains(&true) {
        text.push_str(if english {
            "\r\nHistory only · If a fault recurs, follow the current recovery warning first.\r\n"
        } else {
            "\r\nGeçmiş · Hata tekrarlanırsa önce güncel kurtarma uyarısını uygula.\r\n"
        });
        for (id, seen) in recorded.into_iter().enumerate() {
            if seen {
                let _ = write!(text, "{}: {}\r\n", crate::support::connection(id as u64),
                    crate::support::connection_action(id as u64, !english));
            }
        }
    }
    text
}
