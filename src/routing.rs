// SPDX-License-Identifier: AGPL-3.0-only
//! DPAPI-protected learned routes and direct exceptions.
use super::{profiles::Locked, secrets::Sensitive};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::Path,
    sync::{LazyLock, RwLock, atomic::{AtomicBool, AtomicU64, Ordering}},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const STORE: &str = "rules.dat";
const MAX_BYTES: usize = 16 * 1024 * 1024;
const LEGACY_DIRECT: &str = "direct.dat";
const LEGACY_HINTS: &str = "hints.dat";
const CRITICAL: &[&str] = &[
    "gov.tr", "bank.tr", "isbank.com.tr", "ziraatbank.com.tr", "garantibbva.com.tr",
    "akbank.com", "yapikredi.com.tr", "halkbank.com.tr", "vakifbank.com.tr", "teb.com.tr",
    "denizbank.com", "qnb.com.tr", "ing.com.tr", "kuveytturk.com.tr", "albaraka.com.tr",
    "ziraatkatilim.com.tr", "vakifkatilim.com.tr", "turkiyefinans.com.tr", "enpara.com",
    "example.com",
];
static REVISION: AtomicU64 = AtomicU64::new(0);
static RESET: AtomicU64 = AtomicU64::new(0);
static VIEW_ID: AtomicU64 = AtomicU64::new(0);
// Separate from the user's route table: connection health is not a learned rule.
static INTERNET: RwLock<&'static str> = RwLock::new("pending");

pub fn internet() -> &'static str {
    *INTERNET.read().unwrap_or_else(|e| e.into_inner())
}

pub(crate) fn set_internet(status: &'static str) {
    let mut current = INTERNET.write().unwrap_or_else(|e| e.into_inner());
    if *current != status {
        *current = status;
        VIEW_ID.fetch_add(1, Ordering::Release);
        request_sample();
    }
}
static FOREGROUND: AtomicBool = AtomicBool::new(true);
static SAMPLE_REQUEST: AtomicBool = AtomicBool::new(false);

pub fn request_sample() {
    SAMPLE_REQUEST.store(true, Ordering::Relaxed);
}

pub(crate) fn take_sample_request() -> bool {
    SAMPLE_REQUEST.swap(false, Ordering::Relaxed)
}

/// Controls UI-only statistics, never the data path or recovery checks.
pub fn set_foreground(visible: bool) {
    FOREGROUND.store(visible, Ordering::Relaxed);
}

pub(crate) fn telemetry_ms() -> u64 {
    if FOREGROUND.load(Ordering::Relaxed) { 1_000 } else { 10_000 }
}
#[derive(Clone)]
pub struct Route {
    pub name: String,
    pub reason: &'static str,
    pub app: bool,
    pub last_seen: u64,
    pub active: bool,
}

#[derive(Default)]
pub struct Snapshot {
    pub verified: bool,
    pub routes: Vec<Route>,
    pub saved_count: usize,
}

#[derive(Clone)]
struct State {
    learned: BTreeMap<(bool, String), Route>,
    excluded: BTreeSet<(bool, String)>,
    learning: bool,
    manual_sites: BTreeSet<String>,
    manual_apps: BTreeSet<(String, [u8; 32])>,
    scopes: BTreeSet<String>,
    sites: BTreeSet<String>,
    direct_sites: BTreeSet<String>,
    direct_apps: BTreeSet<String>,
    error: Option<io::ErrorKind>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            learned: BTreeMap::new(), excluded: BTreeSet::new(), learning: true,
            manual_sites: BTreeSet::new(), manual_apps: BTreeSet::new(), scopes: BTreeSet::new(),
            sites: BTreeSet::new(), direct_sites: BTreeSet::new(), direct_apps: BTreeSet::new(),
            error: None,
        }
    }
}

static STATE: LazyLock<RwLock<State>> = LazyLock::new(|| {
    let state = Locked::open().and_then(|store| load(&store))
        .unwrap_or_else(|e| State { error: Some(e.kind()), ..State::default() });
    RwLock::new(state)
});
static VIEW: RwLock<(Option<Instant>, Vec<Route>)> = RwLock::new((None, Vec::new()));

pub fn view_id() -> u64 { VIEW_ID.load(Ordering::Acquire) }

pub fn verified() -> bool {
    VIEW.read().unwrap_or_else(|e| e.into_inner()).0
        .is_some_and(|t| t.elapsed() < Duration::from_secs(300))
}

pub fn snapshot() -> Snapshot {
    let state = STATE.read().unwrap_or_else(|e| e.into_inner());
    let view = VIEW.read().unwrap_or_else(|e| e.into_inner());
    let mut routes = state.learned.clone();
    for name in &state.manual_sites {
        routes.insert((false, name.clone()), Route { name: name.clone(), reason: "manual", app: false, last_seen: 0, active: false });
    }
    for (name, _) in &state.manual_apps {
        routes.insert((true, name.clone()), Route { name: name.clone(), reason: "manual", app: true, last_seen: 0, active: false });
    }
    for route in &view.1 {
        let key = (route.app, route.name.to_lowercase());
        if is_direct(&state, &key.1, route.app) { continue; }
        let mut row = route.clone();
        if let Some(saved) = routes.get(&key) {
            row.reason = saved.reason;
            if row.last_seen == 0 { row.last_seen = saved.last_seen; }
        }
        routes.insert(key, row);
    }
    Snapshot {
        verified: view.0.is_some_and(|t| t.elapsed() < Duration::from_secs(300)),
        saved_count: routes.values().filter(|r| !is_direct(&state, &r.name, r.app)).count(),
        routes: routes.into_values().filter(|r| !is_direct(&state, &r.name, r.app)).collect(),
    }
}

pub(crate) fn publish(proof: Option<Instant>, routes: Vec<Route>) {
    *VIEW.write().unwrap_or_else(|e| e.into_inner()) = (proof, routes);
    VIEW_ID.fetch_add(1, Ordering::Release);
}

fn canonical(name: &str, app: bool) -> io::Result<String> {
    if app {
        let name = name.trim().to_lowercase();
        if !crate::automatic::bridge::valid_application(&name) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(name)
    } else {
        let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
        if !crate::automatic::bridge::exact(&name)
            || !crate::client_hello::valid_name(name.as_bytes())
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(name)
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

fn reason_code(reason: &str) -> Option<u8> {
    Some(match reason {
        "dns" => 1, "rst" => 2, "timeout" => 3, "tls-alert" => 4,
        "cached" => 5, "app" => 6,
        _ => return None,
    })
}

fn reason_from(code: u8) -> io::Result<&'static str> {
    match code {
        1 => Ok("dns"), 2 => Ok("rst"), 3 => Ok("timeout"),
        4 => Ok("tls-alert"), 5 => Ok("cached"), 6 => Ok("app"),
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

// Each row is type, reason, timestamp, name length, and UTF-8 name.
// Learned and excluded rows share one atomic DPAPI-protected replacement.
fn encode(state: &State) -> io::Result<Sensitive<Vec<u8>>> {
    let mut bytes = Sensitive(b"RLR1".to_vec());
    for ((app, name), route) in &state.learned {
        bytes.0.push(if *app { 1 } else { 0 });
        bytes.0.push(reason_code(route.reason).ok_or(io::ErrorKind::InvalidData)?);
        bytes.0.extend_from_slice(&route.last_seen.to_le_bytes());
        bytes.0.extend_from_slice(&(name.len() as u16).to_le_bytes());
        bytes.0.extend_from_slice(name.as_bytes());
    }
    for (app, name) in &state.excluded {
        bytes.0.push(if *app { 3 } else { 2 });
        bytes.0.push(0);
        bytes.0.extend_from_slice(&0u64.to_le_bytes());
        bytes.0.extend_from_slice(&(name.len() as u16).to_le_bytes());
        bytes.0.extend_from_slice(name.as_bytes());
    }
    fn row(bytes: &mut Vec<u8>, kind: u8, value: &str) -> io::Result<()> {
        let len = u16::try_from(value.len()).map_err(|_| io::ErrorKind::InvalidData)?;
        bytes.push(kind);
        bytes.push(0);
        bytes.extend_from_slice(&0u64.to_le_bytes());
        bytes.extend_from_slice(&len.to_le_bytes());
        bytes.extend_from_slice(value.as_bytes());
        Ok(())
    }
    if !state.learning { row(&mut bytes.0, 4, "off")?; }
    for name in &state.manual_sites { row(&mut bytes.0, 5, name)?; }
    for (name, hash) in &state.manual_apps {
        use std::fmt::Write;
        let mut value = format!("{name}|");
        for byte in hash { write!(value, "{byte:02x}").unwrap(); }
        row(&mut bytes.0, 6, &value)?;
    }
    for name in &state.scopes { row(&mut bytes.0, 7, name)?; }
    if bytes.0.len() > MAX_BYTES { return Err(io::ErrorKind::OutOfMemory.into()); }
    Ok(bytes)
}

fn decode(bytes: &[u8]) -> io::Result<State> {
    let mut data = bytes.strip_prefix(b"RLR1").ok_or(io::ErrorKind::InvalidData)?;
    let mut state = State::default();
    while !data.is_empty() {
        if data.len() < 12 { return Err(io::ErrorKind::InvalidData.into()); }
        let kind = data[0];
        let code = data[1];
        let timestamp = u64::from_le_bytes(data[2..10].try_into().unwrap());
        let len = u16::from_le_bytes(data[10..12].try_into().unwrap()) as usize;
        data = &data[12..];
        if len == 0 || data.len() < len || kind > 7 { return Err(io::ErrorKind::InvalidData.into()); }
        let raw = std::str::from_utf8(&data[..len]).map_err(|_| io::ErrorKind::InvalidData)?;
        if kind >= 4 {
            if code != 0 || timestamp != 0 { return Err(io::ErrorKind::InvalidData.into()); }
            match kind {
                4 if raw == "off" && state.learning => state.learning = false,
                5 | 7 => {
                    let name = canonical(raw, false).map_err(|_| io::ErrorKind::InvalidData)?;
                    if name != raw || name.parse::<std::net::IpAddr>().is_ok() { return Err(io::ErrorKind::InvalidData.into()); }
                    let inserted = if kind == 5 { state.manual_sites.insert(name) } else { state.scopes.insert(name) };
                    if !inserted { return Err(io::ErrorKind::InvalidData.into()); }
                }
                6 => {
                    let (name, hex) = raw.rsplit_once('|').ok_or(io::ErrorKind::InvalidData)?;
                    if canonical(name, true).map_err(|_| io::ErrorKind::InvalidData)? != name || hex.len() != 64 {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    let mut hash = [0; 32];
                    for (i, pair) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
                        fn digit(b: u8) -> Option<u8> { match b { b'0'..=b'9' => Some(b-b'0'), b'a'..=b'f' => Some(b-b'a'+10), _ => None } }
                        hash[i] = digit(pair[0]).ok_or(io::ErrorKind::InvalidData)? * 16 + digit(pair[1]).ok_or(io::ErrorKind::InvalidData)?;
                    }
                    if !state.manual_apps.insert((name.to_owned(), hash)) { return Err(io::ErrorKind::InvalidData.into()); }
                }
                _ => return Err(io::ErrorKind::InvalidData.into()),
            }
            data = &data[len..];
            continue;
        }
        let app = kind & 1 != 0;
        let name = canonical(raw, app).map_err(|_| io::ErrorKind::InvalidData)?;
        if name != raw { return Err(io::ErrorKind::InvalidData.into()); }
        let key = (app, name.clone());
        if kind < 2 {
            let reason = reason_from(code)?;
            if state.learned.insert(key, Route { name, reason, app, last_seen: timestamp, active: false }).is_some() {
                return Err(io::ErrorKind::InvalidData.into());
            }
        } else if code != 0 || timestamp != 0 || !state.excluded.insert(key) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        data = &data[len..];
    }
    state.reindex();
    Ok(state)
}

impl State {
    fn exclude(&mut self, name: String, app: bool) -> bool {
        if !app && CRITICAL.contains(&name.as_str()) { return false; }
        // Reopening detection must not reinstate a previous manual grant.
        if app {
            self.manual_apps.retain(|(label, _)| label != &name);
        } else {
            self.manual_sites.remove(&name);
            self.scopes.remove(&name);
        }
        self.excluded.insert((app, name))
    }

    fn include(&mut self, name: String, app: bool) -> io::Result<bool> {
        if !app && CRITICAL.contains(&name.as_str()) { return Err(io::ErrorKind::PermissionDenied.into()); }
        Ok(self.excluded.remove(&(app, name)))
    }

    fn reindex(&mut self) {
        self.sites = self.learned.keys().filter(|(app, _)| !app).map(|(_, name)| name.clone()).collect();
        self.direct_sites = self.excluded.iter().filter(|(app, _)| !app).map(|(_, name)| name.clone()).collect();
        self.direct_apps = self.excluded.iter().filter(|(app, _)| *app).map(|(_, name)| name.clone()).collect();
    }
}

fn save(store: &Locked, state: &State) -> io::Result<()> {
    store.write_data(STORE, &mut encode(state)?.0, MAX_BYTES)
}

fn load(store: &Locked) -> io::Result<State> {
    if let Some(bytes) = store.read_data(STORE, MAX_BYTES)? {
        return decode(&bytes.0);
    }
    let mut state = State::default();
    let direct = store.read_data(LEGACY_DIRECT, 256 * 254)?;
    let hints = store.read_data(LEGACY_HINTS, 4 + 64 * (8 + 1 + 253))?;
    if let Some(bytes) = &direct {
        let text = std::str::from_utf8(&bytes.0).map_err(|_| io::ErrorKind::InvalidData)?;
        for raw in text.lines().filter(|s| !s.is_empty()) {
            let name = canonical(raw, false).map_err(|_| io::ErrorKind::InvalidData)?;
            state.excluded.insert((false, name));
        }
    }
    state.reindex();
    if let Some(bytes) = &hints {
        let mut data = bytes.0.strip_prefix(b"RLH1").ok_or(io::ErrorKind::InvalidData)?;
        let mut count = 0;
        while !data.is_empty() {
            if data.len() < 9 || count >= 64 { return Err(io::ErrorKind::InvalidData.into()); }
            count += 1;
            let timestamp = u64::from_le_bytes(data[..8].try_into().unwrap());
            let len = data[8] as usize;
            data = &data[9..];
            if len == 0 || data.len() < len { return Err(io::ErrorKind::InvalidData.into()); }
            let raw = std::str::from_utf8(&data[..len]).map_err(|_| io::ErrorKind::InvalidData)?;
            let name = canonical(raw, false).map_err(|_| io::ErrorKind::InvalidData)?;
            if raw != name || name.parse::<std::net::IpAddr>().is_ok() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if !is_direct(&state, &name, false) {
                let key = (false, name.clone());
                state.learned.insert(key, Route { name, reason: "cached", app: false, last_seen: timestamp, active: false });
            }
            data = &data[len..];
        }
    }
    // The new file is the migration marker. Legacy files remain intact on error.
    state.reindex();
    if direct.is_some() || hints.is_some() { save(store, &state)?; }
    Ok(state)
}

fn check(state: &State) -> io::Result<()> {
    state.error.map_or(Ok(()), |kind| Err(kind.into()))
}

fn mutate(preferences: bool, f: impl FnOnce(&mut State) -> io::Result<bool>) -> io::Result<()> {
    let mut state = STATE.write().unwrap_or_else(|e| e.into_inner());
    check(&state)?;
    let mut next = state.clone();
    if !f(&mut next)? { return Ok(()); }
    let store = Locked::open()?;
    save(&store, &next)?;
    next.reindex();
    *state = next;
    if preferences { REVISION.fetch_add(1, Ordering::Release); }
    VIEW_ID.fetch_add(1, Ordering::Release);
    Ok(())
}

#[cfg(feature = "desktop")]
pub(crate) fn reload() -> io::Result<()> {
    let mut state = STATE.write().unwrap_or_else(|e| e.into_inner());
    *state = load(&Locked::open()?)?;
    REVISION.fetch_add(1, Ordering::Release);
    VIEW_ID.fetch_add(1, Ordering::Release);
    Ok(())
}

pub fn exceptions() -> io::Result<Vec<(String, bool, bool)>> {
    let state = STATE.read().unwrap_or_else(|e| e.into_inner());
    check(&state)?;
    let mut result: Vec<_> = CRITICAL.iter().map(|s| ((*s).to_owned(), false, true)).collect();
    result.extend(state.excluded.iter().filter(|(app, name)| *app || !CRITICAL.contains(&name.as_str()))
        .map(|(app, name)| (name.clone(), *app, false)));
    Ok(result)
}


pub fn learning() -> bool {
    STATE.read().unwrap_or_else(|e| e.into_inner()).learning
}

pub fn set_learning(enabled: bool) -> io::Result<()> {
    mutate(true, |state| {
        if state.learning == enabled { return Ok(false); }
        state.learning = enabled;
        Ok(true)
    })
}

pub fn add_site(name: &str) -> io::Result<()> {
    let name = canonical(name, false)?;
    if name.parse::<std::net::IpAddr>().is_ok() { return Err(io::ErrorKind::InvalidInput.into()); }
    mutate(true, |state| {
        if is_direct(state, &name, false) { return Err(io::ErrorKind::PermissionDenied.into()); }
        Ok(state.manual_sites.insert(name))
    })
}

/// Identity is the SHA-256 of the UTF-8 lowercased canonical Windows path.
pub fn app_identity(path: &Path) -> io::Result<(String, [u8; 32])> {
    use windows_sys::Win32::Security::Cryptography::{BCryptHash, BCRYPT_SHA256_ALG_HANDLE};
    if !path.is_absolute() { return Err(io::ErrorKind::InvalidInput.into()); }
    let path = std::fs::canonicalize(path)?;
    let name = path.file_name().and_then(|s| s.to_str()).ok_or(io::ErrorKind::InvalidInput)?;
    let name = canonical(name, true)?;
    let path = path.to_str().ok_or(io::ErrorKind::InvalidInput)?;
    let path = if let Some(rest) = path.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else {
        path.strip_prefix(r"\\?\").unwrap_or(path).to_owned()
    };
    let normalized = path.replace('/', "\\").to_lowercase();
    let len = u32::try_from(normalized.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    let mut hash = [0u8; 32];
    let status = unsafe {
        BCryptHash(BCRYPT_SHA256_ALG_HANDLE, std::ptr::null(), 0, normalized.as_ptr(), len, hash.as_mut_ptr(), 32)
    };
    if status < 0 { return Err(io::ErrorKind::Other.into()); }
    Ok((name, hash))
}

pub fn add_app(path: &Path) -> io::Result<()> {
    let (name, hash) = app_identity(path)?;
    mutate(true, |state| {
        if is_direct(state, &name, true) { return Err(io::ErrorKind::PermissionDenied.into()); }
        Ok(state.manual_apps.insert((name, hash)))
    })
}

pub fn manual_sites() -> Vec<String> {
    STATE.read().unwrap_or_else(|e| e.into_inner()).manual_sites.iter().cloned().collect()
}

pub fn manual_apps() -> Vec<(String, [u8; 32])> {
    STATE.read().unwrap_or_else(|e| e.into_inner()).manual_apps.iter().cloned().collect()
}

// The PSL policy independently rejects public suffixes, shared tenants and
// protected names; limit eligible TLDs to familiar single-label suffixes.
fn safe_scope(name: &str) -> bool {
    let Some((_, tld)) = name.rsplit_once('.') else { return false };
    matches!(tld, "com" | "net" | "org" | "info" | "biz")
        && crate::doctor::scope_safe(name)
}

pub fn cover(name: &str) -> io::Result<()> {
    let name = canonical(name, false)?;
    if name.parse::<std::net::IpAddr>().is_ok() || !safe_scope(&name) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    mutate(true, |state| {
        if is_direct(state, &name, false) { return Err(io::ErrorKind::PermissionDenied.into()); }
        if !state.manual_sites.contains(&name) && !state.learned.contains_key(&(false, name.clone())) {
            return Err(io::ErrorKind::NotFound.into());
        }
        Ok(state.scopes.insert(name))
    })
}

pub fn covered(name: &str) -> bool {
    let Ok(name) = canonical(name, false) else { return false };
    STATE.read().unwrap_or_else(|e| e.into_inner()).scopes.contains(&name)
}

pub fn forced(name: &str) -> bool {
    let Ok(name) = canonical(name, false) else { return false };
    let state = STATE.read().unwrap_or_else(|e| e.into_inner());
    if is_direct(&state, &name, false) { return false; }
    state.manual_sites.contains(&name) || state.scopes.iter().any(|scope|
        name == *scope || name.strip_suffix(scope).is_some_and(|prefix| prefix.ends_with('.')))
}

pub fn exclude_target(name: &str, app: bool) -> io::Result<()> {
    let name = canonical(name, app)?;
    mutate(true, |state| Ok(state.exclude(name, app)))
}

pub fn include_target(name: &str, app: bool) -> io::Result<()> {
    let name = canonical(name, app)?;
    mutate(true, |state| state.include(name, app))
}


pub fn reset() -> io::Result<()> {
    let mut state = STATE.write().unwrap_or_else(|e| e.into_inner());
    check(&state)?;
    let mut next = state.clone();
    next.learned.clear();
    next.manual_sites.clear();
    next.manual_apps.clear();
    next.scopes.clear();
    save(&Locked::open()?, &next)?;
    next.reindex();
    *state = next;
    RESET.fetch_add(1, Ordering::AcqRel);
    REVISION.fetch_add(1, Ordering::Release);
    VIEW_ID.fetch_add(1, Ordering::Release);
    Ok(())
}

pub(crate) fn cached_names() -> Vec<String> {
    let state = STATE.read().unwrap_or_else(|e| e.into_inner());
    let mut routes: Vec<_> = state.learned.values()
        .filter(|r| !r.app && !is_direct(&state, &r.name, false)).collect();
    routes.sort_unstable_by(|a, b| b.last_seen.cmp(&a.last_seen).then_with(|| a.name.cmp(&b.name)));
    routes.into_iter().map(|r| r.name.clone()).collect()
}

pub(crate) fn saved(name: &str) -> bool {
    let state = STATE.read().unwrap_or_else(|e| e.into_inner());
    state.sites.contains(name) && !is_direct(&state, name, false)
}

pub(crate) fn remember_verified(name: &str, app: bool, reason: &'static str, reset_revision: u64) -> io::Result<()> {
    let name = canonical(name, app)?;
    if (!app && name.parse::<std::net::IpAddr>().is_ok()) || reason_code(reason).is_none() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let timestamp = now();
    {
        let state = STATE.read().unwrap_or_else(|e| e.into_inner());
        check(&state)?;
        if reset_revision != RESET.load(Ordering::Acquire) { return Ok(()); }
        if is_direct(&state, &name, app) { return Err(io::ErrorKind::PermissionDenied.into()); }
        if state.learned.get(&(app, name.clone())).is_some_and(|r|
            r.last_seen == timestamp && (reason == "cached" || r.reason == reason)) {
            return Ok(());
        }
    }
    mutate(false, |state| {
        if reset_revision != RESET.load(Ordering::Acquire) || !state.learning { return Ok(false); }
        if is_direct(state, &name, app) { return Err(io::ErrorKind::PermissionDenied.into()); }
        let key = (app, name.clone());
        let previous = state.learned.get(&key);
        let reason = if reason == "cached" { previous.map_or(reason, |r| r.reason) } else { reason };
        if previous.is_some_and(|r| r.reason == reason && r.last_seen >= timestamp) { return Ok(false); }
        state.learned.insert(key, Route { name, reason, app, last_seen: timestamp, active: false });
        Ok(true)
    })
}

pub(crate) fn revisions() -> (u64, u64) {
    (REVISION.load(Ordering::Acquire), RESET.load(Ordering::Acquire))
}

fn is_direct(state: &State, name: &str, app: bool) -> bool {
    if app { return state.direct_apps.contains(&name.to_lowercase()); }
    let mut part = name;
    loop {
        if CRITICAL.contains(&part) || state.direct_sites.contains(part) { return true; }
        let Some((_, rest)) = part.split_once('.') else { return false };
        part = rest;
    }
}

pub(crate) fn direct(name: &str) -> bool {
    is_direct(&STATE.read().unwrap_or_else(|e| e.into_inner()), name, false)
}

pub(crate) fn direct_app(name: &str) -> bool {
    is_direct(&STATE.read().unwrap_or_else(|e| e.into_inner()), name, true)
}

pub(crate) fn app_exclusions() -> Vec<String> {
    STATE.read().unwrap_or_else(|e| e.into_inner()).excluded.iter()
        .filter(|(app, _)| *app).map(|(_, name)| name.clone()).collect()
}
