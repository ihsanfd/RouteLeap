// SPDX-License-Identifier: AGPL-3.0-only
//! DPAPI-protected learned routes and direct exceptions.
use super::{profiles::Locked, secrets::Sensitive};
use std::{
    collections::{BTreeMap, BTreeSet},
    hash::BuildHasher,
    io,
    sync::{LazyLock, RwLock, atomic::{AtomicBool, AtomicU64, Ordering}},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[path = "routing/apps.rs"]
mod apps;
#[path = "routing/context.rs"]
mod context;
pub(crate) use context::{Scope, external_allowed, observable, route_allowed};
use apps::{Binding, Kind};
pub use apps::{Digest, Install, Key, add_app, all_matches, app_identity, app_installation, change_row, exclude_all, needs_original, rebind};
pub(crate) use apps::remember_app;

// Never overwrite the beta.2 store during an upgrade or while a rollback is possible.
const STORE: &str = "rules-v2.dat";
const PREVIOUS: &str = "rules.dat";
const MAX_BYTES: usize = 16 * 1024 * 1024;
const LEGACY_DIRECT: &str = "direct.dat";
const LEGACY_HINTS: &str = "hints.dat";
const CRITICAL: &[&str] = &[
    "gov.tr", "bank.tr", "isbank.com.tr", "ziraatbank.com.tr", "garantibbva.com.tr",
    "akbank.com", "yapikredi.com.tr", "halkbank.com.tr", "vakifbank.com.tr", "teb.com.tr",
    "denizbank.com", "qnb.com.tr", "ing.com.tr", "kuveytturk.com.tr", "albaraka.com.tr",
    "ziraatkatilim.com.tr", "vakifkatilim.com.tr", "turkiyefinans.com.tr", "enpara.com",
    ADAPTER_CONTROL,
];
static REVISION: AtomicU64 = AtomicU64::new(0);
static RESET: AtomicU64 = AtomicU64::new(0);
static DISCORD_ALIASES: AtomicU64 = AtomicU64::new(0);
static ACKNOWLEDGED: AtomicU64 = AtomicU64::new(0);
static DATA_ID: AtomicU64 = AtomicU64::new(0);
static VIEW_ID: AtomicU64 = AtomicU64::new(0);
#[path = "routing/connectivity.rs"]
mod connectivity;
pub use connectivity::{Check, Connectivity, Outcome, connectivity};
#[cfg(feature = "desktop")]
pub use connectivity::clear_connectivity;
#[cfg(feature = "desktop")]
pub(crate) use connectivity::publish as publish_connectivity;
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
    pub hash: Option<Digest>,
    pub reason: &'static str,
    pub app: bool,
    pub last_seen: u64,
    pub active: bool,
}

#[derive(Default)]
pub struct Snapshot {
    pub verified: bool,
    pub routes: Vec<Route>,
}

impl Snapshot {
    /// Group only the display of an existing pair. Neither DNS leases nor
    /// probe results, exclusions or manual grants cross host boundaries.
    pub fn rows(&self) -> impl Iterator<Item = (&Route, Option<&Route>)> {
        let mut pairs = BTreeMap::new();
        for route in &self.routes {
            if !route.app && let Some(base) = route.name.strip_prefix("www.")
                && base.contains('.') && !base.starts_with("www.")
            {
                // Snapshot order is Key (name, app, digest), so a site always
                // precedes any executables of the same name.
                let i = self.routes.partition_point(|r| r.name.as_str() < base);
                if self.routes.get(i).is_some_and(|r| !r.app && r.name == base) {
                    pairs.insert(base, route);
                }
            }
        }
        self.routes.iter().filter_map(move |route| {
            if route.app {
                return Some((route, None));
            }
            if route.name.strip_prefix("www.").is_some_and(|base| pairs.contains_key(base)) {
                return None;
            }
            Some((route, pairs.get(route.name.as_str()).copied()))
        })
    }
}

#[derive(Clone)]
struct State {
    learned: BTreeMap<(bool, String), Route>,
    excluded: BTreeSet<(bool, String)>,
    learning: bool,
    manual_sites: BTreeSet<String>,
    apps: BTreeMap<Digest, Binding>,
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
            manual_sites: BTreeSet::new(), apps: BTreeMap::new(), scopes: BTreeSet::new(),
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
// The controller consumes a global watermark. DNS, probes and leases instead
// compare the last relevant edit, including tombstones for remove + re-add.
// Store only session-local keyed tags, not a log of deleted names or queries.
const EDIT_LIMIT: usize = 8192;
#[derive(Default)]
struct Edits {
    salt: std::hash::RandomState,
    exact: BTreeMap<u64, u64>,
    trees: BTreeMap<u64, u64>,
    labels: BTreeMap<u64, u64>,
    installs: BTreeMap<Digest, u64>,
    loaded: u64,
    automatic: u64,
    pinned: BTreeSet<u64>,
    pinned_trees: BTreeSet<u64>,
}

impl Edits {
    fn site(&self, mut name: &str) -> u64 {
        if self.automatic == 0 && self.exact.is_empty() && self.trees.is_empty() {
            return self.loaded;
        }
        let tag = self.salt.hash_one(name);
        let mut last = self.exact.get(&tag).copied().unwrap_or(self.loaded);
        let mut pinned = self.pinned.contains(&tag);
        if !self.trees.is_empty() || !self.pinned_trees.is_empty() {
            let mut part = tag;
            loop {
                last = last.max(self.trees.get(&part).copied().unwrap_or(0));
                pinned |= self.pinned_trees.contains(&part);
                let Some((_, rest)) = name.split_once('.') else {
                    break;
                };
                name = rest;
                part = self.salt.hash_one(name);
            }
        }
        if pinned {
            last
        } else {
            last.max(self.automatic)
        }
    }

    fn app(&self, label: &str, id: &Digest) -> u64 {
        self.automatic
            .max(self.installs.get(id).copied().unwrap_or(self.loaded))
            .max(
                self.labels
                    .get(&self.salt.hash_one(label))
                    .copied()
                    .unwrap_or(0),
            )
    }

    fn record(&mut self, old: &State, new: &State, retire: Option<&Key>, rev: u64) {
        if old.learning != new.learning {
            // A learned name can become required between toggles without a
            // preference edit. Freeze its existing stamp, never roll it back.
            for name in &new.sites {
                let last = self.site(name);
                if last == self.automatic && last != 0 {
                    self.exact.insert(self.salt.hash_one(name), last);
                }
            }
            self.pinned = new
                .sites
                .iter()
                .chain(&new.manual_sites)
                .map(|n| self.salt.hash_one(n))
                .collect();
            self.pinned_trees = new
                .scopes
                .iter()
                .chain(&new.direct_sites)
                .map(|n| self.salt.hash_one(n))
                .collect();
            self.automatic = rev;
        }
        for name in old.manual_sites.symmetric_difference(&new.manual_sites) {
            self.exact.insert(self.salt.hash_one(name), rev);
        }
        for name in old
            .scopes
            .symmetric_difference(&new.scopes)
            .chain(old.direct_sites.symmetric_difference(&new.direct_sites))
        {
            self.trees.insert(self.salt.hash_one(name), rev);
        }
        for label in old.direct_apps.symmetric_difference(&new.direct_apps) {
            self.labels.insert(self.salt.hash_one(label), rev);
        }
        for (id, app) in &old.apps {
            if new.apps.get(id) != Some(app) {
                self.installs.insert(*id, rev);
            }
        }
        for id in new.apps.keys() {
            if !old.apps.contains_key(id) {
                self.installs.insert(*id, rev);
            }
        }
        if let Some(key) = retire {
            if let Some(id) = key.hash {
                self.installs.insert(id, rev);
            } else if key.app {
                self.labels.insert(self.salt.hash_one(&key.name), rev);
            } else {
                self.exact.insert(self.salt.hash_one(&key.name), rev);
            }
        }
        if self.exact.len() + self.trees.len() + self.labels.len() + self.installs.len()
            >= EDIT_LIMIT
        {
            // Forgetting individual tombstones would let a pre-edit result
            // match again. Start every target at this edit's newer fence.
            *self = Self {
                loaded: rev,
                ..Default::default()
            };
        }
    }
}

// Coalesce edits until the split controller consumes them. A removed live
// lease need not have a corresponding row in the encrypted store.
#[derive(Default)]
pub(crate) struct Retirements {
    sites: BTreeSet<String>,
    scopes: BTreeSet<String>,
    excluded: BTreeSet<String>,
    pub labels: BTreeSet<String>,
    pub apps: BTreeSet<Digest>,
}

impl Retirements {
    fn allows(&self, state: &State, name: &str) -> bool {
        if self.removed_site(name) || is_direct(state, name, false) {
            return false;
        }
        if !self.scopes.is_empty() && in_scope(&self.scopes, name) {
            // A recreated scope is not continuous consent. An independent
            // child rule, however, did not disappear with the parent.
            return state.sites.contains(name)
                || state.manual_sites.contains(name)
                || state.scopes.difference(&self.scopes).any(|root| {
                    name.strip_suffix(root.as_str())
                        .is_some_and(|prefix| prefix.ends_with('.'))
                });
        }
        state.learning || state.sites.contains(name) || forced_in(state, name)
    }

    pub(crate) fn removed_site(&self, name: &str) -> bool {
        self.sites.contains(name) || (!self.excluded.is_empty() && in_scope(&self.excluded, name))
    }

    pub(crate) fn allows_site(&self, name: &str) -> bool {
        self.allows(&STATE.read().unwrap_or_else(|e| e.into_inner()), name)
    }
}

#[derive(Default)]
struct Live {
    proof: Option<Instant>,
    rows: Vec<Route>,
    retired: Retirements,
    edits: Edits,
    discord: Option<(Digest, Digest)>,
}

impl Live {
    fn contains(&self, key: &Key) -> bool {
        self.rows.iter().any(|r| r.active && r.app == key.app && r.hash == key.hash && r.name == key.name)
    }

    fn retire_exclusions(&mut self, old: &State, new: &State) {
        self.retired
            .excluded
            .extend(new.direct_sites.difference(&old.direct_sites).cloned());
        self.retired
            .labels
            .extend(new.direct_apps.difference(&old.direct_apps).cloned());
        self.retired
            .apps
            .extend(new.apps.iter().filter_map(|(&id, app)| {
                (app.kind == Kind::Direct && old.apps.get(&id) != Some(app)).then_some(id)
            }));
        self.rows.retain(|row| {
            if row.app {
                !self.retired.labels.contains(&row.name)
                    && !row.hash.is_some_and(|id| self.retired.apps.contains(&id))
            } else {
                !self.retired.removed_site(&row.name)
            }
        });
    }

    fn retire(&mut self, key: Key, scoped: bool, state: &State) {
        if key.app {
            if let Some(hash) = key.hash {
                self.retired.apps.insert(hash);
                self.rows.retain(|r| r.hash != Some(hash));
            }
        } else {
            if scoped { self.retired.scopes.insert(key.name.clone()); }
            self.retired.sites.insert(key.name);
            self.rows.retain(|r| r.app || self.retired.allows(state, &r.name));
        }
    }
}

static VIEW: LazyLock<RwLock<Live>> = LazyLock::new(Default::default);

// A worker can replace or retire a DNS alias between desktop heartbeats,
// without changing either the user's preferences or the network epoch.
pub(crate) fn invalidate_discord_alias() {
    DISCORD_ALIASES.fetch_add(1, Ordering::Release);
}

pub(crate) fn discord_revisions() -> (u64, u64, u64) {
    let (preferences, network) = revisions();
    (
        preferences,
        network,
        DISCORD_ALIASES.load(Ordering::Acquire),
    )
}

pub(crate) fn discord_installation() -> Option<(Digest, Digest)> {
    VIEW.read().unwrap_or_else(|e| e.into_inner()).discord
}

#[cfg(feature = "desktop")]
pub fn set_discord_installation(identity: Option<(Digest, Digest)>) {
    let mut view = VIEW.write().unwrap_or_else(|e| e.into_inner());
    if view.discord != identity {
        view.discord = identity;
        invalidate_discord_alias();
    }
}

pub(crate) fn target_revisions(name: &str) -> (u64, u64) {
    let view = VIEW.read().unwrap_or_else(|e| e.into_inner());
    (view.edits.site(name), RESET.load(Ordering::Acquire))
}

fn continuing_route(name: &str, watermark: (u64, u64)) -> bool {
    let state = STATE.read().unwrap_or_else(|e| e.into_inner());
    let view = VIEW.read().unwrap_or_else(|e| e.into_inner());
    let epoch = (view.edits.site(name), RESET.load(Ordering::Acquire));
    view.continuing(&state, name, watermark, epoch)
}

impl Live {
    fn continuing(
        &self,
        state: &State,
        name: &str,
        watermark: (u64, u64),
        epoch: (u64, u64),
    ) -> bool {
        epoch.1 == watermark.1
            && epoch.0 <= watermark.0
            && !is_direct(state, name, false)
            && (state.sites.contains(name)
                || state.manual_sites.contains(name)
                || in_scope(&state.scopes, name)
                || self
                    .rows
                    .iter()
                    .any(|row| !row.app && row.active && row.name == name))
    }
}

pub(crate) fn app_current(watermark: (u64, u64), label: &str, id: &Digest) -> bool {
    let view = VIEW.read().unwrap_or_else(|e| e.into_inner());
    watermark.1 == RESET.load(Ordering::Acquire) && view.edits.app(label, id) <= watermark.0
}

pub(crate) fn take_retirements() -> ((u64, u64), Retirements) {
    let mut view = VIEW.write().unwrap_or_else(|e| e.into_inner());
    (revisions(), std::mem::take(&mut view.retired))
}

// Last observed client path, independent of preferences and probe success.
// No new browsing history: names are represented by process-local keyed tags.
#[derive(Default)]
struct FlowView {
    salt: std::hash::RandomState,
    rows: BTreeMap<u64, ((u64, u64), &'static str)>,
}
static FLOWS: LazyLock<RwLock<FlowView>> = LazyLock::new(Default::default);

pub fn flow_status(name: &str) -> Option<&'static str> {
    let flows = FLOWS.read().unwrap_or_else(|e| e.into_inner());
    let &(epoch, status) = flows.rows.get(&flows.salt.hash_one(name))?;
    (epoch == target_revisions(name)).then_some(status)
}

pub(crate) fn observe_flow(epoch: (u64, u64), name: &str, status: &'static str) {
    let mut flows = FLOWS.write().unwrap_or_else(|e| e.into_inner());
    if epoch != target_revisions(name) {
        return;
    }
    let id = flows.salt.hash_one(name);
    if flows.rows.len() >= 2048 && !flows.rows.contains_key(&id) {
        flows.rows.pop_first();
    }
    if flows.rows.insert(id, (epoch, status)) != Some((epoch, status)) {
        VIEW_ID.fetch_add(1, Ordering::Release);
        request_sample();
    }
}

pub fn view_id() -> u64 { VIEW_ID.load(Ordering::Acquire) }

pub fn verified() -> bool {
    VIEW.read().unwrap_or_else(|e| e.into_inner()).proof
        .is_some_and(|t| t.elapsed() < Duration::from_secs(300))
}

pub fn snapshot() -> Snapshot {
    let state = STATE.read().unwrap_or_else(|e| e.into_inner());
    let view = VIEW.read().unwrap_or_else(|e| e.into_inner());
    let mut routes = BTreeMap::new();
    for route in state.learned.values() {
        routes.insert(route.key(), route.clone());
    }
    for name in &state.manual_sites {
        let row = Route { name: name.clone(), hash: None, reason: "manual", app: false, last_seen: 0, active: false };
        routes.insert(row.key(), row);
    }
    for (&id, app) in &state.apps {
        if app.kind != Kind::Direct {
            routes.insert(app.key(id), app.route(id));
        }
    }
    for route in &view.rows {
        let key = route.key();
        let mut row = route.clone();
        if let Some(saved) = routes.get(&key) {
            row.reason = saved.reason;
            if row.last_seen == 0 { row.last_seen = saved.last_seen; }
        }
        routes.insert(key, row);
    }
    let routes: Vec<_> = routes.into_values().filter(|r| !is_direct(&state, &r.name, r.app)
        && !r.hash.is_some_and(|id| state.apps.get(&id).is_some_and(|a| a.kind == Kind::Direct))).collect();
    Snapshot {
        verified: view.proof.is_some_and(|t| t.elapsed() < Duration::from_secs(300)),
        routes,
    }
}

impl Route {
    pub fn is_saved(&self) -> bool {
        let state = STATE.read().unwrap_or_else(|e| e.into_inner());
        if !self.app {
            state.manual_sites.contains(&self.name) || state.sites.contains(&self.name)
        } else if let Some(id) = self.hash {
            state
                .apps
                .get(&id)
                .is_some_and(|a| a.kind != Kind::Direct && a.name == self.name)
        } else {
            state.learned.contains_key(&(true, self.name.clone()))
        }
    }

    pub fn key(&self) -> Key {
        Key { name: self.name.clone(), app: self.app, hash: self.hash }
    }
}

pub(crate) fn publish_current(generation: (u64, u64), proof: Option<Instant>, routes: Vec<Route>) {
    let mut view = VIEW.write().unwrap_or_else(|e| e.into_inner());
    if generation == revisions() {
        view.proof = proof;
        view.rows = routes;
        VIEW_ID.fetch_add(1, Ordering::Release);
    }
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
    let mut bytes = Sensitive(b"RLR2".to_vec());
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
    for (&hash, binding) in &state.apps {
        let (tag, value) = binding.encode(hash);
        row(&mut bytes.0, tag, &value)?;
    }
    for name in &state.scopes { row(&mut bytes.0, 7, name)?; }
    if bytes.0.len() > MAX_BYTES { return Err(io::ErrorKind::OutOfMemory.into()); }
    Ok(bytes)
}

fn decode(bytes: &[u8]) -> io::Result<State> {
    let legacy = bytes.starts_with(b"RLR1");
    let mut data = bytes.strip_prefix(if legacy { b"RLR1" } else { b"RLR2" }).ok_or(io::ErrorKind::InvalidData)?;
    let mut state = State::default();
    while !data.is_empty() {
        if data.len() < 12 { return Err(io::ErrorKind::InvalidData.into()); }
        let kind = data[0];
        let code = data[1];
        let timestamp = u64::from_le_bytes(data[2..10].try_into().unwrap());
        let len = u16::from_le_bytes(data[10..12].try_into().unwrap()) as usize;
        data = &data[12..];
        if len == 0 || data.len() < len || kind > 10 || (legacy && kind > 7) { return Err(io::ErrorKind::InvalidData.into()); }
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
                6 | 8..=10 => {
                    let (id, binding) = Binding::decode(kind, raw)?;
                    if state.apps.insert(id, binding).is_some() { return Err(io::ErrorKind::InvalidData.into()); }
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
            if state.learned.insert(key, Route { name, hash: None, reason, app, last_seen: timestamp, active: false }).is_some() {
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
            self.apps.retain(|_, a| a.name != name || a.kind == Kind::Direct);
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
        // A scope is explicit consent for its root, even on pre-beta.3 rows
        // where the only other record of that root was learned.
        for root in &self.scopes {
            if !self.manual_sites.contains(root) {
                self.manual_sites.insert(root.clone());
            }
        }
        // Older stores could hold the same site both as learned and as manual.
        // A manual choice (including a scope root) survives a learning reset.
        self.learned.retain(|(app, name), _| *app || !self.manual_sites.contains(name));
        self.sites = self.learned.keys().filter(|(app, _)| !app).map(|(_, name)| name.clone()).collect();
        self.direct_sites = self.excluded.iter().filter(|(app, _)| !app).map(|(_, name)| name.clone()).collect();
        self.direct_apps = self.excluded.iter().filter(|(app, _)| *app).map(|(_, name)| name.clone()).collect();
    }
}

fn save(store: &Locked, state: &State) -> io::Result<()> {
    store.write_data(STORE, &mut encode(state)?.0, MAX_BYTES)
}

pub fn readiness() -> io::Result<()> {
    read_rules(&Locked::open()?, false).map(drop)
}

fn load(store: &Locked) -> io::Result<State> {
    read_rules(store, true)
}

fn read_rules(store: &Locked, migrate: bool) -> io::Result<State> {
    if let Some(bytes) = store.read_data(STORE, MAX_BYTES)? {
        return decode(&bytes.0);
    }
    if let Some(bytes) = store.read_data(PREVIOUS, MAX_BYTES)? {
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
                state.learned.insert(key, Route { name, hash: None, reason: "cached", app: false, last_seen: timestamp, active: false });
            }
            data = &data[len..];
        }
    }
    // The new file is the migration marker. Legacy files remain intact on error.
    state.reindex();
    if migrate && (direct.is_some() || hints.is_some()) { save(store, &state)?; }
    Ok(state)
}

fn check(state: &State) -> io::Result<()> {
    state.error.map_or(Ok(()), |kind| Err(kind.into()))
}

fn mutate(preferences: bool, f: impl FnOnce(&mut State) -> io::Result<bool>) -> io::Result<()> {
    transaction(preferences, None, |state, _| f(state))
}

fn transaction(preferences: bool, retire: Option<Key>,
    f: impl FnOnce(&mut State, bool) -> io::Result<bool>) -> io::Result<()> {
    let mut state = STATE.write().unwrap_or_else(|e| e.into_inner());
    check(&state)?;
    let live = retire.as_ref().is_some_and(|key| VIEW.read().unwrap_or_else(|e| e.into_inner()).contains(key));
    let scoped = retire.as_ref().is_some_and(|key| !key.app && state.scopes.contains(&key.name));
    let mut next = state.clone();
    let changed = f(&mut next, live)?;
    if changed {
        next.reindex();
        save(&Locked::open()?, &next)?;
        DATA_ID.fetch_add(1, Ordering::Release);
    } else if !live {
        return Ok(());
    }
    if preferences {
        // Serialize the fence and retirements with publication. Never advance
        // an edit stamp on failed persistence or ordinary learned evidence.
        let mut view = VIEW.write().unwrap_or_else(|e| e.into_inner());
        let revision = REVISION.load(Ordering::Relaxed) + 1;
        view.edits.record(&state, &next, retire.as_ref(), revision);
        view.retire_exclusions(&state, &next);
        if let Some(key) = retire {
            view.retire(key, scoped, &next);
        }
        REVISION.store(revision, Ordering::Release);
    }
    if changed {
        *state = next;
    }
    VIEW_ID.fetch_add(1, Ordering::Release);
    Ok(())
}

#[cfg(feature = "desktop")]
pub(crate) fn reload() -> io::Result<()> {
    let mut state = STATE.write().unwrap_or_else(|e| e.into_inner());
    *state = load(&Locked::open()?)?;
    DATA_ID.fetch_add(1, Ordering::Release);
    let mut view = VIEW.write().unwrap_or_else(|e| e.into_inner());
    view.edits = Edits {
        loaded: REVISION.fetch_add(1, Ordering::Release) + 1,
        ..Default::default()
    };
    VIEW_ID.fetch_add(1, Ordering::Release);
    Ok(())
}

pub fn exceptions() -> io::Result<Vec<(Key, bool)>> {
    let state = STATE.read().unwrap_or_else(|e| e.into_inner());
    check(&state)?;
    let mut result: Vec<_> = CRITICAL.iter().map(|s| (
        Key { name: (*s).to_owned(), app: false, hash: None }, true,
    )).collect();
    result.extend(state.excluded.iter().filter(|(app, name)| *app || !CRITICAL.contains(&name.as_str()))
        .map(|(app, name)| (Key { name: name.clone(), app: *app, hash: None }, false)));
    result.extend(state.apps.iter().filter(|(_, a)| a.kind == Kind::Direct).map(|(&id, a)| (a.key(id), false)));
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

#[derive(Debug)]
pub struct SiteExcluded;

impl std::fmt::Display for SiteExcluded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Site is excluded from routing")
    }
}

impl std::error::Error for SiteExcluded {}

impl State {
    fn add_site(&mut self, name: &str) -> io::Result<bool> {
        let name = canonical(name, false)?;
        if name.parse::<std::net::IpAddr>().is_ok() { return Err(io::ErrorKind::InvalidInput.into()); }
        if is_direct(self, &name, false) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, SiteExcluded));
        }
        if self.sites.contains(&name) || !self.manual_sites.insert(name) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        Ok(true)
    }
}

pub fn add_site(name: &str) -> io::Result<()> {
    mutate(true, |state| state.add_site(name))
}

pub fn manual_sites() -> Vec<String> {
    STATE.read().unwrap_or_else(|e| e.into_inner()).manual_sites.iter().cloned().collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AppRule {
    Manual,
    Learned,
}

impl State {
    fn selected_apps(&self) -> BTreeMap<Digest, AppRule> {
        self.apps
            .iter()
            .filter_map(|(&id, app)| {
                if is_direct(self, &app.name, true) {
                    return None;
                }
                let rule = match app.kind {
                    Kind::Manual => AppRule::Manual,
                    Kind::Learned => AppRule::Learned,
                    Kind::Direct => return None,
                };
                Some((id, rule))
            })
            .collect()
    }
}

pub(crate) fn selected_apps() -> BTreeMap<Digest, AppRule> {
    STATE
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .selected_apps()
}

pub(crate) fn exact_exclusions() -> BTreeSet<Digest> {
    STATE.read().unwrap_or_else(|e| e.into_inner()).apps.iter()
        .filter(|(_, a)| a.kind == Kind::Direct).map(|(&id, _)| id).collect()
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
        state.manual_sites.insert(name.clone());
        Ok(state.scopes.insert(name))
    })
}

pub fn covered(name: &str) -> bool {
    let Ok(name) = canonical(name, false) else { return false };
    STATE.read().unwrap_or_else(|e| e.into_inner()).scopes.contains(&name)
}

fn in_scope(scopes: &BTreeSet<String>, mut name: &str) -> bool {
    loop {
        if scopes.contains(name) { return true; }
        let Some((_, rest)) = name.split_once('.') else { return false };
        name = rest;
    }
}

fn forced_in(state: &State, name: &str) -> bool {
    !is_direct(state, name, false) && (state.manual_sites.contains(name) || in_scope(&state.scopes, name))
}

impl State {
    fn inherited_only(&self, key: &Key) -> bool {
        !key.app && key.hash.is_none() && !self.manual_sites.contains(&key.name)
            && !self.sites.contains(&key.name) && forced_in(self, &key.name)
    }
}

pub fn inherited_only(key: &Key) -> bool {
    STATE.read().unwrap_or_else(|e| e.into_inner()).inherited_only(key)
}

pub fn forced(name: &str) -> bool {
    let Ok(name) = canonical(name, false) else { return false };
    let state = STATE.read().unwrap_or_else(|e| e.into_inner());
    forced_in(&state, &name)
}

pub fn exclude_site(name: &str) -> io::Result<()> {
    let name = canonical(name, false)?;
    mutate(true, |state| Ok(state.exclude(name, false)))
}


#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ResetPreview {
    pub removed: usize,
    pub kept: usize,
    revision: u64,
}

impl State {
    fn preview(&self) -> ResetPreview {
        ResetPreview {
            removed: self.learned.keys().filter(|(app, name)| *app || !self.manual_sites.contains(name)).count()
                + self.apps.values().filter(|a| a.kind == Kind::Learned).count(),
            kept: self.manual_sites.len() + self.apps.values().filter(|a| a.kind != Kind::Learned).count()
                + self.scopes.len() + self.excluded.len(),
            revision: DATA_ID.load(Ordering::Acquire),
        }
    }

    fn reset_learned(&mut self, store: &Locked, preview: ResetPreview) -> io::Result<()> {
        if self.preview() != preview {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let mut next = self.clone();
        next.learned.clear();
        next.apps.retain(|_, a| a.kind != Kind::Learned);
        next.reindex();
        save(store, &next)?;
        *self = next;
        Ok(())
    }
}

pub fn reset_preview() -> io::Result<ResetPreview> {
    let state = STATE.read().unwrap_or_else(|e| e.into_inner());
    check(&state)?;
    Ok(state.preview())
}

pub fn reset(preview: ResetPreview) -> io::Result<u64> {
    let mut state = STATE.write().unwrap_or_else(|e| e.into_inner());
    check(&state)?;
    state.reset_learned(&Locked::open()?, preview)?;
    let mut view = VIEW.write().unwrap_or_else(|e| e.into_inner());
    let epoch = RESET.fetch_add(1, Ordering::AcqRel) + 1;
    DATA_ID.fetch_add(1, Ordering::Release);
    REVISION.fetch_add(1, Ordering::Release);
    view.edits = Edits::default();
    view.proof = None;
    view.rows.clear();
    view.retired = Retirements::default();
    VIEW_ID.fetch_add(1, Ordering::Release);
    Ok(epoch)
}

pub(crate) fn acknowledge(epoch: u64) {
    ACKNOWLEDGED.fetch_max(epoch, Ordering::Release);
}

pub fn synchronized(epoch: u64) -> bool {
    ACKNOWLEDGED.load(Ordering::Acquire) >= epoch
}

impl State {
    fn saved(&self, name: &str) -> bool {
        self.sites.contains(name) && !is_direct(self, name, false)
    }

    // Only the speculative queue is capped. First DNS use consults the full
    // index even when learning is off and the name has never been warmed.
    fn cached_names(&self) -> Vec<String> {
        const WARM: usize = 16;
        let mut routes: Vec<_> = self.learned.values()
            .filter(|r| !r.app && !is_direct(self, &r.name, false)).collect();
        let recent = |a: &&Route, b: &&Route| b.last_seen.cmp(&a.last_seen).then_with(|| a.name.cmp(&b.name));
        if routes.len() > WARM {
            routes.select_nth_unstable_by(WARM, recent);
            routes.truncate(WARM);
        }
        routes.sort_unstable_by(recent);
        routes.into_iter().map(|r| r.name.clone()).collect()
    }
}

pub(crate) fn cached_names() -> Vec<String> {
    STATE.read().unwrap_or_else(|e| e.into_inner()).cached_names()
}

pub(crate) fn saved(name: &str) -> bool {
    STATE.read().unwrap_or_else(|e| e.into_inner()).saved(name)
}

pub(crate) fn remember_verified(name: &str, reason: &'static str, generation: (u64, u64)) -> io::Result<()> {
    let app = false;
    let name = canonical(name, app)?;
    if name.parse::<std::net::IpAddr>().is_ok() || reason_code(reason).is_none() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let timestamp = now();
    {
        let state = STATE.read().unwrap_or_else(|e| e.into_inner());
        check(&state)?;
        if generation != target_revisions(&name) { return Ok(()); }
        if is_direct(&state, &name, app) { return Err(io::ErrorKind::PermissionDenied.into()); }
        if state.manual_sites.contains(&name) { return Ok(()); }
        if state.learned.get(&(app, name.clone())).is_some_and(|r|
            r.last_seen == timestamp && (reason == "cached" || r.reason == reason)) {
            return Ok(());
        }
    }
    mutate(false, |state| {
        if generation != target_revisions(&name)
            || !state.learning
            || state.manual_sites.contains(&name)
        {
            return Ok(false);
        }
        if is_direct(state, &name, app) { return Err(io::ErrorKind::PermissionDenied.into()); }
        let key = (app, name.clone());
        let previous = state.learned.get(&key);
        let reason = if reason == "cached" { previous.map_or(reason, |r| r.reason) } else { reason };
        if previous.is_some_and(|r| r.reason == reason && r.last_seen >= timestamp) { return Ok(false); }
        state.learned.insert(key, Route { name, hash: None, reason, app, last_seen: timestamp, active: false });
        Ok(true)
    })
}

pub(crate) fn network_changed() {
    let _state = STATE.write().unwrap_or_else(|e| e.into_inner());
    FLOWS
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .rows
        .clear();
    let mut view = VIEW.write().unwrap_or_else(|e| e.into_inner());
    RESET.fetch_add(1, Ordering::AcqRel);
    REVISION.fetch_add(1, Ordering::Release);
    *view = Live {
        discord: view.discord,
        ..Live::default()
    };
    VIEW_ID.fetch_add(1, Ordering::Release);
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

// The fixed adapter control is intentionally protected against tunneling.
// That is not a user veto on a separately authorized direct measurement.
pub(crate) const ADAPTER_CONTROL: &str = "example.com";

impl State {
    fn control_eligible(&self) -> bool {
        !in_scope(&self.direct_sites, ADAPTER_CONTROL)
            && !self.sites.contains(ADAPTER_CONTROL)
            && !self.manual_sites.contains(ADAPTER_CONTROL)
            && !in_scope(&self.scopes, ADAPTER_CONTROL)
    }
}

pub(crate) fn control_eligible() -> bool {
    STATE.read().is_ok_and(|s| s.control_eligible())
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
