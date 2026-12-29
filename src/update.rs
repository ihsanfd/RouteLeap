// SPDX-License-Identifier: AGPL-3.0-only
//! The desktop timer may fetch release metadata, never an asset. Only install()
//! (a user action) starts the separate signed download and elevation path.
mod http;
mod store;

use crate::paths::{folder, invalid};
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::signature::{ED25519, UnparsedPublicKey};
use semver::Version;
use serde_json::Value;
use std::{
    io,
    path::PathBuf,
    thread::{self, JoinHandle},
    time::{SystemTime, UNIX_EPOCH},
};
use windows_sys::Win32::UI::Shell::FOLDERID_LocalAppData;

const CHECK_INTERVAL: u64 = 12 * 60 * 60;
const MAX_RELEASES: usize = 4 * 1024 * 1024;
const MAX_SUMS: usize = 16 * 1024;
const MAX_SETUP: usize = 128 * 1024 * 1024;
const SUMS: &str = "SHA256SUMS";
const SIGNATURE: &str = "SHA256SUMS.sig";

#[derive(Clone)]
struct Feed {
    repo: &'static str,
    key: [u8; 32],
    base: PathBuf,
    client: http::Client,
}

#[derive(Clone)]
struct Release {
    tag: String,
    version: Version,
}

impl Release {
    fn parse(tag: &str) -> Option<Self> {
        if tag.len() > 96 {
            return None;
        }
        let version = Version::parse(tag.strip_prefix('v').unwrap_or(tag)).ok()?;
        // Match the release packager: stable x.y.z or x.y.z-beta.N only.
        if !version.build.is_empty()
            || (!version.pre.is_empty()
                && !version
                    .pre
                    .as_str()
                    .strip_prefix("beta.")
                    .is_some_and(|s| s.bytes().all(|b| b.is_ascii_digit())))
        {
            return None;
        }
        Some(Self {
            tag: tag.into(),
            version,
        })
    }

    fn number(&self) -> &str {
        self.tag.strip_prefix('v').unwrap_or(&self.tag)
    }

    fn is_beta(&self) -> bool {
        !self.version.pre.is_empty()
    }

    fn setup(&self) -> String {
        format!("RouteLeap-{}-Setup.exe", self.number())
    }

    fn directory(&self, repo: &str) -> String {
        format!("/{repo}/releases/download/{}/", self.tag)
    }

    fn published(repo: &str, item: &Value) -> Option<Self> {
        let release = Self::parse(item["tag_name"].as_str()?)?;
        if item["draft"] != false || item["prerelease"] != release.is_beta() {
            return None;
        }
        let assets = item["assets"].as_array()?;
        let directory = release.directory(repo);
        let setup = release.setup();
        for (name, limit) in [
            (setup.as_str(), MAX_SETUP),
            (SUMS, MAX_SUMS),
            (SIGNATURE, 64),
        ] {
            let mut matches = assets.iter().filter(|asset| asset["name"] == name);
            let asset = matches.next()?;
            let url = format!("https://github.com{directory}{name}");
            let size = asset["size"].as_u64()?;
            if matches.next().is_some()
                || asset["browser_download_url"] != url
                || size == 0
                || size > limit as u64
                || (name == SIGNATURE && size != 64)
            {
                return None;
            }
        }
        Some(release)
    }
}

#[derive(Clone, Default)]
struct Listing {
    stable: Option<Release>,
    beta: Option<Release>,
    etag: Option<String>,
}

impl Listing {
    fn parse(repo: &str, bytes: &[u8], etag: Option<String>) -> io::Result<Self> {
        let document: Value = serde_json::from_slice(bytes)?;
        let items = document
            .as_array()
            .ok_or_else(|| invalid("Invalid GitHub listing"))?;
        let mut listing = Self {
            etag,
            ..Self::default()
        };
        for release in items
            .iter()
            .filter_map(|item| Release::published(repo, item))
        {
            let best = if release.is_beta() {
                &mut listing.beta
            } else {
                &mut listing.stable
            };
            if best
                .as_ref()
                .is_none_or(|old| release.version > old.version)
            {
                *best = Some(release);
            }
        }
        Ok(listing)
    }
}

#[derive(Clone, Default)]
struct Cache {
    beta: bool,
    attempted: u64,
    listing: Option<Listing>,
    needs_check: bool,
}

impl Cache {
    fn selected(&self, current: &Version) -> Option<&Release> {
        let list = self.listing.as_ref()?;
        list.stable
            .iter()
            .chain(list.beta.iter().filter(|_| self.beta))
            .filter(|release| release.version > *current)
            .max_by(|a, b| a.version.cmp(&b.version))
    }

    fn due(&self, now: u64) -> bool {
        self.attempted == 0 || now.saturating_sub(self.attempted) >= CHECK_INTERVAL
    }
}

impl Feed {
    fn configured(repo: &'static str, key: &str) -> Option<Self> {
        let owner = repo.strip_suffix("/RouteLeap")?;
        if !(1..=39).contains(&owner.len())
            || owner.starts_with('-')
            || owner.ends_with('-')
            || owner.contains("--")
            || !owner
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
        let key: [u8; 32] = STANDARD.decode(key).ok()?.try_into().ok()?;
        if key == [0; 32] {
            return None;
        }
        Some(Self {
            repo,
            key,
            base: folder(&FOLDERID_LocalAppData).ok()?,
            client: http::Client::default(),
        })
    }

    fn check(&self, mut cache: Cache) -> io::Result<Cache> {
        // Persist the attempt before networking, including for offline sessions
        // and exits during a request. Keep the ETag, but do not offer a
        // download from an unconfirmed list until a 200 or 304 validates it.
        cache.needs_check = cache.listing.is_some();
        store::save(self, &cache)?;
        let etag = cache.listing.as_ref().and_then(|list| list.etag.as_deref());
        if let Some(reply) = self.client.releases(self.repo, etag)? {
            let etag = reply.etag();
            cache.listing = Some(Listing::parse(
                self.repo,
                &reply.bytes(MAX_RELEASES)?,
                etag,
            )?);
        }
        if cache.listing.is_some() {
            cache.needs_check = false;
            store::save(self, &cache)?;
        }
        Ok(cache)
    }

    fn install(&self, release: &Release) -> io::Result<()> {
        let directory = release.directory(self.repo);
        let get = |name: &str| self.client.asset(&format!("{directory}{name}"));
        let sums = get(SUMS)?.bytes(MAX_SUMS)?;
        let signature = get(SIGNATURE)?.bytes(64)?;
        UnparsedPublicKey::new(&ED25519, self.key)
            .verify(&sums, &signature)
            .map_err(|_| invalid("Invalid update signature"))?;
        let name = release.setup();
        let hash = setup_digest(&sums, &name, release.number())?;
        store::stage(self, &name, hash, |file| get(&name)?.copy(file, MAX_SETUP))
    }
}

fn setup_digest(sums: &[u8], setup: &str, version: &str) -> io::Result<[u8; 32]> {
    let malformed = || invalid("Invalid update manifest");
    let text = std::str::from_utf8(sums).map_err(|_| malformed())?;
    let source = format!("RouteLeap-{version}-source.zip");
    let names = [setup, &source];
    let mut seen = [false; 2];
    let mut digest = [0u8; 32];
    for line in text.lines() {
        let (hex, name) = line.split_once("  ").ok_or_else(malformed)?;
        let index = names
            .iter()
            .position(|&item| item == name)
            .ok_or_else(malformed)?;
        if seen[index]
            || hex.len() != 64
            || !hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(malformed());
        }
        seen[index] = true;
        if index == 0 {
            for (i, byte) in digest.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|_| malformed())?;
            }
        }
    }
    (seen == [true, true]).then_some(digest).ok_or_else(malformed)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Status {
    Disabled,
    Idle,
    Checking,
    Current,
    Available,
    Installing,
    Cancelled,
    Failed,
}

// No borrow of the updater spans the UI's nested dialog message loop.
pub(crate) struct Offer(Release);
pub(crate) struct Download(Release);

impl Offer {
    pub(crate) fn confirm(self, ask: impl FnOnce(&str, bool) -> bool) -> Option<Download> {
        ask(self.0.number(), self.0.is_beta()).then_some(Download(self.0))
    }
}

pub(crate) struct Updater {
    feed: Option<Feed>,
    current: Version,
    cache: Cache,
    status: Status,
    work: Option<JoinHandle<io::Result<Option<Cache>>>>,
    error: Option<io::ErrorKind>,
}

impl Updater {
    pub(crate) fn new() -> Self {
        let feed = match (
            option_env!("ROUTELEAP_UPDATE_REPO"),
            option_env!("ROUTELEAP_UPDATE_KEY"),
        ) {
            (Some(repo), Some(key)) => Feed::configured(repo, key),
            _ => None,
        };
        Self::open(
            feed,
            Version::parse(env!("CARGO_PKG_VERSION")).expect("Cargo package version"),
        )
    }

    fn open(feed: Option<Feed>, current: Version) -> Self {
        let mut updater = Self {
            feed,
            current,
            cache: Cache::default(),
            status: Status::Disabled,
            work: None,
            error: None,
        };
        if let Some(feed) = &updater.feed {
            match store::load(feed) {
                Ok(cache) => {
                    updater.cache = cache;
                    updater.status = updater.resting();
                }
                Err(_) => updater.status = Status::Failed,
            }
        }
        updater
    }

    pub(crate) fn status(&self) -> Status {
        self.status
    }

    pub(crate) fn error(&self) -> Option<io::ErrorKind> {
        self.error
    }

    pub(crate) fn beta(&self) -> bool {
        self.cache.beta
    }

    pub(crate) fn available(&self) -> Option<&str> {
        self.cache.selected(&self.current).map(Release::number)
    }

    fn resting(&self) -> Status {
        if self.cache.needs_check {
            Status::Failed
        } else if self.available().is_some() {
            Status::Available
        } else if self.cache.listing.is_some() {
            Status::Current
        } else {
            Status::Idle
        }
    }

    pub(crate) fn set_beta(&mut self, beta: bool) {
        let Some(feed) = &self.feed else { return };
        if self.work.is_some() || self.cache.beta == beta {
            return;
        }
        self.cache.beta = beta;
        self.error = None;
        self.status = if store::save(feed, &self.cache).is_ok() {
            self.resting()
        } else {
            self.cache.beta = !beta;
            Status::Failed
        };
    }

    fn start(
        &mut self,
        status: Status,
        job: impl FnOnce() -> io::Result<Option<Cache>> + Send + 'static,
    ) {
        self.error = None;
        match thread::Builder::new().spawn(job) {
            Ok(handle) => {
                self.work = Some(handle);
                self.status = status;
            }
            Err(error) => {
                self.error = Some(error.kind());
                self.status = Status::Failed;
            }
        }
    }

    pub(crate) fn check(&mut self) {
        let Some(feed) = &self.feed else { return };
        if self.work.is_some() {
            return;
        }
        self.cache.attempted = now();
        let feed = feed.clone();
        let cache = self.cache.clone();
        self.start(Status::Checking, move || feed.check(cache).map(Some));
    }

    fn current_offer(&self) -> Option<&Release> {
        if self.work.is_some() || self.cache.needs_check || self.status == Status::Failed {
            return None;
        }
        self.cache.selected(&self.current)
    }

    fn offer(&self) -> Option<Offer> {
        self.current_offer().cloned().map(Offer)
    }

    pub(crate) fn review(&mut self) -> Option<Offer> {
        let offer = self.offer();
        if offer.is_none() { self.check(); }
        offer
    }

    fn reviewed(&self, Download(release): Download) -> Option<Release> {
        (self.current_offer()?.tag == release.tag).then_some(release)
    }

    pub(crate) fn install(&mut self, download: Download) {
        let (Some(feed), Some(release)) = (&self.feed, self.reviewed(download)) else { return };
        let feed = feed.clone();
        let mut cache = self.cache.clone();
        self.start(Status::Installing, move || {
            feed.install(&release).inspect_err(|error| {
                if error.raw_os_error() != Some(1223) {
                    cache.needs_check = true;
                    let _ = store::save(&feed, &cache);
                }
            })?;
            Ok(None)
        });
    }

    pub(crate) fn tick(&mut self) -> bool {
        if let Some(job) = &self.work {
            if !job.is_finished() {
                return false;
            }
            self.status = match self.work.take().unwrap().join() {
                Ok(Ok(Some(cache))) => {
                    self.cache = cache;
                    self.resting()
                }
                Ok(Ok(None)) => self.resting(),
                Ok(Err(error)) if self.status == Status::Installing
                    && error.raw_os_error() == Some(1223) => Status::Cancelled,
                Ok(Err(error)) => {
                    self.error = Some(error.kind());
                    Status::Failed
                }
                Err(_) => Status::Failed,
            };
            if self.status == Status::Failed { self.cache.needs_check = true; }
            true
        } else if self.feed.is_some() && self.cache.due(now()) {
            self.check();
            true
        } else {
            false
        }
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
