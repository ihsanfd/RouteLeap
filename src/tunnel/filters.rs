// SPDX-License-Identifier: AGPL-3.0-only
//! User-selected DNS policy. Only imported rules are stored, never DNS observations.
use super::profiles::Locked;
use crate::{client_hello::valid_name, paths::lock_tree};
use std::{
    collections::HashMap,
    fs::OpenOptions,
    io::{self, Read},
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
};

const STORE: &str = "filters.dat";
const MAX_TEXT: usize = 4 * 1024 * 1024;
const MAX_RULES: usize = 100_000;
const ADS: &[&str] = &[
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "adnxs.com",
    "adsrvr.org",
];
const TRACKERS: &[&str] = &[
    "google-analytics.com",
    "hotjar.com",
    "clarity.ms",
    "api.mixpanel.com",
    "pixel.quantserve.com",
];

#[derive(Clone, Copy, Default)]
pub struct Summary {
    pub ads: bool,
    pub trackers: bool,
    pub entries: usize,
    pub game: bool,
    pub direct_apps: usize,
}

#[derive(Default)]
pub struct Rules {
    ads: bool,
    trackers: bool,
    exact: HashMap<String, bool>,
    children: HashMap<String, bool>,
    pub(crate) routing: crate::automatic::bridge::Routing,
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid DNS rules")
}

impl Rules {
    pub fn direct_apps(&self) -> &[String] {
        &self.routing.direct
    }

    pub fn summary(&self) -> Summary {
        Summary {
            ads: self.ads,
            trackers: self.trackers,
            entries: self.exact.len() + self.children.len() + self.routing.direct.len(),
            game: self.routing.game,
            direct_apps: self.routing.direct.len(),
        }
    }

    // Only canonical, public DNS questions enter here. Most specific custom rule
    // wins. A wildcard requires a real label boundary and excludes the apex.
    pub(crate) fn blocks(&self, name: &str) -> bool {
        if let Some(&blocked) = self.exact.get(name) {
            return blocked;
        }
        if !self.children.is_empty() {
            let mut rest = name;
            while let Some((_, parent)) = rest.split_once('.') {
                if let Some(&blocked) = self.children.get(parent) {
                    return blocked;
                }
                rest = parent;
            }
        }
        let matches = |base: &&str| {
            name == *base
                || name
                    .strip_suffix(*base)
                    .is_some_and(|prefix| prefix.ends_with('.'))
        };
        (self.ads && ADS.iter().any(matches)) || (self.trackers && TRACKERS.iter().any(matches))
    }

    fn parse(bytes: &[u8]) -> io::Result<Self> {
        let text = std::str::from_utf8(bytes).map_err(|_| invalid())?;
        let mut rules = Self::default();
        for line in text.trim_start_matches('\u{feff}').lines() {
            let mut words = line
                .split('#')
                .next()
                .unwrap_or("")
                .split_ascii_whitespace();
            let Some(first) = words.next() else { continue };
            let (block, raw) = match (first, words.next()) {
                ("direct", Some(file)) if words.next().is_none() => {
                    rules.routing.add(&file.to_ascii_lowercase())?;
                    if rules.summary().entries > MAX_RULES {
                        return Err(invalid());
                    }
                    continue;
                }
                ("allow", Some(name)) => (false, name),
                ("block" | "0.0.0.0" | "127.0.0.1" | "::", Some(name)) => (true, name),
                (name, None) => (true, name),
                _ => return Err(invalid()),
            };
            let raw = raw.strip_suffix('.').unwrap_or(raw);
            let (map, name) = match raw.strip_prefix("*.") {
                Some(name) => (&mut rules.children, name),
                None => (&mut rules.exact, raw),
            };
            let name = name.to_ascii_lowercase();
            if words.next().is_some()
                || !valid_name(name.as_bytes())
                || !crate::automatic::bridge::exact(&name)
            {
                return Err(invalid());
            }
            if map
                .insert(name, block)
                .is_some_and(|old| old != block)
                || rules.summary().entries > MAX_RULES
            {
                return Err(invalid());
            }
        }
        Ok(rules)
    }

    pub fn import(path: &Path) -> io::Result<Self> {
        if !path
            .extension()
            .is_some_and(|s| s.eq_ignore_ascii_case("txt"))
            || path
                .file_name()
                .is_none_or(|name| name.as_encoded_bytes().contains(&b':'))
        {
            return Err(invalid());
        }
        let _dirs = lock_tree(path.parent().ok_or_else(invalid)?)?;
        let file = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        let info = file.metadata()?;
        if !info.is_file()
            || info.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || info.len() > MAX_TEXT as u64
        {
            return Err(invalid());
        }
        let mut bytes = Vec::with_capacity(info.len() as usize);
        file.take(MAX_TEXT as u64 + 1).read_to_end(&mut bytes)?;
        if bytes.len() > MAX_TEXT {
            return Err(invalid());
        }
        let rules = Self::parse(&bytes)?;
        if rules.summary().entries == 0 {
            return Err(invalid());
        }
        Ok(rules)
    }

    fn read(store: &Locked) -> io::Result<Self> {
        let Some(bytes) = store.read_data(STORE, MAX_TEXT + 5)? else {
            return Ok(Self::default());
        };
        let [b'R', b'L', b'F', b'1', flags @ 0..=7, text @ ..] = bytes.0.as_slice() else {
            return Err(invalid());
        };
        let mut rules = Self::parse(text)?;
        rules.ads = flags & 1 != 0;
        rules.trackers = flags & 2 != 0;
        rules.routing.game = flags & 4 != 0;
        Ok(rules)
    }

    pub fn load() -> io::Result<Self> {
        Self::read(&Locked::open()?)
    }
}

pub enum Change {
    ToggleAds,
    ToggleTrackers,
    ToggleGame,
    Replace(Rules),
    ClearList,
    Reset,
}

pub fn update(change: Change) -> io::Result<Summary> {
    let store = Locked::open()?;
    let mut rules = if matches!(change, Change::Reset) {
        Rules::default()
    } else {
        Rules::read(&store)?
    };
    match change {
        Change::ToggleAds => rules.ads = !rules.ads,
        Change::ToggleTrackers => rules.trackers = !rules.trackers,
        Change::ToggleGame => rules.routing.game = !rules.routing.game,
        Change::Replace(list) => {
            rules.exact = list.exact;
            rules.children = list.children;
            rules.routing.direct = list.routing.direct;
        }
        Change::ClearList => {
            rules.exact.clear();
            rules.children.clear();
            rules.routing.direct.clear();
        }
        Change::Reset => (),
    }
    let mut bytes = b"RLF1".to_vec();
    bytes.push(u8::from(rules.ads) | (u8::from(rules.trackers) << 1) | (u8::from(rules.routing.game) << 2));
    for name in &rules.routing.direct {
        bytes.extend_from_slice(b"direct ");
        bytes.extend_from_slice(name.as_bytes());
        bytes.push(b'\n');
    }
    for (prefix, map) in [("", &rules.exact), ("*.", &rules.children)] {
        for (name, block) in map {
            if !block {
                bytes.extend_from_slice(b"allow ");
            }
            bytes.extend_from_slice(prefix.as_bytes());
            bytes.extend_from_slice(name.as_bytes());
            bytes.push(b'\n');
        }
    }
    store.write_data(STORE, &mut bytes, MAX_TEXT + 5)?;
    Ok(rules.summary())
}
