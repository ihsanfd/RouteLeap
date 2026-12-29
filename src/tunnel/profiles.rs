// SPDX-License-Identifier: AGPL-3.0-only
//! Per-user DPAPI-protected tunnel profiles.
use super::{
    TunnelConfig,
    config::MAX_PROFILE,
    secrets::{Sensitive, protect, unprotect},
};
use crate::paths::{folder, lock_tree, wide};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr},
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU32, Ordering},
};
use windows_sys::Win32::{
    Security::Cryptography::{BCRYPT_SHA256_ALG_HANDLE, BCryptHash},
    Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, MOVEFILE_REPLACE_EXISTING,
        FILE_SHARE_READ, FILE_SHARE_WRITE, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    },
    UI::Shell::FOLDERID_LocalAppData,
};

pub const NAME_LIMIT: usize = 24; // UTF-16 units, as enforced by the edit control.
const MAX_STORE: usize = 8 * (MAX_PROFILE + NAME_LIMIT * 3 + 1) + 64;
const DPAPI_OVERHEAD: usize = 16 * 1024;
static NEXT_TEMP: AtomicU32 = AtomicU32::new(0);

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid profile store")
}
fn index(slot: u8) -> io::Result<usize> {
    if (1..=8).contains(&slot) {
        Ok(usize::from(slot - 1))
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "profile slot must be 1..=8",
        ))
    }
}

/// Bind the user's choice to the exact profile, not a reusable slot or DNS answer.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Target {
    pub slot: u8,
    digest: [u8; 32],
}

impl std::fmt::Debug for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Target").field("slot", &self.slot).finish_non_exhaustive()
    }
}

impl Target {
    fn new(slot: u8, bytes: &[u8]) -> io::Result<Self> {
        let mut digest = [0; 32];
        // Hash the bounded plaintext in place, never its randomized DPAPI envelope.
        if unsafe {
            BCryptHash(
                BCRYPT_SHA256_ALG_HANDLE,
                std::ptr::null(),
                0,
                bytes.as_ptr(),
                bytes.len() as u32,
                digest.as_mut_ptr(),
                32,
            )
        } != 0
        {
            return Err(invalid());
        }
        Ok(Self { slot, digest })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Intent {
    pub target: Option<Target>,
}

const INTENT_SIZE: usize = 4 + 1 + 1 + 32;

impl Intent {
    fn encode(self) -> [u8; INTENT_SIZE] {
        let mut bytes = [0; INTENT_SIZE];
        bytes[..4].copy_from_slice(b"RLI1");
        // RLI1 readers expect a boolean here. The target alone now carries
        // the last Connect/Stop decision; Windows owns the only startup switch.
        bytes[4] = u8::from(self.target.is_some());
        if let Some(target) = self.target {
            bytes[5] = target.slot;
            bytes[6..].copy_from_slice(&target.digest);
        }
        bytes
    }

    fn decode(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() != INTENT_SIZE || &bytes[..4] != b"RLI1" || bytes[4] > 1 {
            return Err(invalid());
        }
        let digest = bytes[6..].try_into().unwrap();
        let target = match bytes[5] {
            0 if digest == [0; 32] => None,
            slot @ 1..=8 if digest != [0; 32] => Some(Target { slot, digest }),
            _ => return Err(invalid()),
        };
        Ok(Self { target })
    }
}

enum Request {
    Read { legacy_auto: bool },
    Connect,
    Stop,
}

impl Request {
    fn next(
        self,
        saved: Option<Intent>,
        active: impl FnOnce() -> io::Result<Option<Target>>,
    ) -> io::Result<Intent> {
        let target = match self {
            Self::Read { legacy_auto: true } if saved.is_none() => active()?,
            Self::Read { .. } => return Ok(saved.unwrap_or_default()),
            Self::Connect => Some(active()?.ok_or(io::ErrorKind::NotFound)?),
            Self::Stop => None,
        };
        Ok(Intent { target })
    }

    fn commit(self) -> io::Result<Intent> {
        self.commit_at(&folder(&FOLDERID_LocalAppData)?)
    }

    fn commit_at(self, base: &Path) -> io::Result<Intent> {
        // Never queue Stop behind enrollment or DNS. Only short local intent
        // transactions wait for each other; profile access itself is fail-fast.
        let locked = Locked::named(base, "intent.lock", true)?;
        let previous = locked.read_data("intent.dat", INTENT_SIZE)?
            .map(|bytes| Intent::decode(&bytes.0)).transpose()?;
        let next = self.next(previous, || {
            // A legacy profile may not yet be available at logon. Missing
            // storage is not evidence of a manual disconnect.
            let profiles = Locked::open_at(base)?;
            let bytes = profiles.read_data("profiles.dat", MAX_STORE)?
                .ok_or(io::ErrorKind::NotFound)?;
            Store::decode(&bytes.0)?.target()
        })?;
        if previous != Some(next) {
            locked.write_data("intent.dat", &mut next.encode(), INTENT_SIZE)?;
        }
        Ok(next)
    }
}

/// Migrate only an exact, enabled old auto-login record, and only once.
pub fn intent(legacy_auto: bool) -> io::Result<Intent> {
    Request::Read { legacy_auto }.commit()
}

pub fn want_active() -> io::Result<Target> {
    Request::Connect.commit()?.target.ok_or(io::ErrorKind::NotFound.into())
}

pub fn want_stopped() -> io::Result<()> {
    Request::Stop.commit().map(drop)
}

/// Offline maintenance runs under the verified interactive shell identity.
#[cfg(feature = "desktop")]
pub fn want_stopped_at(base: &Path) -> io::Result<()> {
    super::secrets::shell_stop(base)
}

#[cfg(feature = "desktop")]
pub(super) fn record_stop(base: &Path) -> io::Result<()> {
    Request::Stop.commit_at(base).map(drop)
}

/// Display metadata is local only and cannot change the saved Connect target.
#[derive(Clone, PartialEq, Eq)]
pub struct Slot {
    target: Target,
    pub name: String,
}

pub fn valid_name(name: &str) -> bool {
    name.trim() == name
        && name.encode_utf16().count() <= NAME_LIMIT
        && name.chars().all(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_' | '\''))
}

struct Store {
    active: Option<u8>,
    entries: [Option<Sensitive<Vec<u8>>>; 8],
    names: [String; 8],
}
impl Store {
    fn empty() -> Self {
        Self {
            active: None,
            entries: Default::default(),
            names: Default::default(),
        }
    }
    fn decode(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() < 5 || (&bytes[..4] != b"RLP1" && &bytes[..4] != b"RLP2") {
            return Err(invalid());
        }
        let active = match bytes[4] {
            0 => None,
            n @ 1..=8 => Some(n),
            _ => return Err(invalid()),
        };
        let mut rest = &bytes[5..];
        let mut entries: [Option<Sensitive<Vec<u8>>>; 8] = Default::default();
        for entry in &mut entries {
            if rest.len() < 4 {
                return Err(invalid());
            }
            let len = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
            rest = &rest[4..];
            if len > MAX_PROFILE || rest.len() < len {
                return Err(invalid());
            }
            if len != 0 {
                *entry = Some(Sensitive(rest[..len].to_vec()));
            }
            rest = &rest[len..];
        }
        let mut names: [String; 8] = Default::default();
        if &bytes[..4] == b"RLP2" {
            for (i, name) in names.iter_mut().enumerate() {
                let (&len, tail) = rest.split_first().ok_or_else(invalid)?;
                let (value, tail) = tail.split_at_checked(len as usize).ok_or_else(invalid)?;
                let value = std::str::from_utf8(value).map_err(|_| invalid())?;
                if !valid_name(value) || (!value.is_empty() && entries[i].is_none()) {
                    return Err(invalid());
                }
                name.push_str(value);
                rest = tail;
            }
        }
        if !rest.is_empty() || active.is_some_and(|n| entries[usize::from(n - 1)].is_none()) {
            return Err(invalid());
        }
        Ok(Self { active, entries, names })
    }
    // Recheck both the contents and the label under the writer lock. A prompt
    // in another window must not authorize replacing a newly occupied slot.
    fn confirm(&self, idx: usize, expected: Option<&Slot>) -> io::Result<()> {
        let matches = match (&self.entries[idx], expected) {
            (None, None) => true,
            (Some(entry), Some(slot)) => {
                self.names[idx] == slot.name && Target::new(idx as u8 + 1, &entry.0)? == slot.target
            }
            _ => false,
        };
        matches.then_some(()).ok_or(io::ErrorKind::WouldBlock.into())
    }
    fn selected(&self) -> io::Result<&[u8]> {
        let slot = self.active.ok_or(io::ErrorKind::NotFound)?;
        let bytes = self.entries[index(slot)?].as_ref().ok_or_else(invalid)?;
        Ok(&bytes.0)
    }
    fn target(&self) -> io::Result<Option<Target>> {
        self.active.map(|slot| Target::new(slot, self.selected()?)).transpose()
    }
    fn bound(&self, target: Target) -> io::Result<&[u8]> {
        if self.target()? != Some(target) {
            return Err(io::ErrorKind::NotFound.into());
        }
        self.selected()
    }
    fn encode(&self) -> Sensitive<Vec<u8>> {
        let named = self.names.iter().any(|name| !name.is_empty());
        let capacity = 5
            + 8 * 4
            + if named { 8 + self.names.iter().map(String::len).sum::<usize>() } else { 0 }
            + self
                .entries
                .iter()
                .map(|entry| entry.as_ref().map_or(0, |value| value.0.len()))
                .sum::<usize>();
        let mut out = Sensitive(Vec::with_capacity(capacity));
        out.0.extend_from_slice(if named { b"RLP2" } else { b"RLP1" });
        out.0.push(self.active.unwrap_or(0));
        for entry in &self.entries {
            let bytes = entry.as_ref().map_or(&[][..], |v| v.0.as_slice());
            out.0.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            out.0.extend_from_slice(bytes);
        }
        if named {
            for name in &self.names {
                out.0.push(name.len() as u8);
                out.0.extend_from_slice(name.as_bytes());
            }
        }
        out
    }
}

// The directory handles prevent replacement of any ancestor while pathnames are used.
// The exclusive lock file serializes complete read-modify-write transactions across processes.
pub(super) struct Locked {
    dir: PathBuf,
    _dirs: Vec<File>,
    _lock: File,
}
impl Locked {
    pub(super) fn open() -> io::Result<Self> {
        Self::open_at(&folder(&FOLDERID_LocalAppData)?)
    }
    #[cfg(feature = "desktop")]
    pub(super) fn events() -> io::Result<Self> {
        Self::named(&folder(&FOLDERID_LocalAppData)?, "events.lock", false)
    }
    fn open_at(base: &Path) -> io::Result<Self> {
        Self::named(base, "profiles.lock", false)
    }
    fn directory(base: &Path) -> io::Result<(PathBuf, Vec<File>)> {
        let mut dirs = lock_tree(base)?;
        let dir = base.join("RouteLeap");
        if let Err(e) = fs::create_dir(&dir) && e.kind() != io::ErrorKind::AlreadyExists {
            return Err(e);
        }
        dirs.push(crate::paths::lock_dir(&dir)?);
        Ok((dir, dirs))
    }
    fn named(base: &Path, name: &str, wait: bool) -> io::Result<Self> {
        let (dir, dirs) = Self::directory(base)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .share_mode(if wait { FILE_SHARE_READ | FILE_SHARE_WRITE } else { 0 })
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(dir.join(name))?;
        let meta = lock.metadata()?;
        if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(invalid());
        }
        if wait {
            // The UI issues Stop synchronously. A stale or foreign handle to
            // this file must not block its message loop indefinitely.
            let end = std::time::Instant::now() + std::time::Duration::from_millis(250);
            loop {
                match lock.try_lock() {
                    Ok(()) => break,
                    Err(fs::TryLockError::WouldBlock) if std::time::Instant::now() < end => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        }
        Ok(Self {
            dir,
            _dirs: dirs,
            _lock: lock,
        })
    }
    fn read(&self) -> io::Result<Store> {
        match self.read_data("profiles.dat", MAX_STORE)? {
            Some(bytes) => Store::decode(&bytes.0),
            None => Ok(Store::empty()),
        }
    }
    fn write(&self, store: &Store) -> io::Result<()> {
        self.write_data("profiles.dat", &mut store.encode().0, MAX_STORE)
    }
    pub(super) fn read_data(
        &self,
        name: &str,
        max: usize,
    ) -> io::Result<Option<Sensitive<Vec<u8>>>> {
        Self::read_file(&self.dir, name, max)
    }
    fn read_file(dir: &Path, name: &str, max: usize) -> io::Result<Option<Sensitive<Vec<u8>>>> {
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(dir.join(name))
        {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let meta = file.metadata()?;
        if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(invalid());
        }
        let mut bytes = Vec::new();
        file.take((max + DPAPI_OVERHEAD + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() > max + DPAPI_OVERHEAD {
            return Err(invalid());
        }
        unprotect(&bytes, max).map(Some)
    }
    pub(super) fn write_data(&self, name: &str, bytes: &mut [u8], max: usize) -> io::Result<()> {
        Self::write_file(&self.dir, name, bytes, max)
    }
    fn write_file(dir: &Path, name: &str, bytes: &mut [u8], max: usize) -> io::Result<()> {
        if bytes.len() > max {
            return Err(invalid());
        }
        let encrypted = protect(bytes)?;
        if encrypted.len() > max + DPAPI_OVERHEAD {
            return Err(invalid());
        }
        let (path, mut file) = loop {
            let id = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
            let path = dir.join(format!("{name}-{}-{id}.tmp", std::process::id()));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .share_mode(0)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&path)
            {
                Ok(file) => break (path, file),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        };
        let result = (|| {
            file.write_all(&encrypted)?;
            file.sync_all()?;
            drop(file);
            let from = wide(path.as_os_str());
            let to = wide(dir.join(name).as_os_str());
            if unsafe {
                MoveFileExW(
                    from.as_ptr(),
                    to.as_ptr(),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&path);
        }
        result
    }
}

/// Validate without resolving the endpoint, then save and select atomically.
pub fn import(slot: u8, path: &Path, first: bool, expected: Option<&Slot>, name: String) -> io::Result<()> {
    use std::path::{Component, Prefix};
    if !valid_name(&name)
        || !matches!(path.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)))
        || !path.is_absolute()
        || !path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("conf"))
    {
        return Err(invalid());
    }
    let idx = index(slot)?;
    let mut bytes = Sensitive(Vec::with_capacity(MAX_PROFILE + 1));
    File::open(path)?
        .take((MAX_PROFILE + 1) as u64)
        .read_to_end(&mut bytes.0)?;
    let locked = Locked::open()?;
    let mut store = locked.read()?;
    if first && (store.active.is_some() || store.entries[idx].is_some()) {
        return Err(io::ErrorKind::WouldBlock.into());
    }
    store.confirm(idx, expected)?;
    store.names[idx] = name;
    save(&locked, &mut store, idx, bytes)
}

// Reserve the first-use transaction before contacting the provider. A second
// instance cannot create another device or overwrite an existing selection.
#[cfg(feature = "desktop")]
pub(super) fn create_first(
    cancel: &std::sync::atomic::AtomicBool,
    create: impl FnOnce() -> Result<Sensitive<Vec<u8>>, super::enroll::Failure>,
) -> Result<u8, super::enroll::Failure> {
    use super::enroll::Failure;
    if cancel.load(Ordering::SeqCst) {
        return Err(Failure::Canceled);
    }
    let base = folder(&FOLDERID_LocalAppData).map_err(|_| Failure::Store)?;
    let locked = Locked::open_at(&base).map_err(|_| Failure::Store)?;
    let mut store = locked.read().map_err(|_| Failure::Store)?;
    if store.entries.iter().any(Option::is_some) {
        return Err(Failure::Store);
    }
    enroll_transaction(cancel, create, |bytes| {
        // Serialize the final cancellation check and local write with Stop's
        // intent transaction, never with the provider request.
        let _intent = Locked::named(&base, "intent.lock", true).map_err(|_| Failure::Store)?;
        if cancel.load(Ordering::SeqCst) {
            return Err(Failure::Canceled);
        }
        save(&locked, &mut store, 0, bytes).map_err(|_| Failure::Store)?;
        Ok(1)
    })
}

#[cfg(feature = "desktop")]
fn enroll_transaction<T>(
    cancel: &std::sync::atomic::AtomicBool,
    create: impl FnOnce() -> Result<T, super::enroll::Failure>,
    commit: impl FnOnce(T) -> Result<u8, super::enroll::Failure>,
) -> Result<u8, super::enroll::Failure> {
    use super::enroll::Failure;
    if cancel.load(Ordering::SeqCst) {
        return Err(Failure::Canceled);
    }
    let value = create()?;
    if cancel.load(Ordering::SeqCst) {
        return Err(Failure::Canceled);
    }
    commit(value)
}

fn save(locked: &Locked, store: &mut Store, idx: usize, bytes: Sensitive<Vec<u8>>) -> io::Result<()> {
    let profile = offline(&bytes.0)?;
    // Different serialized secrets can produce the same WireGuard identity.
    let identity = |config: &TunnelConfig| -> io::Result<_> {
        let secret = boringtun::x25519::StaticSecret::from(config.private.open()?.0);
        Ok(boringtun::x25519::PublicKey::from(&secret))
    };
    let client = identity(&profile)?;
    for (other_idx, entry) in store.entries.iter().enumerate() {
        if other_idx == idx {
            continue;
        }
        if let Some(entry) = entry {
            let text = std::str::from_utf8(&entry.0).map_err(|_| invalid())?;
            let other = TunnelConfig::parse(text, |_| {
                Ok(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
            })?;
            if client == identity(&other)? {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "client identity already exists in another profile slot",
                ));
            }
        }
    }
    store.entries[idx] = Some(bytes);
    store.active = Some(idx as u8 + 1);
    locked.write(store)
}

pub fn select(slot: u8) -> io::Result<()> {
    let idx = index(slot)?;
    let locked = Locked::open()?;
    let mut store = locked.read()?;
    if store.entries[idx].is_none() {
        return Err(io::ErrorKind::NotFound.into());
    }
    store.active = Some(slot);
    locked.write(&store)
}

pub fn remove(expected: &Slot) -> io::Result<()> {
    let slot = expected.target.slot;
    let idx = index(slot)?;
    let locked = Locked::open()?;
    let mut store = locked.read()?;
    store.confirm(idx, Some(expected))?;
    store.entries[idx] = None;
    store.names[idx].clear();
    if store.active == Some(slot) {
        store.active = None;
    }
    locked.write(&store)
}

pub fn active() -> io::Result<Option<u8>> {
    Locked::open()?.read().map(|s| s.active)
}

// Read without creating a directory or lock file before first-launch commit.
fn read_only(name: &str, max: usize) -> io::Result<Option<Sensitive<Vec<u8>>>> {
    let base = folder(&FOLDERID_LocalAppData)?;
    let _parents = lock_tree(&base)?;
    let dir = base.join("RouteLeap");
    let _dir = match crate::paths::lock_dir(&dir) {
        Ok(dir) => dir,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    Locked::read_file(&dir, name, max)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PanelPreferences {
    pub english: bool,
    pub dark: bool,
    pub tray_explained: bool,
    pub hotkey_warned: bool,
    pub discord_startup: bool,
}

impl PanelPreferences {
    const SIZE: usize = 9;

    fn encode(self) -> [u8; Self::SIZE] {
        [b'R', b'L', b'U', b'2', self.english as u8, self.dark as u8,
            self.tray_explained as u8, self.hotkey_warned as u8, self.discord_startup as u8]
    }

    fn decode(data: &[u8]) -> Self {
        let (flags, discord_startup) = match data {
            [b'R', b'L', b'U', b'1', flags @ ..] if flags.len() == 4 => (flags, false),
            [b'R', b'L', b'U', b'2', flags @ .., discord @ 0..=1] if flags.len() == 4 => (flags, *discord == 1),
            _ => return Self::default(),
        };
        if flags.iter().any(|&flag| flag > 1) { return Self::default(); }
        Self { english: flags[0] == 1, dark: flags[1] == 1, tray_explained: flags[2] == 1,
            hotkey_warned: flags[3] == 1, discord_startup }
    }

    pub fn load() -> Self {
        read_only("panel.bin", Self::SIZE).ok().flatten()
            .map_or_else(Self::default, |data| Self::decode(&data.0))
    }

    pub fn save(self) -> io::Result<()> {
        // A complete snapshot, not a profile transaction. Closing to tray
        // during enrollment must not contend for the long-held profile lock.
        let (dir, _guards) = Locked::directory(&folder(&FOLDERID_LocalAppData)?)?;
        Locked::write_file(&dir, "panel.bin", &mut self.encode(), Self::SIZE)
    }
}

/// Validate stored profiles without resolving an endpoint.
pub fn readiness() -> io::Result<()> {
    if let Some(plain) = read_only("profiles.dat", MAX_STORE)? {
        validate_readiness(&plain.0)?;
    }
    Ok(())
}

fn validate_readiness(bytes: &[u8]) -> io::Result<()> {
    let store = Store::decode(bytes)?;
    for entry in store.entries.iter().flatten() {
        let text = std::str::from_utf8(&entry.0).map_err(|_| invalid())?;
        // The placeholder is used only to validate a syntactically valid
        // hostname; it is never connected to or stored.
        TunnelConfig::parse(text, |_| Ok(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))))?;
    }
    Ok(())
}

/// Read and decrypt the profile list only once per panel refresh.
pub fn slots() -> io::Result<(Option<u8>, [Option<Slot>; 8])> {
    let Some(data) = read_only("profiles.dat", MAX_STORE)? else {
        return Ok((None, Default::default()));
    };
    let store = Store::decode(&data.0)?;
    let mut slots: [Option<Slot>; 8] = Default::default();
    for (i, name) in store.names.into_iter().enumerate() {
        if let Some(entry) = &store.entries[i] {
            let target = Target::new(i as u8 + 1, &entry.0)?;
            slots[i] = Some(Slot { target, name });
        }
    }
    Ok((store.active, slots))
}

fn offline(bytes: &[u8]) -> io::Result<TunnelConfig> {
    let text = std::str::from_utf8(bytes).map_err(|_| invalid())?;
    // Validate hostname syntax offline; only resolve when starting the session.
    eligible(TunnelConfig::parse(text, |_| Ok(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))))?)
}

fn eligible(profile: TunnelConfig) -> io::Result<TunnelConfig> {
    if !profile.supported_peer() {
        return Err(io::ErrorKind::Unsupported.into());
    }
    profile.probe_source(Ipv4Addr::new(1, 1, 1, 1))?;
    Ok(profile)
}

pub fn target_ready(target: Target) -> io::Result<()> {
    let store = Locked::open()?.read()?;
    offline(store.bound(target)?).map(drop)
}

pub fn load_target(
    target: Target,
    resolve: fn(&str) -> io::Result<Vec<IpAddr>>,
) -> io::Result<TunnelConfig> {
    let store = Locked::open()?.read()?;
    // The lock was dropped above. A selection may change during resolution.
    let mut resolved = false;
    let config = parse_profile(store.bound(target)?, |host| {
        resolved = true;
        resolve(host)
    })?;
    if resolved {
        Locked::open()?.read()?.bound(target)?;
    }
    eligible(config)
}

pub fn load(resolve: fn(&str) -> io::Result<Vec<IpAddr>>) -> io::Result<TunnelConfig> {
    let store = Locked::open()?.read()?;
    parse_profile(store.selected()?, resolve)
}

fn parse_profile(
    bytes: &[u8],
    resolve: impl FnOnce(&str) -> io::Result<Vec<IpAddr>>,
) -> io::Result<TunnelConfig> {
    let text = std::str::from_utf8(bytes).map_err(|_| invalid())?;
    let mut addresses = Vec::new();
    let mut config = TunnelConfig::parse(text, |host| {
        addresses = resolve(host)?;
        addresses.retain(|&ip| {
            ip.is_ipv4() && crate::client_hello::public(ip)
                && !crate::automatic::known_block_page(ip)
        });
        addresses.first().copied().ok_or(io::ErrorKind::AddrNotAvailable.into())
    })?;
    // Only endpoints advertised for this exact peer are eligible. Never
    // switch to an unrelated saved profile or persist transient DNS records.
    for ip in addresses.into_iter().skip(1) {
        let addr = std::net::SocketAddr::new(ip, config.endpoint.port());
        if addr != config.endpoint && !config.alternatives.contains(&addr) {
            config.alternatives.push(addr);
            if config.alternatives.len() == 3 {
                break;
            }
        }
    }
    Ok(config)
}
