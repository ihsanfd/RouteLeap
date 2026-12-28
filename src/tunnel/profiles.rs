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

const MAX_STORE: usize = 8 * MAX_PROFILE + 64;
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

struct Store {
    active: Option<u8>,
    entries: [Option<Sensitive<Vec<u8>>>; 8],
}
impl Store {
    fn empty() -> Self {
        Self {
            active: None,
            entries: Default::default(),
        }
    }
    fn decode(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() < 5 || &bytes[..4] != b"RLP1" {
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
        if !rest.is_empty() || active.is_some_and(|n| entries[usize::from(n - 1)].is_none()) {
            return Err(invalid());
        }
        Ok(Self { active, entries })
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
        let capacity = 5
            + 8 * 4
            + self
                .entries
                .iter()
                .map(|entry| entry.as_ref().map_or(0, |value| value.0.len()))
                .sum::<usize>();
        let mut out = Sensitive(Vec::with_capacity(capacity));
        out.0.extend_from_slice(b"RLP1");
        out.0.push(self.active.unwrap_or(0));
        for entry in &self.entries {
            let bytes = entry.as_ref().map_or(&[][..], |v| v.0.as_slice());
            out.0.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            out.0.extend_from_slice(bytes);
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
    fn named(base: &Path, name: &str, wait: bool) -> io::Result<Self> {
        let mut dirs = lock_tree(base)?;
        let dir = base.join("RouteLeap");
        if let Err(e) = fs::create_dir(&dir) && e.kind() != io::ErrorKind::AlreadyExists {
            return Err(e);
        }
        dirs.push(crate::paths::lock_dir(&dir)?);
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
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(self.dir.join(name))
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
        if bytes.len() > max {
            return Err(invalid());
        }
        let encrypted = protect(bytes)?;
        if encrypted.len() > max + DPAPI_OVERHEAD {
            return Err(invalid());
        }
        let (path, mut file) = loop {
            let id = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
            let path = self
                .dir
                .join(format!("{name}-{}-{id}.tmp", std::process::id()));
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
            let to = wide(self.dir.join(name).as_os_str());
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

/// Validate and import a profile without resolving its endpoint, then select it.
pub fn import(slot: u8, path: &Path) -> io::Result<()> {
    import_into(slot, path, false)
}

/// Do not replace a profile chosen by another process while the picker was open.
pub fn import_first(slot: u8, path: &Path) -> io::Result<()> {
    import_into(slot, path, true)
}

fn import_into(slot: u8, path: &Path, first: bool) -> io::Result<()> {
    use std::path::{Component, Prefix};
    if !matches!(path.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)))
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
    save(&locked, &mut store, idx, bytes)
}

// Reserve the first-use transaction before contacting the provider. A second
// instance cannot create another device or overwrite an existing selection.
#[cfg(feature = "desktop")]
pub(super) fn create_first(
    create: impl FnOnce() -> Result<Sensitive<Vec<u8>>, super::enroll::Failure>,
) -> Result<u8, super::enroll::Failure> {
    use super::enroll::Failure;
    let locked = Locked::open().map_err(|_| Failure::Store)?;
    let mut store = locked.read().map_err(|_| Failure::Store)?;
    if store.entries.iter().any(Option::is_some) {
        return Err(Failure::Store);
    }
    let bytes = create()?;
    save(&locked, &mut store, 0, bytes).map_err(|_| Failure::Store)?;
    Ok(1)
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

pub fn remove(slot: u8) -> io::Result<()> {
    let idx = index(slot)?;
    let locked = Locked::open()?;
    let mut store = locked.read()?;
    if store.entries[idx].take().is_none() {
        return Err(io::ErrorKind::NotFound.into());
    }
    if store.active == Some(slot) {
        store.active = None;
    }
    locked.write(&store)
}

pub fn active() -> io::Result<Option<u8>> {
    Locked::open()?.read().map(|s| s.active)
}

/// Validate every stored profile without creating a directory, lock file, or
/// resolving an endpoint. Intended for the pre-commit first-launch check.
pub fn readiness() -> io::Result<()> {
    let base = folder(&FOLDERID_LocalAppData)?;
    let _parents = lock_tree(&base)?;
    let dir = base.join("RouteLeap");
    let _dir = match crate::paths::lock_dir(&dir) {
        Ok(dir) => dir,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(dir.join("profiles.dat"))
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let meta = file.metadata()?;
    if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(invalid());
    }
    let mut encrypted = Vec::new();
    file.take((MAX_STORE + DPAPI_OVERHEAD + 1) as u64).read_to_end(&mut encrypted)?;
    if encrypted.len() > MAX_STORE + DPAPI_OVERHEAD {
        return Err(invalid());
    }
    let plain = unprotect(&encrypted, MAX_STORE)?;
    validate_readiness(&plain.0)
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
pub fn slots() -> io::Result<(Option<u8>, [bool; 8])> {
    if !folder(&FOLDERID_LocalAppData)?
        .join("RouteLeap/profiles.dat")
        .try_exists()?
    {
        return Ok((None, [false; 8]));
    }
    let store = Locked::open()?.read()?;
    Ok((store.active, store.entries.each_ref().map(Option::is_some)))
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

pub fn exists(slot: u8) -> bool {
    index(slot)
        .ok()
        .and_then(|idx| {
            Locked::open()
                .and_then(|l| l.read())
                .ok()
                .map(|s| s.entries[idx].is_some())
        })
        .unwrap_or(false)
}
