// SPDX-License-Identifier: AGPL-3.0-only
//! Stable local identities. No executable path is persisted or exported.
use super::{DATA_ID, Route, STATE, State, app_current, canonical, check, is_direct, mutate, now};
use std::{
    fs::{self, File},
    io,
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::atomic::Ordering,
};
use windows_sys::Win32::Security::Cryptography::{BCRYPT_SHA256_ALG_HANDLE, BCryptHash};

pub type Digest = [u8; 32];
pub type Install = (String, Digest, Option<Digest>);

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key {
    pub name: String,
    pub app: bool,
    pub hash: Option<Digest>,
}

impl Key {
    pub fn label(&self) -> String {
        match self.hash {
            Some(id) => format!(
                "{} · #{:012X}",
                self.name,
                u64::from_be_bytes(id[..8].try_into().unwrap()) >> 16
            ),
            None => self.name.clone(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Manual,
    Learned,
    Direct,
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Binding {
    pub name: String,
    pub kind: Kind,
    pub root: Option<Digest>,
    proof: Option<Digest>,
    pub seen: u64,
}

impl Binding {
    pub fn key(&self, id: Digest) -> Key {
        Key {
            name: self.name.clone(),
            app: true,
            hash: Some(id),
        }
    }

    pub fn route(&self, id: Digest) -> Route {
        Route {
            name: self.name.clone(),
            hash: Some(id),
            app: true,
            active: false,
            last_seen: self.seen,
            reason: if self.kind == Kind::Manual {
                "manual"
            } else {
                "app"
            },
        }
    }

    pub fn encode(&self, hash: Digest) -> (u8, String) {
        use std::fmt::Write;
        let mut data = self.name.clone();
        for value in [Some(hash), self.root, self.proof] {
            data.push('|');
            if let Some(value) = value {
                for byte in value {
                    write!(data, "{byte:02x}").unwrap();
                }
            }
        }
        write!(data, "|{}", self.seen).unwrap();
        (
            match self.kind {
                Kind::Manual => 8,
                Kind::Learned => 9,
                Kind::Direct => 10,
            },
            data,
        )
    }

    pub fn decode(tag: u8, value: &str) -> io::Result<(Digest, Self)> {
        use io::ErrorKind::InvalidData;
        fn digest(hex: &str) -> io::Result<Digest> {
            if hex.len() != 64 || !hex.is_ascii() {
                return Err(InvalidData.into());
            }
            let mut data = [0; 32];
            for (i, byte) in data.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|_| InvalidData)?;
            }
            Ok(data)
        }
        let mut parts = value.split('|');
        let name = parts.next().ok_or(InvalidData)?;
        if canonical(name, true).map_err(|_| InvalidData)? != name {
            return Err(InvalidData.into());
        }
        let hash = digest(parts.next().ok_or(InvalidData)?)?;
        let kind = match tag {
            6 | 8 => Kind::Manual,
            9 => Kind::Learned,
            10 => Kind::Direct,
            _ => return Err(InvalidData.into()),
        };
        let mut record = Self {
            name: name.into(),
            kind,
            root: None,
            proof: None,
            seen: 0,
        };
        if tag != 6 {
            let optional = |s: &str| (!s.is_empty()).then(|| digest(s)).transpose();
            record.root = optional(parts.next().ok_or(InvalidData)?)?;
            record.proof = optional(parts.next().ok_or(InvalidData)?)?;
            record.seen = parts
                .next()
                .ok_or(InvalidData)?
                .parse()
                .map_err(|_| InvalidData)?;
            if record.root.is_none() && record.proof.is_some() {
                return Err(InvalidData.into());
            }
        }
        if parts.next().is_some() {
            return Err(InvalidData.into());
        }
        Ok((hash, record))
    }
}

fn digest(data: &[u8]) -> io::Result<Digest> {
    let mut hash = [0; 32];
    let len = u32::try_from(data.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    let status = unsafe {
        BCryptHash(
            BCRYPT_SHA256_ALG_HANDLE,
            std::ptr::null(),
            0,
            data.as_ptr(),
            len,
            hash.as_mut_ptr(),
            32,
        )
    };
    if status < 0 {
        return Err(io::ErrorKind::Other.into());
    }
    Ok(hash)
}

fn normalized(path: &Path) -> io::Result<String> {
    let path = path.to_str().ok_or(io::ErrorKind::InvalidInput)?;
    let path = if let Some(rest) = path.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else {
        path.strip_prefix(r"\\?\").unwrap_or(path).to_owned()
    };
    Ok(path.replace('/', "\\").to_lowercase())
}

/// Only a final app-x.y.z directory can vary. The root includes the exact
/// normalized parent, not a substring or a search by executable basename.
pub fn app_installation(path: &Path) -> io::Result<Install> {
    if !path.is_absolute() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let path = fs::canonicalize(path)?;
    let name = canonical(
        path.file_name()
            .and_then(|s| s.to_str())
            .ok_or(io::ErrorKind::InvalidInput)?,
        true,
    )?;
    let hash = digest(normalized(&path)?.as_bytes())?;
    let root = path
        .parent()
        .and_then(|parent| {
            let dir = parent.file_name()?.to_str()?.to_ascii_lowercase();
            let mut numbers = dir.strip_prefix("app-")?.split('.');
            for _ in 0..3 {
                let part = numbers.next()?;
                if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
            }
            if numbers.next().is_some() {
                return None;
            }
            let root = parent.parent()?;
            root.file_name()?;
            Some(root)
        })
        .map(|dir| digest(normalized(dir)?.as_bytes()))
        .transpose()?;
    Ok((name, hash, root))
}

pub fn app_identity(path: &Path) -> io::Result<(String, Digest)> {
    app_installation(path).map(|(name, hash, _)| (name, hash))
}

fn selected(path: &Path, kind: Kind) -> io::Result<(Digest, Binding)> {
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
    let (name, id, root) = app_installation(path)?;
    let path = fs::canonicalize(path)?;
    let file = File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&path)?;
    if !file.metadata()?.is_file() || app_identity(&path)?.1 != id {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // Only the explicit file picker pays for offline Authenticode. No provider
    // lookup runs on packet delivery. An unsigned update must be byte-identical.
    let proof = if root.is_none() {
        None
    } else if let Ok(Some(pin)) = crate::automatic::publisher(&path, &file) {
        Some(digest(&[b"publisher:".as_slice(), &pin].concat())?)
    } else {
        use std::io::Read;
        use windows_sys::Win32::Security::Cryptography::{
            BCryptCreateHash, BCryptDestroyHash, BCryptFinishHash, BCryptHashData,
        };
        let mut handle = std::ptr::null_mut();
        let mut bytes = [0u8; 32];
        if unsafe {
            BCryptCreateHash(
                BCRYPT_SHA256_ALG_HANDLE,
                &mut handle,
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
                0,
                0,
            )
        } < 0
        {
            return Err(io::ErrorKind::Other.into());
        }
        let result = (|| -> io::Result<()> {
            let mut buffer = [0; 32768];
            let mut input = &file;
            loop {
                let n = input.read(&mut buffer)?;
                if n == 0 {
                    break;
                }
                if unsafe { BCryptHashData(handle, buffer.as_ptr(), n as u32, 0) } < 0 {
                    return Err(io::ErrorKind::Other.into());
                }
            }
            if unsafe { BCryptFinishHash(handle, bytes.as_mut_ptr(), 32, 0) } < 0 {
                return Err(io::ErrorKind::Other.into());
            }
            Ok(())
        })();
        unsafe {
            BCryptDestroyHash(handle);
        }
        result?;
        Some(digest(&[b"image:".as_slice(), &bytes].concat())?)
    };
    Ok((
        id,
        Binding {
            name,
            kind,
            root,
            proof,
            seen: 0,
        },
    ))
}

pub fn add_app(path: &Path, direct: bool) -> io::Result<()> {
    let (id, binding) = selected(path, if direct { Kind::Direct } else { Kind::Manual })?;
    mutate(true, |s| {
        if !direct
            && (is_direct(s, &binding.name, true)
                || s.apps.get(&id).is_some_and(|a| a.kind == Kind::Direct))
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if s.apps.get(&id) == Some(&binding) {
            return Ok(false);
        }
        s.apps.insert(id, binding);
        Ok(true)
    })
}

pub(crate) fn remember_app(
    name: &str,
    id: Digest,
    root: Option<Digest>,
    generation: (u64, u64),
) -> io::Result<()> {
    let name = canonical(name, true)?;
    mutate(false, |s| {
        if !app_current(generation, &name, &id) { return Err(io::ErrorKind::Interrupted.into()); }
        if !s.learning
            || is_direct(s, &name, true)
            || s.apps.contains_key(&id)
        {
            return Ok(false);
        }
        s.apps.insert(
            id,
            Binding {
                name,
                kind: Kind::Learned,
                root,
                seen: now(),
                proof: None,
            },
        );
        Ok(true)
    })
}

pub fn all_matches(name: &str) -> io::Result<(usize, u64)> {
    let name = canonical(name, true)?;
    let s = STATE.read().unwrap_or_else(|e| e.into_inner());
    check(&s)?;
    let n = s.apps.values().filter(|a| a.name == name).count()
        + usize::from(s.learned.contains_key(&(true, name)));
    Ok((n, DATA_ID.load(Ordering::Acquire)))
}

pub fn exclude_all(name: &str, revision: u64) -> io::Result<()> {
    let name = canonical(name, true)?;
    mutate(true, |s| {
        if revision != DATA_ID.load(Ordering::Acquire) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        Ok(s.exclude(name, true))
    })
}

impl State {
    fn exact(&self, key: &Key, direct: bool) -> io::Result<(Digest, &Binding)> {
        let id = key.hash.ok_or(io::ErrorKind::InvalidInput)?;
        let app = self
            .apps
            .get(&id)
            .filter(|a| key.app && key.name == a.name && (a.kind == Kind::Direct) == direct)
            .ok_or(io::ErrorKind::NotFound)?;
        Ok((id, app))
    }

    fn change_row(&mut self, key: &Key, exception: bool, keep_direct: bool, live: bool) -> io::Result<bool> {
        if let Some(id) = key.hash {
            if live && key.app && !exception && !self.apps.contains_key(&id) {
                if keep_direct {
                    self.apps.insert(id, Binding {
                        name: key.name.clone(), kind: Kind::Direct, root: None, proof: None, seen: 0,
                    });
                }
                return Ok(keep_direct);
            }
            self.exact(key, exception)?;
            if !exception && keep_direct {
                self.apps.get_mut(&id).unwrap().kind = Kind::Direct;
            } else {
                self.apps.remove(&id);
            }
            return Ok(true);
        }
        if exception {
            if !self.include(key.name.clone(), key.app)? { return Err(io::ErrorKind::NotFound.into()); }
            return Ok(true);
        }
        if is_direct(self, &key.name, key.app) { return Err(io::ErrorKind::PermissionDenied.into()); }
        if keep_direct {
            if key.app { return Err(io::ErrorKind::InvalidInput.into()); }
            return Ok(self.exclude(key.name.clone(), false));
        }
        if self.inherited_only(key) { return Err(io::ErrorKind::PermissionDenied.into()); }
        let learned = self.learned.remove(&(key.app, key.name.clone())).is_some();
        let manual = !key.app && self.manual_sites.remove(&key.name);
        if !key.app { self.scopes.remove(&key.name); }
        if !manual && !learned && !live { return Err(io::ErrorKind::NotFound.into()); }
        Ok(manual || learned)
    }
}

pub fn change_row(key: &Key, exception: bool, keep_direct: bool) -> io::Result<()> {
    let key = Key { name: canonical(&key.name, key.app)?, app: key.app, hash: key.hash };
    super::transaction(true, (!exception).then(|| key.clone()), |s, live| {
        s.change_row(&key, exception, keep_direct, live)
    })
}

pub fn needs_original(key: &Key, direct: bool) -> io::Result<bool> {
    let state = STATE.read().unwrap_or_else(|e| e.into_inner());
    Ok(state.exact(key, direct)?.1.proof.is_none())
}

pub struct Rebind {
    old: Digest,
    before: Binding,
    new: Digest,
    after: Binding,
    path: PathBuf,
}

impl Rebind {
    fn plan(
        s: &State,
        key: &Key,
        direct: bool,
        original: Option<&Path>,
        new_path: &Path,
    ) -> io::Result<Self> {
        let (old, before) = s.exact(key, direct)?;
        let source = if before.proof.is_some() {
            before.clone()
        } else {
            let (id, supplied) = selected(original.ok_or(io::ErrorKind::NotFound)?, before.kind)?;
            if old != id
                || supplied.name != before.name
                || (before.root.is_some() && supplied.root != before.root)
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            supplied
        };
        let (new, mut after) = selected(new_path, before.kind)?;
        if source.name != after.name
            || source.root.is_none()
            || source.root != after.root
            || source.proof.is_none()
            || source.proof != after.proof
            || old == new
            || s.apps.contains_key(&new)
            || is_direct(s, &after.name, true)
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        after.seen = before.seen;
        Ok(Self {
            old,
            before: before.clone(),
            new,
            after,
            path: new_path.to_owned(),
        })
    }

    pub fn label(&self) -> String {
        self.after.key(self.new).label()
    }

    fn apply(self, s: &mut State) -> io::Result<bool> {
        let (id, current) = selected(&self.path, self.before.kind)?;
        if s.apps.get(&self.old) != Some(&self.before)
            || s.apps.contains_key(&self.new)
            || is_direct(s, &self.after.name, true)
            || id != self.new
            || current.proof != self.after.proof
            || current.root != self.after.root
            || current.name != self.after.name
        {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        s.apps.remove(&self.old);
        s.apps.insert(self.new, self.after);
        Ok(true)
    }

    pub fn confirm(self) -> io::Result<()> {
        super::transaction(true, Some(self.before.key(self.old)), |s, _| self.apply(s))
    }
}

pub fn rebind(key: &Key, direct: bool, original: Option<&Path>, path: &Path) -> io::Result<Rebind> {
    let s = STATE.read().unwrap_or_else(|e| e.into_inner());
    check(&s)?;
    Rebind::plan(&s, key, direct, original, path)
}
