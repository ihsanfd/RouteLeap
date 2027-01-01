// SPDX-License-Identifier: AGPL-3.0-only
//! A missing image isn't proof of either an empty installation or a safe repair.
//! Authenticate the complete inventory first, then check every surviving file.
use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Inventory {
    pub link: [u8; 32],
    pub identity: [u8; 32],
    pub current: bool,
    pub version: &'static str,
    pub present: usize,
    expected: usize,
    modified: bool,
}

impl Inventory {
    pub fn complete(self) -> bool {
        self.present == self.expected
    }

    pub fn verified(dir: &Path) -> io::Result<Self> {
        Self::read(dir, None)?.unmodified()
    }

    pub fn verify_disposal(dir: &Path, previous: [u8; 32]) -> io::Result<Self> {
        Self::read(dir, Some(previous))?.unmodified()
    }

    pub fn maintenance_version(self) -> Option<&'static str> {
        (self.expected == FILES.len()).then_some(self.version)
    }

    fn unmodified(self) -> io::Result<Self> {
        if self.modified {
            return Err(invalid("Yönetilen dosya değiştirilmiş / Managed file modified"));
        }
        Ok(self)
    }

    fn read(dir: &Path, disposal: Option<[u8; 32]>) -> io::Result<Self> {
        let _guard = lock_dir(dir)?;
        #[cfg(not(routeleap_install_fixture))]
        crate::maintenance::validate_acl(dir)?;
        let mut mask = 0u16;
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if name != MARKER {
                let index = FILES.iter().position(|member| name == member.0)
                    .ok_or_else(|| invalid("Tanınmayan dosya korundu / Unknown file preserved"))?;
                mask |= 1 << index;
            }
            if !regular(&entry.path())? {
                return Err(invalid("Kurulum içeriği değişti / Installation changed"));
            }
            #[cfg(not(routeleap_install_fixture))]
            crate::maintenance::validate_acl(&entry.path())?;
        }
        let marker = dir.join(MARKER);
        let length = OWNER.len() + 32 + FILES.len() * 32;
        if !regular(&marker)? || fs::metadata(&marker)?.len() > length as u64 {
            return Err(invalid("Kurulum envanteri eksik / Missing installation inventory"));
        }
        let mut bytes = fs::read(marker)?;
        let (prefix, count) = if bytes.starts_with(OWNER) {
            (OWNER, FILES.len())
        } else {
            (LEGACY_OWNER, inventory::LEGACY_FILES)
        };
        // A v1 receipt cannot authorize an additional executable, even if
        // that executable exactly matches the launcher's current digest.
        if !bytes.starts_with(prefix) || bytes.len() != prefix.len() + 32 + count * 32
            || mask >> count != 0
        {
            return Err(invalid("Kurulum kaydı geçersiz / Invalid installation record"));
        }
        let (link, record) = bytes[prefix.len()..].split_at(32);
        let link = link.try_into().unwrap();
        let current = count == FILES.len()
            && record.chunks_exact(32).zip(FILES).all(|(digest, member)| digest == member.2);
        let version = if current {
            env!("CARGO_PKG_VERSION")
        } else {
            inventory::previous(record).ok_or_else(|| invalid(
                "Kurulum envanteri güvenilir değil / Untrusted installation inventory"))?
        };
        let mut modified = false;
        for (index, (digest, member)) in record.chunks_exact(32).zip(FILES).enumerate() {
            if mask & (1 << index) == 0 {
                continue;
            }
            let path = dir.join(member.0);
            if fs::metadata(&path)?.len() > 64 * 1024 * 1024 || hash(&fs::read(path)?)? != digest {
                modified = true;
            }
        }
        let present = mask.count_ones() as usize;
        let identity = inventory_id(&mut bytes, mask, count)?;
        if let Some(previous) = disposal && identity != previous {
            // Only a durable commit permits disposal of a subset. Older journals
            // pin the original bitmap inside the ID, not as a separate field.
            // Check the same receipt with every possible original superset
            // (at most ten members); never authorize an added file or a new ID.
            let missing = ((1u16 << count) - 1) ^ mask;
            let mut extra = missing;
            while extra != 0 && inventory_id(&mut bytes, mask | extra, count)? != previous {
                extra = (extra - 1) & missing;
            }
            if extra == 0 {
                return Err(invalid("Önceki kurulum değişti / Previous installation changed"));
            }
        }
        Ok(Self { link, identity, current, version, present, expected: count, modified })
    }
}

// Full inventories keep their original journal ID. Restoration always requires
// the exact ID, including the missing-file bitmap for a partial repair.
fn inventory_id(bytes: &mut Vec<u8>, mask: u16, count: usize) -> io::Result<[u8; 32]> {
    if mask.count_ones() as usize == count { return hash(bytes); }
    let len = bytes.len();
    bytes.extend_from_slice(&mask.to_le_bytes());
    let id = hash(bytes);
    bytes.truncate(len);
    id
}

pub(super) fn read() -> io::Result<Probe> {
    let root = folder(&FOLDERID_ProgramFiles)?;
    let _root = lock_tree(&root)?;
    let dir = root.join("RouteLeap");
    let previous = root.join("RouteLeap.rollback");
    let interrupted = exists(&root.join("RouteLeap.transaction"))?;
    let mut backups = backup_paths(&root)?.len();
    let rollback = backup_exists(&previous) && !interrupted;
    let restorable = rollback && Inventory::verified(&previous).is_ok();
    backups += usize::from(rollback && !restorable);
    let installed = exists(&dir)?;
    let manifest = installed.then(|| Inventory::read(&dir, None)).transpose();
    let (manifest, untrusted) = match manifest {
        Ok(verified) => (verified, false),
        Err(e) if e.kind() == io::ErrorKind::InvalidData => (None, true),
        Err(e) => return Err(e),
    };
    #[cfg(not(routeleap_install_fixture))]
    let service = scm::Registration::probe(&dir);
    #[cfg(routeleap_install_fixture)]
    let service = match FIXTURE_SERVICE.load(std::sync::atomic::Ordering::SeqCst) {
        1 => Ok(false),
        2 => Err(invalid("Conflicting service")),
        _ => Ok(installed),
    };
    let (service, conflict) = match service {
        Ok(found) => (found, found && !installed && !interrupted && !restorable),
        Err(e) if e.kind() == io::ErrorKind::InvalidData => (false, true),
        Err(e) => return Err(e),
    };
    let state = if conflict {
        State::ServiceConflict
    } else if interrupted || restorable {
        State::Interrupted
    } else if untrusted {
        State::Untrusted
    } else if let Some(record) = manifest {
        if record.modified { State::Modified }
        else if !record.complete() { State::Partial }
        else if !service { State::ServiceMissing }
        else { State::Trusted }
    } else {
        State::Absent
    };
    let shortcut = menu_status(manifest.as_ref().map(|m| &m.link));
    Ok(Probe {
        state, service, shortcut, backups,
        present: manifest.map_or(0, |m| m.present),
        expected: manifest.map_or(0, |m| m.expected),
        current: manifest.is_some_and(|m| m.current),
        version: manifest.map(|m| m.version),
    })
}
