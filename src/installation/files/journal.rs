// SPDX-License-Identifier: AGPL-3.0-only
//! Protected, fixed-name upgrade transaction. Never infer ownership from names.
use super::{Inventory, cleanup, create, exists, inspect, invalid, lock_dir, regular, wait_idle};
use std::{
    fs, io,
    path::{Path, PathBuf},
};

pub(super) struct Journal {
    pub stage: PathBuf,
    dir: PathBuf,
    previous: [u8; 32],
}

pub(super) fn prior_identity(dir: &Path) -> io::Result<[u8; 32]> {
    Ok(Inventory::verified(dir)?.identity)
}

impl Journal {
    pub fn begin(root: &Path, stage: &Path, previous: [u8; 32], state: [u8; 6]) -> io::Result<Self> {
        inspect(stage)?;
        let dir = root.join("RouteLeap.transaction");
        #[cfg(not(routeleap_install_fixture))]
        super::scm::create_stage(&dir)?;
        #[cfg(routeleap_install_fixture)]
        fs::create_dir(&dir)?;
        let guard = lock_dir(&dir)?;
        let mut record = [0u8; 38];
        record[..6].copy_from_slice(&state);
        record[6..].copy_from_slice(&previous);
        create(&dir.join("state"), &record)?;
        let candidate = dir.join("candidate");
        fs::rename(stage, &candidate)?;
        drop(guard);
        Ok(Self {
            stage: candidate,
            dir,
            previous,
        })
    }

    pub fn verify_previous(&self, dir: &Path) -> io::Result<()> {
        if prior_identity(dir)? != self.previous {
            return Err(invalid(
                "Önceki kurulum değişti / Previous installation changed",
            ));
        }
        Ok(())
    }

    pub fn commit(&self) -> io::Result<()> {
        let pending = self.dir.join("commit.pending");
        create(&pending, b"RouteLeap upgrade committed\n")?;
        let committed = self.dir.join("committed");
        use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_WRITE_THROUGH, MoveFileExW};
        let from = crate::paths::wide(pending.as_os_str());
        let to = crate::paths::wide(committed.as_os_str());
        if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), MOVEFILE_WRITE_THROUGH) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn uncommit(&self) -> io::Result<()> {
        let path = self.dir.join("committed");
        if regular(&path)? {
            fs::remove_file(path)?;
        }
        Ok(())
    }

    pub fn remove(self) -> io::Result<()> {
        let guard = lock_dir(&self.dir)?;
        if exists(&self.stage)? {
            // This candidate can only be discarded, never promoted again.
            Inventory::verified(&self.stage)?;
            cleanup(&self.stage)?;
        }
        for name in ["commit.pending", "state", "committed"] {
            let path = self.dir.join(name);
            if regular(&path)? {
                fs::remove_file(path)?;
            }
        }
        drop(guard);
        fs::remove_dir(self.dir)
    }
}

fn valid_service_state(state: [u8; 6]) -> bool {
    match state[0] {
        0 => state == [0; 6],
        1 => state[5] <= 1 && matches!(u32::from_le_bytes(state[1..5].try_into().unwrap()), 2..=4),
        // Only a running auto-start registration can acquire a new policy.
        2 => state == [2, 2, 0, 0, 0, 1],
        _ => false,
    }
}


// A recovery never retries the update. It either finishes an already committed
// transaction or restores the pinned previous installation, then returns an
// error asking the caller to invoke setup again deliberately.
pub(super) fn recover(root: &Path, dir: &Path, previous: &Path) -> io::Result<bool> {
    let transaction = root.join("RouteLeap.transaction");
    if !exists(&transaction)? {
        return Ok(false);
    }
    let guard = lock_dir(&transaction)?;
    #[cfg(not(routeleap_install_fixture))]
    crate::maintenance::validate_acl(&transaction)?;
    for entry in fs::read_dir(&transaction)? {
        let entry = entry?;
        let name = entry.file_name();
        if !matches!(
            name.to_str(),
            Some("state" | "candidate" | "committed" | "commit.pending")
        ) {
            return Err(invalid(
                "Bilinmeyen kurtarma dosyası korundu / Unknown recovery file preserved",
            ));
        }
        if name == "candidate" {
            let _candidate = lock_dir(&entry.path())?;
        } else {
            regular(&entry.path())?;
        }
        #[cfg(not(routeleap_install_fixture))]
        crate::maintenance::validate_acl(&entry.path())?;
    }
    let candidate = transaction.join("candidate");
    let state_path = transaction.join("state");
    let commit = transaction.join("committed");
    let committed = regular(&commit)?;
    if committed
        && (fs::metadata(&commit)?.len() != b"RouteLeap upgrade committed\n".len() as u64
            || fs::read(&commit)? != b"RouteLeap upgrade committed\n")
    {
        return Err(invalid("Kurtarma kaydı geçersiz / Invalid recovery record"));
    }
    let has_previous = exists(previous)?;
    let has_candidate = exists(&candidate)?;
    let installed = exists(dir)?;
    if !regular(&state_path)? {
        if has_previous || has_candidate || !installed {
            return Err(invalid("Kurtarma kaydı eksik / Missing recovery record"));
        }
        Inventory::verified(dir)?;
        // A committed transaction removes its state only after the verified
        // backup is gone. This also resumes a crash during journal cleanup.
        if committed {
            fs::remove_file(&commit)?;
        }
        drop(guard);
        fs::remove_dir(transaction)?;
        return Ok(true);
    }
    if fs::metadata(&state_path)?.len() != 38 {
        // State is persisted before the first rename or SCM control. A torn
        // initial write is disposable only if neither of those could have begun.
        if !has_previous && !has_candidate && !committed && installed {
            Inventory::verified(dir)?;
            fs::remove_file(&state_path)?;
            drop(guard);
            fs::remove_dir(transaction)?;
            return Ok(true);
        }
        return Err(invalid("Kurtarma durumu geçersiz / Invalid recovery state"));
    }
    let record = fs::read(&state_path)?;
    let state: [u8; 6] = record[..6].try_into().unwrap();
    let expected: [u8; 32] = record[6..].try_into().unwrap();
    if !valid_service_state(state) {
        return Err(invalid("Kurtarma durumu geçersiz / Invalid recovery state"));
    }
    if has_candidate {
        if has_previous || committed {
            inspect(&candidate)?;
        } else {
            // Disposal may have stopped after restoring the exact prior set.
            // The installed ID is checked below before any recovery action.
            Inventory::verified(&candidate)?;
        }
    }
    if has_previous {
        if committed {
            Inventory::verify_disposal(previous, expected)?;
        } else if prior_identity(previous)? != expected {
            return Err(invalid(
                "Önceki kurulum değişti / Previous installation changed",
            ));
        }
    }
    if installed && (has_previous || committed) {
        inspect(dir)?;
    }
    if committed {
        if !installed || has_candidate {
            return Err(invalid(
                "Tamamlanmış kurulum doğrulanamadı / Committed installation cannot be verified",
            ));
        }
        if has_previous {
            wait_idle(previous)?;
            cleanup(previous)?;
        }
    } else {
        if !has_previous && (!installed || prior_identity(dir)? != expected) {
            return Err(invalid(
                "Önceki kurulum eksik / Previous installation missing",
            ));
        }
        if has_previous && installed && has_candidate {
            return Err(invalid(
                "Kurtarma konumu belirsiz / Ambiguous recovery state",
            ));
        }
        #[cfg(not(routeleap_install_fixture))]
        let mut service = super::scm::Registration::open(dir)?;
        #[cfg(not(routeleap_install_fixture))]
        service.recover(dir, state)?;
        if has_previous {
            if installed {
                wait_idle(dir)?;
                fs::rename(dir, &candidate)?;
            }
            fs::rename(previous, dir)?;
        }
        if prior_identity(dir)? != expected {
            return Err(invalid("Önceki kurulum değişti / Previous installation changed"));
        }
        #[cfg(not(routeleap_install_fixture))]
        service.restore(true, true)?;
    }
    drop(guard);
    Journal {
        stage: candidate,
        dir: transaction,
        previous: expected,
    }
    .remove()?;
    Ok(true)
}
