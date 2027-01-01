// SPDX-License-Identifier: AGPL-3.0-only
//! Protected, fixed-name upgrade transaction. Never infer ownership from names.
use super::{
    Inventory, cache::Images, cleanup, delete_verified, exists, hash, inspect, invalid, lock_dir,
    move_new, regular, remove_last, reserve_removal, wait_idle, write_new,
};
use std::io::Write;
use std::{
    fs, io,
    path::{Path, PathBuf},
};

// One protected record; the atomic name change is the phase transition.
// It contains neither an executable path nor a command from user storage.
const LENGTH: usize = 267;
const PHASES: [&str; 8] = [
    "preparing",
    "prepared",
    "paused",
    "activating",
    "publishing",
    "committed",
    "restoring",
    "restored",
];
const START: &[u8] = b"RouteLeap:transaction:2\n";
const LEGACY_COMMIT: &[u8] = b"RouteLeap upgrade committed\n";

// Establish ownership before even drafting the shortcut. Without this or a
// full record an empty directory is indistinguishable from an unrelated one.
pub(super) fn start(dir: &Path) -> io::Result<()> {
    super::create_stage(dir)?;
    #[cfg(routeleap_install_fixture)]
    super::fixture_failure(29)?;
    if let Err(error) = write_new(&dir.join("starting"), |out| out.write_all(START)) {
        // Only this invocation knows it just created the empty directory.
        fs::remove_dir(dir)?;
        return Err(error);
    }
    #[cfg(routeleap_install_fixture)]
    super::fixture_failure(30)?;
    Ok(())
}

pub(super) struct Journal {
    pub dir: PathBuf,
    phase: &'static str,
    service: [u8; 6],
    previous: [u8; 32],
    next: [u8; 32],
    link: [u8; 32],
    images: Images,
}

fn changed() -> io::Error {
    invalid("Kurtarma kaydı veya kurulum değişti / Recovery record or installation changed")
}

pub(super) fn prior_identity(dir: &Path) -> io::Result<[u8; 32]> {
    Ok(Inventory::verified(dir)?.identity)
}

impl Journal {
    pub fn begin(
        dir: PathBuf,
        old: Option<Inventory>,
        service: [u8; 6],
        next: [u8; 32],
        link: Option<[u8; 32]>,
        images: Images,
    ) -> io::Result<Self> {
        let previous = old.map_or([0; 32], |m| m.identity);
        let link = link.unwrap_or_default();
        let journal = Self {
            dir,
            phase: "preparing",
            service,
            previous,
            next,
            link,
            images,
        };
        let record = journal.record()?;
        write_new(&journal.dir.join("preparing"), |out| out.write_all(&record))?;
        delete_verified(&journal.dir.join("starting"), &hash(START)?)?;
        Ok(journal)
    }

    fn record(&self) -> io::Result<[u8; LENGTH]> {
        let flags = u8::from(self.images.had_old)
            | (u8::from(self.images.create_image) << 1)
            | (u8::from(self.images.create_dir) << 2);
        let mut record = [0; LENGTH];
        record[..4].copy_from_slice(b"RLJ2");
        record[4..10].copy_from_slice(&self.service);
        record[10] = flags;
        record[11..43].copy_from_slice(&self.previous);
        record[43..75].copy_from_slice(&self.next);
        record[75..107].copy_from_slice(&self.link);
        record[107..171].copy_from_slice(&self.images.old);
        record[171..235].copy_from_slice(&self.images.next);
        let sum = hash(&record[..235])?;
        record[235..].copy_from_slice(&sum);
        Ok(record)
    }

    fn read(dir: PathBuf, phase: &'static str) -> io::Result<Self> {
        let path = dir.join(phase);
        if fs::metadata(&path)?.len() != LENGTH as u64 {
            return Err(changed());
        }
        let record: [u8; LENGTH] = fs::read(path)?.try_into().map_err(|_| changed())?;
        let service = record[4..10].try_into().unwrap();
        let flags = record[10];
        let previous = record[11..43].try_into().unwrap();
        let next = record[43..75].try_into().unwrap();
        let link = record[75..107].try_into().unwrap();
        let images = Images {
            old: record[107..171].try_into().unwrap(),
            next: record[171..235].try_into().unwrap(),
            had_old: flags & 1 != 0,
            create_image: flags & 2 != 0,
            create_dir: flags & 4 != 0,
        };
        if &record[..4] != b"RLJ2"
            || hash(&record[..235])? != record[235..]
            || flags > 7
            || !valid_service_state(service)
            || (previous == [0; 32] && service != [0; 6])
            || (matches!(phase, "paused" | "restoring") && service[0] == 0)
            || next == [0; 32]
            || images.next == [0; 64]
            || (images.had_old && images.old == [0; 64])
            || (images.create_dir && (!images.create_image || images.had_old))
        {
            return Err(changed());
        }
        Ok(Self {
            dir,
            phase,
            service,
            previous,
            next,
            link,
            images,
        })
    }

    pub fn advance(&mut self, phase: &'static str) -> io::Result<()> {
        move_new(&self.dir.join(self.phase), &self.dir.join(phase))?;
        self.phase = phase;
        Ok(())
    }

    pub fn verify_next(&self, dir: &Path) -> io::Result<()> {
        let inventory = Inventory::verified(dir)?;
        if !inventory.complete()
            || inventory.identity != self.next
            || (self.link != [0; 32] && inventory.link != self.link)
            || hash(inventory.version.as_bytes())? != self.images.next[32..]
        {
            return Err(changed());
        }
        Ok(())
    }

    fn remove(self) -> io::Result<()> {
        remove_last(
            &reserve_removal(&self.dir)?,
            &self.dir.join(self.phase),
            &self.record()?,
        )
    }

    pub fn finish(self, dir: &Path, previous: &Path, explicit: bool) -> io::Result<()> {
        if self.phase != "committed" || exists(&self.dir.join("candidate"))? {
            return Err(changed());
        }
        self.verify_next(dir)?;
        #[cfg(not(routeleap_install_fixture))]
        if !super::scm::Registration::probe(dir)? {
            return Err(changed());
        }
        let saved = exists(previous)?;
        if saved {
            if self.previous == [0; 32] {
                return Err(changed());
            }
            verify_remainder(previous, self.previous)?;
        }
        self.images.require_publication(explicit)?;
        if saved {
            wait_idle(previous)?;
            cleanup(previous)?;
        }
        #[cfg(routeleap_install_fixture)]
        super::fixture_failure(19)?;
        self.images.finish(true)?;
        #[cfg(routeleap_install_fixture)]
        super::fixture_failure(25)?;
        self.remove()
    }

    fn rollback(mut self, dir: &Path, previous: &Path) -> io::Result<()> {
        let stage = self.dir.join("candidate");
        let draft = self.dir.join("menu.tmp");
        let tmp = self.dir.join("cache.tmp");
        let saved = exists(previous)?;
        let installed = exists(dir)?;
        let staged = exists(&stage)?;
        let fresh = self.previous == [0; 32];
        let promoted = installed && (saved || fresh);
        let active = matches!(
            self.phase,
            "prepared" | "paused" | "activating" | "publishing"
        );
        let restoring = self.phase == "restoring";
        if (saved && fresh)
            || (!active && (saved || promoted))
            || (promoted && staged)
            || ((active || restoring) && !promoted && !staged)
        {
            return Err(changed());
        }
        if !fresh && prior_identity(if saved { previous } else { dir })? != self.previous {
            return Err(changed());
        }
        if promoted {
            self.verify_next(dir)?;
        }
        if staged {
            if active || restoring {
                self.verify_next(&stage)?;
            } else {
                verify_remainder(&stage, self.next)?;
            }
        }
        if regular(&draft)?
            && (self.phase != "preparing"
                || self.link == [0; 32]
                || super::link_status(&draft, Some(&self.link))? != super::Shortcut::Owned)
        {
            return Err(changed());
        }
        if regular(&tmp)? {
            if self.phase != "preparing" || !self.images.create_image {
                return Err(changed());
            }
            crate::maintenance::verified(&tmp, self.images.next[..32].try_into().unwrap())?;
            fs::remove_file(&tmp)?;
        }
        if active {
            #[cfg(not(routeleap_install_fixture))]
            let mut service = super::scm::Registration::open(dir)?;
            #[cfg(not(routeleap_install_fixture))]
            let restore = !matches!(self.phase, "prepared" | "paused")
                || saved
                || promoted
                || service.paused_before_swap(self.service, self.phase)?;
            #[cfg(not(routeleap_install_fixture))]
            if restore {
                if self.phase == "prepared" && self.service[0] == 0 && service.exists() {
                    return Err(changed());
                }
                service.recover(dir, self.service)?;
            }
            if promoted {
                wait_idle(dir)?;
                move_new(dir, &stage)?;
                #[cfg(routeleap_install_fixture)]
                super::fixture_failure(26)?;
            }
            if saved {
                move_new(previous, dir)?;
            }
            if !fresh && prior_identity(dir)? != self.previous {
                return Err(changed());
            }
            #[cfg(routeleap_install_fixture)]
            let restore = self.phase != "prepared" || saved || promoted;
            if restore {
                // From here on the authenticated previous files are back. A
                // restored start type alone does not mean StartService ran.
                if self.service[0] != 0 {
                    self.advance("restoring")?;
                    #[cfg(routeleap_install_fixture)]
                    super::fixture_failure(28)?;
                }
                #[cfg(not(routeleap_install_fixture))]
                service.restore(true, !fresh)?;
            }
            // A retry after this point must not stop the restored service.
            self.advance("restored")?;
            #[cfg(routeleap_install_fixture)]
            super::fixture_failure(27)?;
        } else if restoring {
            #[cfg(not(routeleap_install_fixture))]
            super::scm::Registration::open(dir)?.resume_restore(self.service)?;
            self.advance("restored")?;
        }
        if regular(&draft)? {
            super::delete_verified(&draft, &self.link)?;
        } else if self.link != [0; 32] {
            super::remove_menu(Some(&self.link), &mut super::Counts::default())?;
        }
        if exists(&stage)? {
            cleanup(&stage)?;
        }
        let missing = self.images.finish(false)?;
        self.remove()?;
        if missing {
            return Err(super::RecoveryIssue::MissingMaintenance.error());
        }
        Ok(())
    }
}

// A crash can occur between deleting the last receipt and disposing of its
// empty directory. Only an authenticated transaction may finish that deletion.
fn verify_remainder(dir: &Path, expected: [u8; 32]) -> io::Result<Option<&'static str>> {
    let _guard = lock_dir(dir)?;
    #[cfg(not(routeleap_install_fixture))]
    crate::maintenance::validate_acl(dir)?;
    if fs::read_dir(dir)?.next().is_some() {
        return Ok(Inventory::verify_disposal(dir, expected)?.maintenance_version());
    }
    Ok(None)
}

fn legacy_committed(dir: &Path, predecessor: Option<&str>, explicit: bool) -> io::Result<()> {
    let installed = Inventory::verified(dir)?;
    if !installed.complete() {
        return Err(changed());
    }
    // Nine-member installations predate the protected maintenance cache.
    if installed.present == super::FILES.len() {
        super::cache::legacy_committed(
            installed.version,
            !installed.current,
            predecessor,
            explicit,
        )?;
    }
    Ok(())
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
pub(super) fn recover(
    root: &Path,
    dir: &Path,
    previous: &Path,
    explicit: bool,
) -> io::Result<bool> {
    let transaction = root.join("RouteLeap.transaction");
    if !exists(&transaction)? {
        return Ok(false);
    }
    let guard = lock_dir(&transaction)?;
    #[cfg(not(routeleap_install_fixture))]
    crate::maintenance::validate_acl(&transaction)?;
    let mut phase = None;
    let mut legacy = false;
    let mut starting = false;
    let mut partial = false;
    for entry in fs::read_dir(&transaction)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == "candidate" {
            let _candidate = lock_dir(&entry.path())?;
        } else {
            if !regular(&entry.path())? {
                return Err(changed());
            }
            match name.to_str().ok_or_else(changed)? {
                "starting" => {
                    if entry.metadata()?.len() != START.len() as u64
                        || fs::read(entry.path())? != START
                    {
                        return Err(changed());
                    }
                    starting = true;
                }
                "state" | "commit.pending" => legacy = true,
                "committed" if entry.metadata()?.len() != LENGTH as u64 => legacy = true,
                "menu.tmp" | "cache.tmp" => partial = true,
                name => {
                    let next = PHASES
                        .into_iter()
                        .find(|p| *p == name)
                        .ok_or_else(changed)?;
                    if phase.replace(next).is_some() {
                        return Err(changed());
                    }
                }
            }
        }
        #[cfg(not(routeleap_install_fixture))]
        crate::maintenance::validate_acl(&entry.path())?;
    }
    if starting
        && (legacy
            || exists(previous)?
            || exists(&transaction.join("candidate"))?
            || phase.is_some_and(|name| name != "preparing"))
    {
        return Err(changed());
    }
    if let Some(phase) = phase {
        if legacy || (partial && phase != "preparing") {
            return Err(changed());
        }
        let mut journal = Journal::read(transaction, phase)?;
        let decided = phase == "committed" || journal.images.published(phase == "publishing")?;
        if starting {
            delete_verified(&journal.dir.join("starting"), &hash(START)?)?;
        }
        drop(guard);
        if decided {
            if phase == "publishing" {
                journal.advance("committed")?;
            }
            journal.finish(dir, previous, explicit)?;
        } else {
            journal.rollback(dir, previous)?;
        }
        return Ok(true);
    }
    if partial {
        return Err(changed());
    }
    if starting {
        drop(guard);
        remove_last(
            &reserve_removal(&transaction)?,
            &transaction.join("starting"),
            START,
        )?;
        return Ok(true);
    }
    // Legacy journals contain only the previous bitmap and service policy.
    // They cannot authorize deletion of any maintenance image.
    let candidate = transaction.join("candidate");
    let state_path = transaction.join("state");
    let commit = transaction.join("committed");
    let pending = transaction.join("commit.pending");
    let committed = regular(&commit)?;
    let writing = regular(&pending)?;
    if committed && writing {
        return Err(changed());
    }
    if committed || writing {
        let marker = if committed { &commit } else { &pending };
        if fs::metadata(marker)?.len() != LEGACY_COMMIT.len() as u64
            || fs::read(marker)? != LEGACY_COMMIT
        {
            return Err(invalid("Kurtarma kaydı geçersiz / Invalid recovery record"));
        }
    }
    let has_previous = exists(previous)?;
    let has_candidate = exists(&candidate)?;
    let installed = exists(dir)?;
    if !regular(&state_path)? {
        if !legacy && !has_candidate && !has_previous {
            return Err(super::RecoveryIssue::EmptyTransaction.error());
        }
        if has_previous || has_candidate || !installed || !committed {
            return Err(invalid("Kurtarma kaydı eksik / Missing recovery record"));
        }
        // A legacy commit removes its state only after the backup is gone.
        legacy_committed(dir, None, explicit)?;
        drop(guard);
        remove_last(&reserve_removal(&transaction)?, &commit, LEGACY_COMMIT)?;
        return Ok(true);
    }
    if fs::metadata(&state_path)?.len() != 38 {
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
    let predecessor = if has_previous && committed {
        verify_remainder(previous, expected)?
    } else {
        if has_previous && prior_identity(previous)? != expected {
            return Err(invalid(
                "Önceki kurulum değişti / Previous installation changed",
            ));
        }
        None
    };
    if installed && has_previous && !committed {
        inspect(dir)?;
    }
    if committed {
        if !installed || has_candidate {
            return Err(invalid(
                "Tamamlanmış kurulum doğrulanamadı / Committed installation cannot be verified",
            ));
        }
        legacy_committed(dir, predecessor, explicit)?;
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
        // A legacy state without a moved backup proves only a snapshot.
        // It cannot distinguish an operator stop from a setup pause.
        if has_previous {
            #[cfg(not(routeleap_install_fixture))]
            let mut service = super::scm::Registration::open(dir)?;
            #[cfg(not(routeleap_install_fixture))]
            service.recover(dir, state)?;
            if installed {
                wait_idle(dir)?;
                fs::rename(dir, &candidate)?;
            }
            fs::rename(previous, dir)?;
            if prior_identity(dir)? != expected {
                return Err(invalid(
                    "Önceki kurulum değişti / Previous installation changed",
                ));
            }
            #[cfg(not(routeleap_install_fixture))]
            service.restore(true, true)?;
        }
    }
    drop(guard);
    if exists(&candidate)? {
        Inventory::verified(&candidate)?;
        cleanup(&candidate)?;
    }
    let removal = reserve_removal(&transaction)?;
    if writing {
        delete_verified(&pending, &hash(LEGACY_COMMIT)?)?;
    }
    if committed {
        delete_verified(&state_path, &hash(&record)?)?;
        remove_last(&removal, &commit, LEGACY_COMMIT)?;
    } else {
        remove_last(&removal, &state_path, &record)?;
    }
    Ok(true)
}
