// SPDX-License-Identifier: AGPL-3.0-only
//! Stage only embedded files under Program Files. Never copy credentials, follow
//! reparse points, or remove a directory whose contents we cannot account for.
#[path = "shell.rs"]
mod shell;
#[path = "files/inventory.rs"]
mod inventory;
#[path = "files/journal.rs"]
mod journal;
#[path = "files/probe.rs"]
mod probe;
use probe::Inventory;
#[cfg(not(routeleap_install_fixture))]
pub(super) use scm::{close_panel, create_stage};
#[cfg(routeleap_install_fixture)]
pub(super) use std::fs::create_dir as create_stage;
use super::{Step, cache};
#[cfg(not(routeleap_install_fixture))]
#[path = "scm.rs"]
mod scm;
use crate::paths::{folder, invalid, lock_dir, lock_tree};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_ACCESS_DENIED, ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION, ERROR_USER_MAPPED_FILE,
    },
    Security::Cryptography::{BCRYPT_SHA256_ALG_HANDLE, BCryptHash},
    Storage::FileSystem::{FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT},
    UI::Shell::{FOLDERID_CommonPrograms, FOLDERID_ProgramFiles},
};

macro_rules! payload {
    ($name:literal) => {
        (
            $name,
            include_bytes!(concat!(env!("ROUTELEAP_BUNDLE"), "/", $name)).as_slice(),
            include_bytes!(concat!(env!("ROUTELEAP_BUNDLE"), "/", $name, ".sha256")),
        )
    };
}
type Member = (&'static str, &'static [u8], &'static [u8; 32]);
const FILES: &[Member] = &[
    payload!("RouteLeap.exe"),
    payload!("RouteLeapService.exe"),
    payload!("WinDivert.dll"),
    payload!("WinDivert64.sys"),
    payload!("WinDivert-LICENSE.txt"),
    payload!("WinDivert-README.txt"),
    payload!("WinDivert-2.2.2-Source.zip"),
    payload!("RouteLeap-LICENSE.txt"),
    payload!("ThirdPartyNotices.txt"),
    payload!("Uninstall.exe"),
];
const MARKER: &str = "RouteLeap.install";
const OWNER: &[u8] = b"RouteLeap:desktop:2\n";
const LEGACY_OWNER: &[u8] = b"RouteLeap:desktop:1\n";
const LINK: &str = "RouteLeap.lnk";
const BACKUPS: [&str; 3] = ["RouteLeap.pre-desktop", "RouteLeap.pre-manifest", "RouteLeap.pre-beta2"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum State {
    Absent, Trusted, Partial, ServiceMissing, ServiceConflict, Modified, Untrusted, Interrupted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Shortcut { Missing, Owned, Changed }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Probe {
    pub state: State,
    pub service: bool,
    pub shortcut: Shortcut,
    pub present: usize,
    pub expected: usize,
    pub backups: usize,
    pub current: bool,
    pub version: Option<&'static str>,
}

pub(super) fn probe() -> io::Result<Probe> {
    probe::read()
}

pub(super) fn panel_known(digest: &[u8; 32]) -> bool {
    digest == FILES[0].2 || inventory::previous_panel(digest)
}

/// Count completed operations, not the size of the proposed removal plan.
/// Backups and retained data directories count as single top-level entries.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct Counts {
    pub files: usize,
    pub services: usize,
    pub backups: usize,
    pub retained_backups: usize,
    pub shortcuts: usize,
    pub retained_shortcuts: usize,
    pub desktop_unverified: bool,
    pub profiles: usize,
    pub retained_profiles: usize,
    pub data: usize,
    pub retained_data: usize,
    pub foreign: usize,
    pub network: Network,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) enum Network {
    #[default]
    NotChecked,
    Checking,
    Clear,
    DriverUnknown,
}

#[cfg(not(routeleap_install_fixture))]
fn verify_network(dir: &Path, counts: &mut Counts) -> io::Result<()> {
    counts.network = Network::Checking;
    counts.network = if routeleap::automatic::verify_removal(dir)? {
        Network::Clear
    } else {
        Network::DriverUnknown
    };
    Ok(())
}

use std::sync::atomic::{AtomicBool, Ordering};
static COMPLETED_RECOVERY: AtomicBool = AtomicBool::new(false);
static INSTALLATION_COMMITTED: AtomicBool = AtomicBool::new(false);

pub(super) fn installation_committed() -> bool {
    INSTALLATION_COMMITTED.load(Ordering::Acquire)
}

static INACTIVE_REPAIR: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RecoveryIssue {
    OfflineSetup,
    MatchingSetup,
    RegistrationConflict,
    EmptyTransaction,
    MissingMaintenance,
}

impl RecoveryIssue {
    pub fn error(self) -> io::Error {
        let kind = match self {
            Self::EmptyTransaction => io::ErrorKind::AlreadyExists,
            Self::RegistrationConflict => io::ErrorKind::InvalidData,
            Self::OfflineSetup | Self::MatchingSetup | Self::MissingMaintenance => {
                io::ErrorKind::NotFound
            }
        };
        io::Error::new(kind, self)
    }

    pub fn from_error(error: &io::Error) -> Option<Self> {
        error.get_ref()?.downcast_ref::<Self>().copied()
    }
}

impl std::fmt::Display for RecoveryIssue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::OfflineSetup => {
                "Original RouteLeap-0.4.2-Setup.exe required for explicit recovery"
            }
            Self::MatchingSetup => {
                "Recover with the exact offline installer that committed the transaction"
            }
            Self::RegistrationConflict => {
                "The Windows maintenance registration conflicts with the transaction"
            }
            Self::EmptyTransaction => "Empty transaction directory has no ownership record",
            Self::MissingMaintenance => "Rollback complete; offline maintenance repair required",
        })
    }
}
impl std::error::Error for RecoveryIssue {}

pub(super) fn recovery_completed() -> bool {
    COMPLETED_RECOVERY.load(Ordering::Acquire)
}

pub(super) fn inactive_repair() -> bool {
    INACTIVE_REPAIR.load(Ordering::Acquire)
}

#[cfg(routeleap_install_fixture)]
pub(super) static FIXTURE_SERVICE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

#[cfg(not(routeleap_install_fixture))]
static RECOVERED: std::sync::Mutex<Option<&'static str>> = std::sync::Mutex::new(None);

#[cfg(not(routeleap_install_fixture))]
fn record_recovered(dir: &Path) -> io::Result<()> {
    let record = Inventory::verified(dir)?;
    if record.complete() {
        *RECOVERED.lock().unwrap() = Some(record.version);
    }
    Ok(())
}

#[cfg(not(routeleap_install_fixture))]
pub(super) fn recovered_version() -> Option<&'static str> {
    *RECOVERED.lock().unwrap()
}

pub(super) fn hash(bytes: &[u8]) -> io::Result<[u8; 32]> {
    let mut out = [0; 32];
    if unsafe {
        BCryptHash(
            BCRYPT_SHA256_ALG_HANDLE,
            std::ptr::null(),
            0,
            bytes.as_ptr(),
            bytes.len() as u32,
            out.as_mut_ptr(),
            32,
        )
    } != 0
    {
        return Err(invalid("SHA-256 doğrulanamadı"));
    }
    Ok(out)
}

// try_exists follows a reparse point, including a dangling one.
fn exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn backup_exists(path: &Path) -> bool {
    // An inaccessible backup is never permission to replace or erase it.
    exists(path).unwrap_or(true)
}

fn regular(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
        Ok(m) if m.is_file() && m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 => Ok(true),
        _ => Err(invalid("Beklenmeyen dosya veya bağlantı")),
    }
}
// A stopped service may still have a guardian unloading WinDivert. Probe for
// write access without truncating: an image section can survive its last file
// handle and still veto deletion. Never stop or delete the driver service.
fn wait_idle(dir: &Path) -> io::Result<()> {
    let _guard = lock_dir(dir)?;
    let deadline = Instant::now() + Duration::from_secs(30);
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if !regular(&path)? {
            return Err(invalid("Kurulum içeriği değişti"));
        }
        loop {
            match OpenOptions::new()
                .write(true)
                .share_mode(0)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&path)
            {
                Ok(_) => break,
                Err(e) if Instant::now() < deadline && matches!(
                    e.raw_os_error().map(|code| code as u32),
                    Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION
                        | ERROR_USER_MAPPED_FILE | ERROR_ACCESS_DENIED)
                ) => std::thread::sleep(Duration::from_millis(100)),
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}

fn create(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut out = File::create_new(path)?;
    out.write_all(data)?;
    out.sync_all()
}
// A killed writer must not leave an unauthenticatable partial payload. Arm
// deletion on the exclusive handle, then cancel it only after FlushFileBuffers.
pub(super) fn write_new(
    path: &Path,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_GENERIC_WRITE};
    let mut out = OpenOptions::new()
        .write(true)
        .access_mode(FILE_GENERIC_WRITE | DELETE)
        .create_new(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    dispose(&out)?;
    write(&mut out)?;
    out.sync_all()?;
    disposition(&out, false)
}

pub(super) fn move_new(from: &Path, to: &Path) -> io::Result<()> {
    use crate::paths::wide;
    use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_WRITE_THROUGH, MoveFileExW};
    let from = wide(from.as_os_str());
    let to = wide(to.as_os_str());
    if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), MOVEFILE_WRITE_THROUGH) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn draft_link(target: &Path, link: &Path) -> io::Result<(File, [u8; 32])> {
    use std::io::Seek;
    use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_GENERIC_READ, FILE_GENERIC_WRITE};
    let mut f = OpenOptions::new()
        .write(true)
        .access_mode(FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE)
        .create_new(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(link)?;
    dispose(&f)?;
    shell::save_link(target, &mut f)?;
    f.rewind()?;
    let mut bytes = Vec::new();
    f.read_to_end(&mut bytes)?;
    Ok((f, hash(&bytes)?))
}

fn create_link(target: &Path, link: &Path) -> io::Result<[u8; 32]> {
    let (file, digest) = draft_link(target, link)?;
    disposition(&file, false)?;
    Ok(digest)
}

// Common Programs need not be on the Program Files volume. Never replace a
// file that appeared after the probe. While the draft exists, rollback owns
// only the draft; retire it before disarming deletion on the new shortcut.
fn publish_link(draft: &Path, link: &Path, digest: &[u8; 32]) -> io::Result<()> {
    let mut source = crate::maintenance::pin(draft)?;
    let len = source.metadata()?.len();
    if len > 65536 {
        return Err(invalid("Invalid shortcut size"));
    }
    let mut bytes = Vec::with_capacity(len as usize);
    source.read_to_end(&mut bytes)?;
    if &hash(&bytes)? != digest {
        return Err(invalid("Shortcut draft changed"));
    }
    drop(source);
    write_new(link, |out| {
        out.write_all(&bytes)?;
        #[cfg(routeleap_install_fixture)]
        fixture_failure(32)?;
        delete_verified(draft, digest)?;
        #[cfg(routeleap_install_fixture)]
        fixture_failure(33)?;
        Ok(())
    })?;
    if link_status(link, Some(digest))? != Shortcut::Owned {
        return Err(invalid("Başlat kısayolu değişti / Start shortcut changed"));
    }
    Ok(())
}

fn dispose(file: &File) -> io::Result<()> {
    disposition(file, true)
}

fn disposition(file: &File, delete: bool) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_DISPOSITION_INFO, FileDispositionInfo, SetFileInformationByHandle,
    };
    let disposition = FILE_DISPOSITION_INFO {
        DeleteFile: delete.into(),
    };
    if unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            (&raw const disposition).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
// A path can be renamed between a digest check and remove_file.
// Verify again on a non-redirectable handle and dispose of that file only.
fn delete_verified(path: &Path, digest: &[u8; 32]) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_GENERIC_READ};
    // Even a reader sharing DELETE can keep a disposed receipt pending
    // until after the directory cleanup, preventing its reinstatement.
    let mut file = OpenOptions::new()
        .access_mode(FILE_GENERIC_READ | DELETE)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || meta.len() > 65536 {
        return Err(invalid("Dosya değişti / File changed"));
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.read_to_end(&mut bytes)?;
    if &hash(&bytes)? != digest {
        return Err(invalid("Dosya değişti / File changed"));
    }
    dispose(&file)
}

fn link_status(link: &Path, digest: Option<&[u8; 32]>) -> io::Result<Shortcut> {
    match regular(link) {
        Ok(false) => return Ok(Shortcut::Missing),
        Err(e) if e.kind() == io::ErrorKind::InvalidData => return Ok(Shortcut::Changed),
        result => { result?; }
    }
    if let Some(digest) = digest
        && fs::metadata(link)?.len() <= 65536
        && &hash(&fs::read(link)?)? == digest
    {
        return Ok(Shortcut::Owned);
    }
    Ok(Shortcut::Changed)
}

fn menu_status(digest: Option<&[u8; 32]>) -> Shortcut {
    let read = || {
        let menu = folder(&FOLDERID_CommonPrograms)?;
        let _locks = lock_tree(&menu)?;
        link_status(&menu.join(LINK), digest)
    };
    read().unwrap_or(Shortcut::Changed)
}

fn inspect(dir: &Path) -> io::Result<()> {
    if !Inventory::verified(dir)?.complete() {
        return Err(invalid("Kurulum dosyaları eksik / Incomplete installation"));
    }
    Ok(())
}

fn reserve_removal(dir: &Path) -> io::Result<File> {
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    // Reserve deletion before touching the receipt or any member. A handle
    // denying directory deletion need not block deletion of its children.
    let guard = OpenOptions::new()
        .access_mode(DELETE | FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(dir)?;
    let meta = guard.metadata()?;
    if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(invalid("Unsafe installation directory"));
    }
    Ok(guard)
}

fn remove_last(guard: &File, marker: &Path, receipt: &[u8]) -> io::Result<()> {
    delete_verified(marker, &hash(receipt)?)?;
    #[cfg(routeleap_install_fixture)]
    if take_failure(35) {
        create(&marker.with_file_name("late-child"), b"unrelated")?;
    }
    // A late failure (for example, a new unknown child) must not turn the
    // verified remainder into an unowned directory. Never replace a new file.
    if let Err(error) = dispose(guard) {
        write_new(marker, |out| out.write_all(receipt))?;
        return Err(error);
    }
    Ok(())
}

// Caller verified the installation or created this private stage. Delete only
// known names, with the ownership record last, so an interrupted removal can
// re-authenticate every remaining file the next time it runs.
fn cleanup_counted(dir: &Path, files: &mut usize) -> io::Result<()> {
    let guard = reserve_removal(dir)?;
    for &(name, _, _) in FILES {
        let path = dir.join(name);
        if regular(&path)? {
            fs::remove_file(path)?;
            *files += 1;
            #[cfg(routeleap_install_fixture)]
            fixture_failure(9)?;
        }
    }
    let marker = dir.join(MARKER);
    if !regular(&marker)? { return dispose(&guard); }
    remove_last(&guard, &marker, &fs::read(&marker)?)
}

fn cleanup(dir: &Path) -> io::Result<()> {
    cleanup_counted(dir, &mut 0)
}

#[derive(Clone, Copy, Default)]
pub(super) struct Progress {
    pub step: Step,
    // Present only when recovery itself failed.
    pub original: Option<(Step, io::ErrorKind, Option<i32>)>,
}

impl Progress {
    fn start_service(&mut self, start: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        self.step = Step::Start;
        start()
    }
}

struct Locations {
    dir: PathBuf,
    previous: PathBuf,
    _locks: Vec<File>,
    _exclusive: File,
}
impl Locations {
    fn acquire(explicit_recovery: bool) -> io::Result<Self> {
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_DELETE_ON_CLOSE;
        let root = folder(&FOLDERID_ProgramFiles)?;
        let locks = lock_tree(&root)?;
        let exclusive = OpenOptions::new()
            .write(true)
            .create_new(true)
            .share_mode(0)
            .custom_flags(FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(root.join("RouteLeap.setup.lock"))?;
        COMPLETED_RECOVERY.store(false, Ordering::Release);
        INSTALLATION_COMMITTED.store(false, Ordering::Release);
        INACTIVE_REPAIR.store(false, Ordering::Release);
        #[cfg(not(routeleap_install_fixture))]
        { *RECOVERED.lock().unwrap() = None; }
        let dir = root.join("RouteLeap");
        let previous = root.join("RouteLeap.rollback");
        let mut recovered = match journal::recover(&root, &dir, &previous, explicit_recovery) {
            Err(error)
                if RecoveryIssue::from_error(&error) == Some(RecoveryIssue::MissingMaintenance) =>
            {
                COMPLETED_RECOVERY.store(true, Ordering::Release);
                return Err(error);
            }
            result => result?,
        };
        if !recovered && backup_exists(&previous) && Inventory::verified(&previous).is_ok() {
            if exists(&dir)? {
                return Err(invalid("Önceki kurulum korundu; kurtarma gerekli / Previous installation preserved; recovery required"));
            }
            #[cfg(not(routeleap_install_fixture))]
            scm::Registration::probe(&dir)?;
            fs::rename(&previous, &dir)?;
            recovered = true;
        }
        if recovered {
            #[cfg(not(routeleap_install_fixture))]
            if exists(&dir)? {
                record_recovered(&dir)?;
            }
            COMPLETED_RECOVERY.store(true, Ordering::Release);
            return Err(io::Error::other("Yarım işlem kurtarıldı; istenen işlemi yeniden seçin / Recovered interrupted transaction; select the requested action again"));
        }
        Ok(Self {
            dir,
            previous,
            _locks: locks,
            _exclusive: exclusive,
        })
    }

    fn replace(&self, old: Option<Inventory>, link: &Path, shortcut: Shortcut, report: &mut Progress) -> io::Result<()> {
        report.step = Step::ServiceCheck;
        #[cfg(not(routeleap_install_fixture))]
        let mut service = scm::Registration::open(&self.dir)?;
        #[cfg(not(routeleap_install_fixture))]
        if old.is_none() && service.exists() {
            return Err(invalid("Hizmet sahipliği doğrulanamadı / Unverified service ownership"));
        }
        #[cfg(not(routeleap_install_fixture))]
        let state = service.snapshot(old.is_some_and(|m| !m.complete()))?;
        #[cfg(routeleap_install_fixture)]
        let state = if old.is_some() && FIXTURE_SERVICE.load(Ordering::SeqCst) == 0 {
            [1, 2, 0, 0, 0, 1]
        } else {
            [0; 6]
        };
        let inactive = state[0] != 0 && state[5] == 0;
        report.step = Step::Maintenance;
        let mut pending = cache::Pending::prepare()?;
        let transaction = self.dir.with_file_name("RouteLeap.transaction");
        report.step = Step::Transaction;
        journal::start(&transaction)?;
        let draft = transaction.join("menu.tmp");
        let new_link = shortcut == Shortcut::Missing;
        report.step = Step::Shortcut;
        let (file, digest) = if new_link {
            let (file, digest) = draft_link(&self.dir.join("RouteLeap.exe"), &draft)?;
            (Some(file), digest)
        } else {
            (None, old.unwrap().link)
        };
        let mut record = Vec::with_capacity(OWNER.len() + 32 + FILES.len() * 32);
        record.extend_from_slice(OWNER);
        record.extend_from_slice(&digest);
        for &(_, _, hash) in FILES {
            record.extend_from_slice(hash);
        }
        report.step = Step::Transaction;
        let mut journal = journal::Journal::begin(
            transaction,
            old,
            state,
            hash(&record)?,
            new_link.then_some(digest),
            pending.images,
        )?;
        if let Some(file) = file {
            disposition(&file, false)?;
        }
        #[cfg(routeleap_install_fixture)]
        fixture_failure(10)?;
        report.step = Step::Cache;
        pending.stage(&journal.dir)?;
        #[cfg(routeleap_install_fixture)]
        fixture_failure(11)?;
        report.step = Step::Payload;
        let stage = journal.dir.join("candidate");
        create_stage(&stage)?;
        write_new(&stage.join(MARKER), |out| out.write_all(&record))?;
        for &(name, data, digest) in FILES {
            if &hash(data)? != digest {
                return Err(invalid("Kurulum paketi bozuk"));
            }
            write_new(&stage.join(name), |out| {
                #[cfg(routeleap_install_fixture)]
                if name == "RouteLeapService.exe" {
                    fixture_failure(8)?;
                    fixture_failure(12)?;
                }
                out.write_all(data)
            })?;
        }
        journal.verify_next(&stage)?;
        if new_link {
            report.step = Step::Shortcut;
            publish_link(&draft, link, &digest)?;
        }
        #[cfg(routeleap_install_fixture)]
        fixture_failure(13)?;
        report.step = Step::Pause;
        #[cfg(not(routeleap_install_fixture))]
        let dns_before = old.map(|_| crate::local_dns::snapshot()).transpose()?;
        journal.advance("prepared")?;
        #[cfg(routeleap_install_fixture)]
        fixture_failure(23)?;
        #[cfg(not(routeleap_install_fixture))]
        let resume = service.pause_install(&self.dir, state, &mut journal)?;
        #[cfg(routeleap_install_fixture)]
        {
            if state[0] != 0 {
                journal.advance("paused")?;
            }
            fixture_failure(1)?;
        }
        if let Some(old) = old {
            wait_idle(&self.dir)?;
            move_new(&self.dir, &self.previous)?;
            if Inventory::verified(&self.previous)? != old {
                return Err(invalid(
                    "Önceki kurulum değişti / Previous installation changed",
                ));
            }
            #[cfg(routeleap_install_fixture)]
            fixture_failure(2)?;
        }
        #[cfg(routeleap_install_fixture)]
        fixture_failure(14)?;
        report.step = Step::PublishFiles;
        move_new(&stage, &self.dir)?;
        #[cfg(routeleap_install_fixture)]
        fixture_failure(24)?;
        journal.advance("activating")?;
        #[cfg(routeleap_install_fixture)]
        fixture_failure(3)?;
        report.step = Step::Service;
        #[cfg(not(routeleap_install_fixture))]
        if inactive {
            service.restore(true, true)?;
        } else {
            service.activate(report)?;
            if old.is_some() {
                report.step = Step::Panel;
                super::verify_first_launch(resume)?;
            }
        }
        #[cfg(routeleap_install_fixture)]
        report.start_service(|| fixture_failure(6))?;
        report.step = Step::Check;
        #[cfg(not(routeleap_install_fixture))]
        if let Some(before) = dns_before
            && before != crate::local_dns::snapshot()?
        {
            return Err(invalid(
                "DNS ayarları değişti; güncelleme geri alındı / DNS settings changed; update rolled back",
            ));
        }
        #[cfg(routeleap_install_fixture)]
        for phase in [4, 7, 15] {
            fixture_failure(phase)?;
        }
        journal.verify_next(&self.dir)?;
        journal.advance("publishing")?;
        #[cfg(routeleap_install_fixture)]
        fixture_failure(16)?;
        let changed = pending.images.old != pending.images.next;
        report.step = Step::Register;
        pending.publish()?;
        if changed {
            INSTALLATION_COMMITTED.store(true, Ordering::Release);
        }
        #[cfg(routeleap_install_fixture)]
        fixture_failure(17)?;
        report.step = Step::Finalize;
        journal.advance("committed")?;
        INSTALLATION_COMMITTED.store(true, Ordering::Release);
        INACTIVE_REPAIR.store(inactive, Ordering::Release);
        #[cfg(routeleap_install_fixture)]
        fixture_failure(5)?;
        #[cfg(not(routeleap_install_fixture))]
        if old.is_some() && !inactive {
            super::finish_first_launch(true)?;
        }
        #[cfg(routeleap_install_fixture)]
        fixture_failure(18)?;
        #[cfg(routeleap_install_fixture)]
        let _busy = if take_failure(20) {
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_READ, FILE_SHARE_WRITE,
            };
            Some(
                OpenOptions::new()
                    .read(true)
                    .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                    .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                    .open(&self.previous)?,
            )
        } else {
            None
        };
        journal.finish(&self.dir, &self.previous, false)
    }
}

#[cfg(routeleap_install_fixture)]
static FIXTURE_FAILURE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

#[cfg(routeleap_install_fixture)]
pub(super) fn fixture_interrupt(phase: u8) {
    fixture_set_failure(phase | 128);
}

#[cfg(routeleap_install_fixture)]
pub(super) fn fixture_set_failure(phase: u8) {
    FIXTURE_FAILURE.store(phase, std::sync::atomic::Ordering::SeqCst);
}

#[cfg(routeleap_install_fixture)]
fn take_failure(phase: u8) -> bool {
    FIXTURE_FAILURE
        .compare_exchange(phase, 0, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
}

#[cfg(routeleap_install_fixture)]
pub(super) fn fixture_failure(phase: u8) -> io::Result<()> {
    if take_failure(phase | 128) {
        std::process::exit(93);
    }
    // The non-crash variant of 26 fails startup and then the rollback rename.
    if phase == 6 && FIXTURE_FAILURE.load(Ordering::SeqCst) == 26 {
        return Err(io::Error::from_raw_os_error(1053));
    }
    if (phase == 16 && matches!(FIXTURE_FAILURE.load(Ordering::SeqCst) & 127, 26 | 27))
        || (phase == 2 && FIXTURE_FAILURE.load(Ordering::SeqCst) & 127 == 28)
    {
        // Force pre-decision rollback, then exit during one of its renames.
        return Err(io::ErrorKind::Interrupted.into());
    }
    if take_failure(phase) {
        return Err(match phase {
            6 => io::ErrorKind::TimedOut.into(),
            7 => io::ErrorKind::InvalidData.into(),
            8 => io::Error::from_raw_os_error(112), // ERROR_DISK_FULL
            _ => io::Error::other("injected transaction failure"),
        });
    }
    Ok(())
}

#[cfg(routeleap_install_fixture)]
pub(super) fn fixture_journal_state(dir: &Path) -> io::Result<[u8; 38]> {
    let mut state = [0; 38];
    state[6..].copy_from_slice(&journal::prior_identity(dir)?);
    Ok(state)
}

pub(super) fn recover_only() -> io::Result<()> {
    let _locations = Locations::acquire(true)?;
    // The journal disappeared between the read-only probe and the lock.
    // Never turn a recovery request into a new install or uninstall.
    Err(io::ErrorKind::Interrupted.into())
}

pub(super) fn install(report: &mut Progress) -> io::Result<()> {
    report.step = Step::Files;
    let p = Locations::acquire(false)?;
    if exists(&p.previous)? {
        return Err(invalid("Doğrulanamayan yedek korundu / Unverified backup preserved"));
    }
    let old = exists(&p.dir)?.then(|| Inventory::verified(&p.dir)).transpose()?;
    report.step = Step::Shortcut;
    let menu = folder(&FOLDERID_CommonPrograms)?;
    let _menu = lock_tree(&menu)?;
    let link = menu.join(LINK);
    let shortcut = link_status(&link, old.as_ref().map(|m| &m.link))?;
    if old.is_none() && shortcut == Shortcut::Changed {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    let result = p.replace(old, &link, shortcut, report);
    if let Err(error) = &result {
        let failed = report.step;
        report.original = Some((failed, error.kind(), error.raw_os_error()));
        report.step = Step::Rollback;
        // Never turn a cleanup error into a rollback. Even an ambiguous
        // publication failure is resolved from the receipt and journal.
        #[cfg(not(routeleap_install_fixture))]
        super::finish_first_launch(false)?;
        if !installation_committed() {
            let root = p.dir.parent().unwrap();
            if journal::recover(root, &p.dir, &p.previous, false)? {
                #[cfg(not(routeleap_install_fixture))]
                if exists(&p.dir)? {
                    record_recovered(&p.dir)?;
                }
            }
        }
        report.step = failed;
        report.original = None;
    }
    result
}

fn remove_menu(digest: Option<&[u8; 32]>, counts: &mut Counts) -> io::Result<()> {
    let menu = folder(&FOLDERID_CommonPrograms)?;
    let _locks = lock_tree(&menu)?;
    let link = menu.join(LINK);
    match link_status(&link, digest)? {
        Shortcut::Missing => (),
        Shortcut::Changed => counts.retained_shortcuts += 1,
        Shortcut::Owned => {
            if let Err(e) = delete_verified(&link, digest.unwrap()) {
                counts.retained_shortcuts += 1;
                return Err(e);
            }
            counts.shortcuts += 1;
        }
    }
    Ok(())
}

pub(super) fn remove(erase_backups: bool, counts: &mut Counts) -> io::Result<()> {
    let p = Locations::acquire(false)?;
    let installed = exists(&p.dir)?.then(|| Inventory::verified(&p.dir)).transpose()?;
    #[cfg(not(routeleap_install_fixture))]
    let mut service = scm::Registration::open(&p.dir)?;
    #[cfg(not(routeleap_install_fixture))]
    if installed.is_none() && service.exists() {
        return Err(invalid("Hizmet sahipliği doğrulanamadı / Unverified service ownership"));
    }
    if let Some(old) = installed {
        // Keep the active directory intact until SCM deletion is confirmed.
        // After that point a partial removal is retryable in place: there is
        // no orphan rollback directory that could be mistaken for an upgrade.
        let prepare = (|| {
            #[cfg(not(routeleap_install_fixture))]
            service.pause_removal(&p.dir)?;
            wait_idle(&p.dir)?;
            if Inventory::verified(&p.dir)? != old {
                return Err(invalid("Kurulum kaydı değişti / Installation changed"));
            }
            #[cfg(not(routeleap_install_fixture))]
            {
                verify_network(&p.dir, counts)?;
                if service.exists() {
                    service.delete()?;
                    counts.services += 1;
                }
            }
            Ok(())
        })();
        if let Err(error) = prepare {
            #[cfg(not(routeleap_install_fixture))]
            if Inventory::verified(&p.dir)? == old {
                service.restore(false, true)?;
            }
            return Err(error);
        }
    }
    #[cfg(not(routeleap_install_fixture))]
    if installed.is_none() {
        verify_network(&p.dir, counts)?;
    }
    let mut result = remove_menu(installed.as_ref().map(|m| &m.link), counts);
    // The inventory is the only proof of ownership for a busy Start link.
    // Keep it through a failed deletion, and verify the link again on retry.
    if result.is_ok() && installed.is_some() && let Err(error) = cleanup_counted(&p.dir, &mut counts.files) {
        result = Err(error);
    }
    if backup_exists(&p.previous) {
        counts.retained_backups += 1;
    }
    let root = p.dir.parent().unwrap();
    for backup in backup_paths(root)? {
        // A name is never a receipt. Even an incomplete, interrupted stage
        // must have a trusted inventory and match every remaining member.
        let Some(snapshot) = erase_backups.then(|| Inventory::verified(&backup).ok()).flatten() else {
            counts.retained_backups += 1;
            continue;
        };
        match wait_idle(&backup).and_then(|_| {
            if Inventory::verified(&backup)? != snapshot {
                return Err(invalid("Backup changed"));
            }
            cleanup(&backup)
        }) {
            Ok(()) => counts.backups += 1,
            Err(error) => {
                counts.retained_backups += 1;
                result = result.and(Err(error));
            }
        }
    }
    result
}

fn backup_paths(root: &Path) -> io::Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if BACKUPS.contains(&name) || name.strip_prefix("RouteLeap.stage-").is_some_and(|id| {
            matches!(id.as_bytes().first(), Some(b'1'..=b'9')) && id.parse::<u32>().is_ok()
        }) {
            paths.push(entry.path());
        }
    }
    Ok(paths)
}

// Reopen machine state after dropping every SCM and setup handle. A
// protected or unknown remainder is not equivalent to an empty machine.
pub(super) fn verify_machine(counts: &Counts) -> io::Result<()> {
    let after = probe()?;
    if after.state != State::Absent || after.service
        || (after.shortcut != Shortcut::Missing && counts.retained_shortcuts == 0)
        || after.backups > counts.retained_backups
    {
        return Err(io::ErrorKind::ResourceBusy.into());
    }
    Ok(())
}

fn store_file(name: &str, erase: bool) -> bool {
    // Even "keep profiles" ends this installation's session. Never restore
    // an old connect request from disk after a later reinstall.
    if matches!(name, "intent.lock" | "events.lock") {
        return true;
    }
    // The historical before/enrolled snapshots have no ownership receipt.
    // Even explicit erasure applies to the active store, not those backups.
    if erase && matches!(name, "profiles.lock" | "panel.lock") {
        return true;
    }
    let file = if let Some(stem) = name.strip_suffix(".tmp") {
        let Some((prefix, sequence)) = stem.rsplit_once('-') else { return false };
        let Some((file, process)) = prefix.rsplit_once('-') else { return false };
        let decimal = |s: &str| {
            (s == "0" || !s.starts_with('0')) && s.bytes().all(|b| b.is_ascii_digit())
        };
        let max = if file == "updates.json" { u64::MAX } else { u32::MAX as u64 };
        if process == "0" || !decimal(process) || process.parse::<u32>().is_err()
            || !decimal(sequence) || !sequence.parse::<u64>().is_ok_and(|id| id <= max)
        {
            return false;
        }
        file
    } else {
        name
    };
    matches!(file, "intent.dat" | "intent.stop" | "events.dat")
        || erase && matches!(file, "profiles.dat" | "filters.dat" | "direct.dat" | "hints.dat"
            | "rules.dat" | "rules-v2.dat" | "panel.bin" | "updates.json")
}


// Count top-level entries without recursing. A browser name, timestamp and
// port are not proof that a directory or any of its children belong to us.
pub(super) fn remove_user_data(erase: bool, base: &Path, counts: &mut Counts) -> io::Result<()> {
    let _parents = lock_tree(base)?;
    let dir = base.join("RouteLeap");
    if !exists(&dir)? { return Ok(()); }
    let guard = lock_dir(&dir)?;
    let mut result = Ok(());
    let mut retained = false;
    let mut deleted = false;
    let mut stop_marker = None;
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let filename = entry.file_name();
        let name = filename.to_str().unwrap_or_default();
        if !store_file(name, true) || !entry.file_type()?.is_file()
            || entry.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        {
            counts.foreign += 1;
            counts.retained_data += 1;
            retained = true;
            continue;
        }
        // A failed stop may have left an older Connect record intact. Never
        // uncover it on a partial removal, regardless of enumeration order.
        if name == "intent.stop" {
            stop_marker = Some(entry.path());
            continue;
        }
        let (removed, kept) = if name == "profiles.dat" {
            (&mut counts.profiles, &mut counts.retained_profiles)
        } else {
            (&mut counts.data, &mut counts.retained_data)
        };
        if erase || store_file(name, false) {
            let path = entry.path();
            let removal = regular(&path).and_then(|owned| {
                if owned { fs::remove_file(path) } else { Err(io::ErrorKind::NotFound.into()) }
            });
            match removal {
                Ok(()) => { *removed += 1; deleted = true; continue; }
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => result = result.and(Err(error)),
            }
        }
        retained = true;
        *kept += 1;
    }
    if let Some(path) = stop_marker {
        if exists(&dir.join("intent.dat"))? {
            counts.retained_data += 1;
            return result.and(Err(io::ErrorKind::ResourceBusy.into()));
        }
        if regular(&path)? {
            fs::remove_file(path)?;
            counts.data += 1;
            deleted = true;
        }
    }
    drop(guard);
    if deleted && !retained { fs::remove_dir(dir)?; }
    result
}

// Only the interactive account's own store is in scope. A partial retry
// must not delete its maintenance entry while managed items still exist.
pub(super) fn verify_user(base: &Path, erase: bool) -> io::Result<bool> {
    let _parents = lock_tree(base)?;
    let dir = base.join("RouteLeap");
    let receipt_gone = !exists(&base.join("RouteLeap.desktop.sha256"))?;
    if !exists(&dir)? { return Ok(receipt_gone); }
    let _guard = lock_dir(&dir)?;
    for item in fs::read_dir(&dir)? {
        let item = item?;
        if item.file_name().to_str().is_some_and(|name| store_file(name, erase))
            && item.file_type()?.is_file()
            && item.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
        {
            return Err(io::ErrorKind::ResourceBusy.into());
        }
    }
    Ok(false)
}

// An unavailable Desktop says nothing about the local store. Defer the
// shortcut decision until independent session, data and update cleanup ran.
pub(super) fn remove_account_files(
    erase: bool, desktop: Option<&Path>, base: &Path, counts: &mut Counts,
) -> io::Result<()> {
    match desktop.map(|dir| desktop_shortcut(false, dir, base)) {
        Some(Ok(Shortcut::Missing)) => {}
        Some(Ok(Shortcut::Owned)) => counts.shortcuts += 1,
        Some(Ok(Shortcut::Changed)) => counts.retained_shortcuts += 1,
        Some(Err(_)) | None => counts.desktop_unverified = true,
    }
    remove_user_data(erase, base, counts)
}

pub(super) fn verify_desktop_removal(
    desktop: Option<&Path>, base: &Path, counts: &mut Counts,
) -> io::Result<()> {
    if !counts.desktop_unverified {
        match desktop.map(|dir| desktop_status(dir, base)) {
            Some(Ok(Shortcut::Owned)) => return Err(io::ErrorKind::ResourceBusy.into()),
            Some(Ok(_)) => return Ok(()),
            Some(Err(_)) | None => counts.desktop_unverified = true,
        }
    }
    // Without a receipt there is no shortcut we could remove on a retry.
    // Otherwise keep the maintenance entry and the receipt until we can
    // verify the link locally, even if the desktop path was not resolved.
    let _parents = lock_tree(base)?;
    if exists(&base.join("RouteLeap.desktop.sha256"))? {
        return Err(io::Error::other("Desktop shortcut receipt retained"));
    }
    Ok(())
}

const LINK_RECEIPT: &[u8] = b"RouteLeap:desktop-link:1\n";

#[derive(Clone, Copy)]
struct ShortcutProof {
    link: [u8; 32],
    receipt: [u8; 32],
}

fn desktop_record(link: &Path, record: &Path) -> io::Result<(Shortcut, Option<ShortcutProof>)> {
    match regular(record) {
        Ok(false) => return Ok((link_status(link, None)?, None)),
        Err(e) if e.kind() == io::ErrorKind::InvalidData => return Ok((Shortcut::Changed, None)),
        result => { result?; }
    }
    if fs::metadata(record)?.len() > (LINK_RECEIPT.len() + 32) as u64 {
        return Ok((Shortcut::Changed, None));
    }
    let bytes = fs::read(record)?;
    let marked = bytes.strip_prefix(LINK_RECEIPT);
    let Ok(digest) = <&[u8; 32]>::try_from(marked.unwrap_or(&bytes)) else {
        return Ok((Shortcut::Changed, None));
    };
    let status = link_status(link, Some(digest))?;
    // A changed link is never ours to delete. A tagged receipt can still
    // be retired; a legacy raw digest alone has no independent identity.
    let proof = if marked.is_some() || status != Shortcut::Changed {
        Some(ShortcutProof { link: *digest, receipt: hash(&bytes)? })
    } else { None };
    Ok((status, proof))
}

pub(super) fn desktop_status(desktop: &Path, local_app_data: &Path) -> io::Result<Shortcut> {
    let _locks = lock_tree(desktop)?;
    let _local_locks = lock_tree(local_app_data)?;
    Ok(desktop_record(&desktop.join(LINK), &local_app_data.join("RouteLeap.desktop.sha256"))?.0)
}

pub(super) fn desktop_shortcut(enable: bool, desktop: &Path, local_app_data: &Path) -> io::Result<Shortcut> {
    let _locks = lock_tree(desktop)?;
    let _local_locks = lock_tree(local_app_data)?;
    let link = desktop.join(LINK);
    let record = local_app_data.join("RouteLeap.desktop.sha256");
    let (status, recorded) = desktop_record(&link, &record)?;
    if status == Shortcut::Changed && enable { return Err(io::ErrorKind::AlreadyExists.into()); }
    if status == Shortcut::Owned {
        if enable { return Ok(status); }
        delete_verified(&link, &recorded.unwrap().link)?;
    }
    if let Some(proof) = recorded { delete_verified(&record, &proof.receipt)?; }
    if enable {
        let target = folder(&FOLDERID_ProgramFiles)?.join("RouteLeap").join("RouteLeap.exe");
        let digest = create_link(&target, &link)?;
        let receipt = [LINK_RECEIPT, &digest].concat();
        if let Err(e) = create(&record, &receipt) {
            let _ = delete_verified(&link, &digest);
            return Err(e);
        }
    }
    Ok(status)
}
