// SPDX-License-Identifier: AGPL-3.0-only
//! Stage the running setup or, for explicit legacy recovery only, its pinned
//! published sibling. Never take a path or command from the caller.
use super::files;
use crate::{
    maintenance::{self, digest, directory, image, pin, registration::{Change, Record}, validate_acl, verified},
    paths::{invalid, lock_dir, lock_tree},
};
use std::{
    fs::{self, File},
    io::{self, Seek},
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    path::{Path, PathBuf}, ptr::null,
};
#[cfg(not(routeleap_install_fixture))]
use {
    crate::paths::wide,
    std::{fs::OpenOptions, os::windows::fs::OpenOptionsExt},
    windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_DELETE_ON_CLOSE, FILE_FLAG_OPEN_REPARSE_POINT,
        MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW},
};
use windows_sys::{
    Win32::{
        System::{
            LibraryLoader::{GetModuleHandleW, GetProcAddress},
            Memory::{CreateFileMappingW, FILE_MAP_READ, MapViewOfFile, PAGE_READONLY, UnmapViewOfFile},
        },
    },
    core::w,
};

// A user's Downloads directory can change between UAC consent and setup. An
// open pathname alone cannot establish that it still denotes our mapped EXE.
fn running_image(file: &File) -> io::Result<()> {
    type SameImage = unsafe extern "system" fn(*const std::ffi::c_void, *const std::ffi::c_void) -> i32;
    unsafe {
        let ntdll = GetModuleHandleW(w!("ntdll.dll"));
        let same = GetProcAddress(ntdll, c"NtAreMappedFilesTheSame".as_ptr().cast())
            .ok_or(io::ErrorKind::Unsupported)?;
        let same: SameImage = std::mem::transmute(same);
        let raw = CreateFileMappingW(file.as_raw_handle(), null(), PAGE_READONLY, 0, 0, null());
        if raw.is_null() { return Err(io::Error::last_os_error()); }
        let mapping = OwnedHandle::from_raw_handle(raw);
        let view = MapViewOfFile(mapping.as_raw_handle(), FILE_MAP_READ, 0, 0, 1);
        if view.Value.is_null() { return Err(io::Error::last_os_error()); }
        let status = same(GetModuleHandleW(null()), view.Value);
        UnmapViewOfFile(view);
        if status != 0 { return Err(invalid("Setup source changed")); }
    }
    Ok(())
}

#[cfg(not(routeleap_install_fixture))]
pub(super) fn verify_entry() -> io::Result<()> {
    let (expected, locks) = maintenance::registered()?;
    if !std::env::current_exe()?.as_os_str().eq_ignore_ascii_case(expected.as_os_str()) {
        return Err(invalid("Not the registered setup"));
    }
    running_image(locks.last().unwrap())
}

// Serialize the ARP/cache portion as well as the payload transaction. Recheck
// an open maintenance window after taking this lock: it may now be obsolete.
#[cfg(not(routeleap_install_fixture))]
pub(super) fn exclusive(registered: bool) -> io::Result<File> {
    let dir = directory()?;
    let root = dir.parent().unwrap();
    let _locks = lock_tree(root)?;
    let lock = OpenOptions::new().write(true).create_new(true).share_mode(0)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(root.join("RouteLeap.maintenance.lock"))?;
    if registered { verify_entry()?; }
    Ok(lock)
}

#[cfg(not(routeleap_install_fixture))]
fn nonce() -> io::Result<u128> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = [0u8; 16];
    SystemRandom::new().fill(&mut bytes).map_err(|_| io::Error::other("Randomness unavailable"))?;
    Ok(u128::from_le_bytes(bytes))
}

// The registry owns the full version string as well as the image hash. Pin
// both without interpreting any registry string as a file name on recovery.
fn receipt(record: Option<&Record>) -> io::Result<[u8; 64]> {
    let mut bytes = [0; 64];
    if let Some(record) = record {
        bytes[..32].copy_from_slice(&record.digest);
        bytes[32..].copy_from_slice(&files::hash(record.version.as_bytes())?);
    }
    Ok(bytes)
}

fn available(dir: &Path, hash: &[u8; 32]) -> io::Result<bool> {
    match verified(&image(dir, hash), hash) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn protected(dir: &Path) -> io::Result<Option<File>> {
    match lock_dir(dir) {
        Ok(guard) => {
            validate_acl(dir)?;
            Ok(Some(guard))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

// The old journal never recorded the incoming Setup hash. It cannot
// authorize an arbitrary cache scan, executable launch, or retirement. For
// the published 0.4.2 payload the independently verified Setup digest gives
// us one exact image with which to finish a missing or stale receipt.
const SETUP_042: [u8; 32] = [
    0xae, 0xee, 0x95, 0xf0, 0x88, 0xb8, 0xee, 0x69, 0xb2, 0xfc, 0x04, 0x8a, 0xd9, 0x7e, 0x7e, 0x3d,
    0x6e, 0x19, 0x78, 0x76, 0x21, 0x45, 0xe0, 0x0e, 0xaa, 0x30, 0xc2, 0xbc, 0x16, 0xd6, 0xd0, 0x6b,
];

fn import_042(dir: &Path, guard: &mut Option<File>) -> io::Result<()> {
    let exe = std::env::current_exe()?;
    let _tree = lock_tree(exe.parent().unwrap())?;
    let current = pin(&exe)?;
    running_image(&current)?;
    let mut source = pin(&exe.with_file_name("RouteLeap-0.4.2-Setup.exe"))
        .map_err(|_| files::RecoveryIssue::OfflineSetup.error())?;
    if source.metadata()?.len() != 7_554_560 || digest(&mut source)? != SETUP_042 {
        return Err(files::RecoveryIssue::OfflineSetup.error());
    }
    if guard.is_none() {
        files::create_stage(dir)?;
        *guard = Some(protected(dir)?.ok_or(io::ErrorKind::NotFound)?);
    }
    // Never overwrite a cache entry, including a substitute at the temporary
    // name. A crash after flushing the exact copy can resume at the rename.
    let tmp = dir.join("RouteLeap-0.4.2-Setup.tmp");
    match verified(&tmp, &SETUP_042) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            source.rewind()?;
            files::write_new(&tmp, |file| io::copy(&mut source, file).map(drop))?;
            verified(&tmp, &SETUP_042)?;
        }
        result => drop(result?),
    }
    #[cfg(routeleap_install_fixture)]
    files::fixture_failure(31)?;
    files::move_new(&tmp, &image(dir, &SETUP_042))
}

pub(super) fn legacy_committed(
    version: &str,
    historical: bool,
    predecessor: Option<&str>,
    explicit: bool,
) -> io::Result<()> {
    let dir = directory()?;
    let mut guard = protected(&dir)?;
    let old = maintenance::registration::read(&dir)?;
    let published_042 = historical && version == "0.4.2";
    if let Some(record) = old.as_ref() {
        // An older receipt is related only if the authenticated rollback
        // inventory identifies that ten-member release. A legacy commit
        // alone never authorizes replacing a different installation's key.
        if record.version != version {
            if !published_042
                || predecessor != Some(record.version.as_str())
                || !matches!(record.version.as_str(), "0.3.8" | "0.4.0" | "0.4.1")
            {
                return Err(files::RecoveryIssue::RegistrationConflict.error());
            }
            available(&dir, &record.digest)?;
        } else {
            if published_042 && record.digest != SETUP_042 {
                return Err(files::RecoveryIssue::RegistrationConflict.error());
            }
            if available(&dir, &record.digest)? {
                return Ok(());
            }
        }
    }
    if !published_042 {
        return Err(invalid(
            "Previous maintenance registration or image missing",
        ));
    }
    let path = image(&dir, &SETUP_042);
    let _pin = match verified(&path, &SETUP_042) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if !explicit {
                return Err(files::RecoveryIssue::OfflineSetup.error());
            }
            import_042(&dir, &mut guard)?;
            verified(&path, &SETUP_042)?
        }
        result => result?,
    };
    let next = Record {
        digest: SETUP_042,
        version: version.into(),
    };
    let change = Change::prepare(&dir, Some(&next))?;
    if receipt(change.previous.as_ref())? != receipt(old.as_ref())? {
        return Err(invalid("Previous maintenance registration changed"));
    }
    change.commit()?;
    if receipt(maintenance::registration::read(&dir)?.as_ref())? != receipt(Some(&next))? {
        return Err(invalid("Maintenance registration could not be verified"));
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(super) struct Images {
    pub old: [u8; 64],
    pub next: [u8; 64],
    pub had_old: bool,
    pub create_image: bool,
    pub create_dir: bool,
}

impl Images {
    fn next_hash(&self) -> &[u8; 32] {
        self.next[..32].try_into().unwrap()
    }

    // Publication is atomic in HKLM. If it changes the receipt it is the
    // decision, even if setup dies before writing the filesystem checkpoint.
    // A same-image repair instead decides at the checkpoint itself.
    pub fn published(&self, publishing: bool) -> io::Result<bool> {
        let current = maintenance::registration::read(&directory()?)?;
        let actual = receipt(current.as_ref())?;
        if publishing && self.old != self.next && actual == self.next {
            return Ok(true);
        }
        if current.is_some() && actual != self.old {
            return Err(files::RecoveryIssue::RegistrationConflict.error());
        }
        Ok(false)
    }

    // Called only after the committed inventory and service have been
    // verified. Never recreate a missing receipt from a pathname, version
    // alone, or even an existing cache entry without the exact running Setup.
    pub fn require_publication(&self, explicit: bool) -> io::Result<()> {
        let dir = directory()?;
        let current = maintenance::registration::read(&dir)?;
        if current.is_some() && receipt(current.as_ref())? != self.next {
            return Err(files::RecoveryIssue::RegistrationConflict.error());
        }
        let mut guard = protected(&dir)?;
        let hash = self.next_hash();
        let path = image(&dir, hash);
        let existing = match verified(&path, hash) {
            Ok(pin) => Some(pin),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        if current.is_some() && existing.is_some() {
            return Ok(());
        }
        if !explicit {
            return Err(files::RecoveryIssue::MatchingSetup.error());
        }
        let (mut source, next, _locks) = setup_source()?;
        if receipt(Some(&next))? != self.next {
            return Err(files::RecoveryIssue::MatchingSetup.error());
        }
        let change = if current.is_none() {
            let change = Change::prepare(&dir, Some(&next))?;
            if change.previous.is_some() {
                return Err(files::RecoveryIssue::RegistrationConflict.error());
            }
            Some(change)
        } else {
            None
        };
        if guard.is_none() {
            files::create_stage(&dir)?;
            guard = Some(protected(&dir)?.ok_or(io::ErrorKind::NotFound)?);
        }
        let _guard = guard;
        let _pin = match existing {
            Some(pin) => pin,
            None => {
                source.rewind()?;
                files::write_new(&path, |out| {
                    io::copy(&mut source, out)?;
                    #[cfg(routeleap_install_fixture)]
                    files::fixture_failure(34)?;
                    Ok(())
                })?;
                verified(&path, hash)?
            }
        };
        if let Some(change) = change {
            change.commit()?;
        }
        if receipt(maintenance::registration::read(&dir)?.as_ref())? != self.next {
            return Err(invalid("Maintenance registration could not be verified"));
        }
        Ok(())
    }

    // Report a missing predecessor only after restoring the payload and SCM.
    // Leave the old receipt intact so ordinary offline repair remains possible.
    pub fn finish(&self, committed: bool) -> io::Result<bool> {
        let dir = directory()?;
        let check_old = !committed && self.old != [0; 64];
        let missing_receipt = if committed {
            self.require_publication(false)?;
            false
        } else {
            let current = maintenance::registration::read(&dir)?;
            if current.is_some() && receipt(current.as_ref())? != self.old {
                return Err(files::RecoveryIssue::RegistrationConflict.error());
            }
            current.is_none() && check_old
        };
        let Some(guard) = protected(&dir)? else {
            return Ok(check_old);
        };
        let missing =
            (check_old && !available(&dir, self.old[..32].try_into().unwrap())?) || missing_receipt;
        if self.old[..32] != self.next[..32] {
            let obsolete = if committed && self.had_old {
                Some(self.old[..32].try_into().unwrap())
            } else if !committed && self.create_image {
                Some(self.next_hash())
            } else {
                None
            };
            if let Some(hash) = obsolete
                && available(&dir, hash)?
            {
                // Do not abandon a busy predecessor or schedule deletion of
                // a reusable path. The journal is retained for a safe retry.
                fs::remove_file(image(&dir, hash))?;
            }
        }
        if !committed && self.create_dir && fs::read_dir(&dir)?.next().is_none() {
            drop(guard);
            fs::remove_dir(dir)?;
        }
        Ok(missing)
    }
}

fn setup_source() -> io::Result<(File, Record, Vec<File>)> {
    let exe = std::env::current_exe()?;
    let locks = lock_tree(exe.parent().unwrap())?;
    let mut source = pin(&exe)?;
    running_image(&source)?;
    let next = Record {
        digest: digest(&mut source)?,
        version: env!("CARGO_PKG_VERSION").into(),
    };
    Ok((source, next, locks))
}

pub(super) struct Pending {
    source: File,
    change: Change,
    pub images: Images,
    _locks: Vec<File>,
}

impl Pending {
    pub fn prepare() -> io::Result<Self> {
        let dir = directory()?;
        let (source, next, mut locks) = setup_source()?;
        let change = Change::prepare(&dir, Some(&next))?;
        let guard = protected(&dir)?;
        let had_old = match &change.previous {
            Some(old) => available(&dir, &old.digest)?,
            None => false,
        };
        let images = Images {
            old: receipt(change.previous.as_ref())?,
            next: receipt(Some(&next))?,
            had_old,
            create_image: !available(&dir, &next.digest)?,
            create_dir: guard.is_none(),
        };
        locks.extend(guard);
        Ok(Self {
            source,
            change,
            images,
            _locks: locks,
        })
    }

    pub fn stage(&mut self, transaction: &Path) -> io::Result<()> {
        let dir = directory()?;
        if self.images.create_dir {
            files::create_stage(&dir)?;
            self._locks
                .push(protected(&dir)?.ok_or(io::ErrorKind::NotFound)?);
        }
        let hash = self.images.next_hash();
        let path = image(&dir, hash);
        if self.images.create_image {
            let tmp = transaction.join("cache.tmp");
            self.source.rewind()?;
            files::write_new(&tmp, |file| io::copy(&mut self.source, file).map(drop))?;
            verified(&tmp, hash)?;
            #[cfg(routeleap_install_fixture)]
            files::fixture_failure(22)?;
            files::move_new(&tmp, &path)?;
        }
        self._locks.push(verified(&path, hash)?);
        Ok(())
    }

    pub fn publish(self) -> io::Result<()> {
        self.change.commit().map(drop)
    }
}

pub(super) struct Removal {
    dir: PathBuf,
    _locks: Vec<File>,
    change: Change,
}

impl Removal {
    pub fn prepare() -> io::Result<Self> {
        let dir = directory()?;
        let mut locks = lock_tree(dir.parent().unwrap())?;
        locks.extend(protected(&dir)?);
        let change = Change::prepare(&dir, None)?;
        if let Some(old) = &change.previous {
            // A missing image is repairable; a substitution is not ours.
            available(&dir, &old.digest)?;
        }
        Ok(Self {
            dir,
            _locks: locks,
            change,
        })
    }

    pub fn commit(self) -> io::Result<Cleanup> {
        let obsolete = self.change.commit()?;
        let mut result = obsolete.as_ref().map_or(Cleanup::Done, |old| {
            retire(&self.dir, &old.digest).unwrap_or(Cleanup::Retained)
        });
        drop(self._locks);
        if obsolete.is_some() {
            // Nonrecursive: an unrelated file always preserves the directory.
            let _ = fs::remove_dir(&self.dir);
        }
        if !matches!(fs::symlink_metadata(&self.dir), Err(e) if e.kind() == io::ErrorKind::NotFound)
        {
            match &mut result {
                Cleanup::Pending(last) => last.other_files = true,
                _ => result = Cleanup::Retained,
            }
        }
        Ok(result)
    }
}

#[derive(Clone, Copy, Default)]
pub(super) enum Cleanup {
    #[default]
    Done,
    Pending(LastFile),
    Reboot,
    Retained,
}

// Windows locks a loaded executable until its process exits. Never schedule
// the reusable cache path: another installation may publish the same digest.
#[derive(Clone, Copy)]
pub(super) struct LastFile {
    id: u128,
    hash: [u8; 32],
    pub other_files: bool,
}

#[cfg(not(routeleap_install_fixture))]
impl LastFile {
    fn path(self, dir: &Path) -> PathBuf {
        dir.with_file_name(format!("RouteLeap.retired-{:032x}.exe", self.id))
    }

    pub fn finish(self, success: &str, failure: &str) -> io::Result<()> {
        let path = self.path(&directory()?);
        let _locks = lock_tree(path.parent().unwrap())?;
        let pin = verified(&path, &self.hash)?;
        running_image(&pin)?;
        let _worker = after_exit(&path, self.hash, std::process::id(), Some((success, failure)))?;
        Ok(())
    }

    pub fn defer(self) -> Cleanup {
        let schedule = || -> io::Result<()> {
            let path = self.path(&directory()?);
            let _locks = lock_tree(path.parent().unwrap())?;
            let _pin = verified(&path, &self.hash)?;
            if unsafe { MoveFileExW(wide(path.as_os_str()).as_ptr(), null(), MOVEFILE_DELAY_UNTIL_REBOOT) } == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        };
        if schedule().is_ok() && !self.other_files { Cleanup::Reboot } else { Cleanup::Retained }
    }
}

// Use only the system host, with no user modules, profile, script file or
// interpolated command. It pins the verified image before signalling readiness.
// The final message is selected only after checking the last file's absence.
#[cfg(not(routeleap_install_fixture))]
fn after_exit(path: &Path, expected: [u8; 32], owner: u32, messages: Option<(&str, &str)>)
    -> io::Result<std::process::Child>
{
    use base64::{Engine, engine::general_purpose::STANDARD};
    use std::{io::{Read, Write}, os::windows::process::CommandExt, process::{Command, Stdio},
        sync::mpsc, time::Duration};
    use windows_sys::Win32::{System::Threading::CREATE_NO_WINDOW, UI::Shell::FOLDERID_System};
    const FINISH: &str = r#"
$ErrorActionPreference = 'Stop'
$p = $env:RL_IMAGE
if ([IO.Path]::GetFileName($p) -cnotmatch '^RouteLeap\.retired-[0-9a-f]{32}\.exe$') { exit 1 }
$proc = [Diagnostics.Process]::GetProcessById([int]$env:RL_OWNER)
$null = $proc.Handle
$null = [Reflection.Assembly]::Load('System.Windows.Forms, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089')
$f = [IO.File]::Open($p, 'Open', 'Read', 'Read')
try {
    if ([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReparsePoint) { exit 1 }
    $hash = [Security.Cryptography.SHA256]::Create()
    try { $actual = [Convert]::ToBase64String($hash.ComputeHash($f)) } finally { $hash.Dispose() }
    if ($actual -cne $env:RL_DIGEST) { exit 1 }
    [Console]::Out.Write('R')
    [Console]::Out.Flush()
    if ([Console]::In.Read() -ne 89) { exit 1 }
    $stopped = $proc.WaitForExit(15000)
} finally { $f.Dispose() }
$ok = $false
if ($stopped) {
    try {
        [IO.File]::Delete($p)
        try { $null = [IO.File]::GetAttributes($p) } catch [IO.FileNotFoundException] { $ok = $true }
    } catch { $ok = $false }
}
if ($env:RL_RESULT) {
    $message = if ($ok) { $env:RL_RESULT } else { $env:RL_WARNING }
    $null = [Windows.Forms.MessageBox]::Show($message, 'RouteLeap')
}
if (!$ok) { exit 1 }
"#;
    let system = crate::paths::folder(&FOLDERID_System)?;
    let host = system.join(r"WindowsPowerShell\v1.0");
    let (result, warning) = messages.unwrap_or_default();
    let mut child = Command::new(host.join("powershell.exe"))
        .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", FINISH])
        .current_dir(&system).env_clear()
        .env("SystemRoot", system.parent().unwrap()).env("WINDIR", system.parent().unwrap())
        .env("PATH", &system).env("PSModulePath", host.join("Modules"))
        .env("RL_IMAGE", path).env("RL_OWNER", owner.to_string())
        .env("RL_DIGEST", STANDARD.encode(expected))
        .env("RL_RESULT", result).env("RL_WARNING", warning)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?;
    let ready = (|| {
        let mut output = child.stdout.take().unwrap();
        let (tx, rx) = mpsc::channel();
        std::thread::Builder::new().spawn(move || {
            let mut signal = [0];
            let _ = tx.send(output.read_exact(&mut signal).is_ok() && signal == [b'R']);
        })?;
        if rx.recv_timeout(Duration::from_secs(8)) != Ok(true) {
            return Err(io::Error::other("Final file verification unavailable"));
        }
        child.stdin.take().unwrap().write_all(b"Y")
    })();
    if let Err(error) = ready {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }
    Ok(child)
}

fn retire(dir: &Path, hash: &[u8; 32]) -> io::Result<Cleanup> {
    let path = image(dir, hash);
    match verified(&path, hash) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Cleanup::Done),
        result => drop(result?),
    }
    if let Err(error) = fs::remove_file(&path) {
        #[cfg(routeleap_install_fixture)]
        return Err(error);
        #[cfg(not(routeleap_install_fixture))]
        {
            if !matches!(error.raw_os_error(), Some(5 | 32 | 1224)) {
                return Err(error);
            }
            let last = LastFile {
                id: nonce()?,
                hash: *hash,
                other_files: false,
            };
            let retired = last.path(dir);
            verified(&path, hash)?;
            if unsafe {
                MoveFileExW(
                    wide(path.as_os_str()).as_ptr(),
                    wide(retired.as_os_str()).as_ptr(),
                    0,
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            let pin = verified(&retired, hash)?;
            if running_image(&pin).is_ok() {
                return Ok(Cleanup::Pending(last));
            }
            return Ok(last.defer());
        }
    }
    Ok(Cleanup::Done)
}
