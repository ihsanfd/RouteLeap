// SPDX-License-Identifier: AGPL-3.0-only
//! Stage the running setup, never a path supplied by the caller. Each image is
//! immutable and addressed by its full hash, including same-version rebuilds.
use super::files;
use crate::{
    maintenance::{self, digest, directory, image, pin, registration::{Change, Record}, validate_acl, verified},
    paths::{invalid, lock_dir, lock_tree, wide},
};
use std::{
    fs::{self, File, OpenOptions}, io::{self, Seek},
    os::windows::{fs::OpenOptionsExt, io::{AsRawHandle, FromRawHandle, OwnedHandle}},
    path::{Path, PathBuf}, ptr::null,
};
use windows_sys::{
    Win32::{
        Storage::FileSystem::{FILE_FLAG_DELETE_ON_CLOSE, FILE_FLAG_OPEN_REPARSE_POINT,
            MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW},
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

pub(super) fn verify_entry() -> io::Result<()> {
    let (expected, locks) = maintenance::registered()?;
    if !std::env::current_exe()?.as_os_str().eq_ignore_ascii_case(expected.as_os_str()) {
        return Err(invalid("Not the registered setup"));
    }
    running_image(locks.last().unwrap())
}

// Serialize the ARP/cache portion as well as the payload transaction. Recheck
// an open maintenance window after taking this lock: it may now be obsolete.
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

fn nonce() -> io::Result<u128> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = [0u8; 16];
    SystemRandom::new().fill(&mut bytes).map_err(|_| io::Error::other("Randomness unavailable"))?;
    Ok(u128::from_le_bytes(bytes))
}

fn copy_new(source: &mut File, dir: &Path, path: &Path, hash: &[u8; 32]) -> io::Result<()> {
    let tmp = dir.join(format!("stage-{:032x}.tmp", nonce()?));
    let mut file = File::create_new(&tmp)?;
    let result = (|| {
        source.rewind()?;
        io::copy(source, &mut file)?;
        file.sync_all()?;
        drop(file);
        verified(&tmp, hash)?;
        // std::fs::rename may replace a destination. Never replace an image,
        // even when two installers have the same product version.
        if unsafe { MoveFileExW(wide(tmp.as_os_str()).as_ptr(), wide(path.as_os_str()).as_ptr(), 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    })();
    if result.is_err() { let _ = fs::remove_file(tmp); }
    result
}

pub(super) struct Pending {
    dir: PathBuf,
    _locks: Vec<File>,
    next: Option<Record>,
    change: Change,
    created: bool,
}

impl Pending {
    pub fn prepare(install: bool) -> io::Result<Self> {
        let dir = directory()?;
        let mut locks = lock_tree(dir.parent().unwrap())?;
        if install && let Err(error) = files::create_stage(&dir)
            && error.kind() != io::ErrorKind::AlreadyExists
        {
            return Err(error);
        }
        match lock_dir(&dir) {
            Ok(guard) => {
                locks.push(guard);
                validate_acl(&dir)?;
            }
            Err(e) if !install && e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let mut created = false;
        let (next, change) = if install {
            let exe = std::env::current_exe()?;
            let _source_dirs = lock_tree(exe.parent().unwrap())?;
            let mut source = pin(&exe)?;
            running_image(&source)?;
            let hash = digest(&mut source)?;
            let next = Record { digest: hash, version: env!("CARGO_PKG_VERSION").into() };
            let change = Change::prepare(&dir, Some(&next))?;
            let path = image(&dir, &hash);
            let file = match verified(&path, &hash) {
                Ok(file) => file,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    copy_new(&mut source, &dir, &path, &hash)?;
                    created = true;
                    verified(&path, &hash)?
                }
                Err(e) => return Err(e),
            };
            locks.push(file);
            (Some(next), change)
        } else {
            let change = Change::prepare(&dir, None)?;
            if let Some(old) = &change.previous {
                // Preserve the registration if its image was substituted.
                // A missing image is repairable from a trusted external setup.
                match verified(&image(&dir, &old.digest), &old.digest) {
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
            }
            (None, change)
        };
        Ok(Self { dir, _locks: locks, next, change, created })
    }

    // No receipt has been published, so discard only our new unreferenced
    // copy. A repair may have restored the currently registered image.
    pub fn abort(mut self) -> io::Result<()> {
        if self.created && let Some(next) = self.next
            && self.change.previous.as_ref().is_none_or(|old| old.digest != next.digest)
        {
            self._locks.pop();
            let path = image(&self.dir, &next.digest);
            verified(&path, &next.digest)?;
            fs::remove_file(path)?;
        }
        Ok(())
    }

    pub fn commit(self) -> io::Result<Cleanup> {
        let old = self.change.commit()?;
        let obsolete = old.filter(|old| self.next.as_ref().is_none_or(|new| new.digest != old.digest));
        // The receipt has already changed. A failure to retire its predecessor
        // cannot be reported as a rollback or a reason to repeat uninstall.
        let mut result = obsolete.as_ref().map_or(Cleanup::Done, |old| {
            retire(&self.dir, &old.digest).unwrap_or(Cleanup::Retained)
        });
        if self.next.is_none() {
            drop(self._locks);
            if obsolete.is_some() {
                // Nonrecursive: an unrelated file always preserves the directory.
                let _ = fs::remove_dir(&self.dir);
            }
            if !matches!(fs::symlink_metadata(&self.dir), Err(e) if e.kind() == io::ErrorKind::NotFound) {
                match &mut result {
                    Cleanup::Pending(last) => last.other_files = true,
                    _ => result = Cleanup::Retained,
                }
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
        if !matches!(error.raw_os_error(), Some(5 | 32 | 1224)) { return Err(error); }
        let last = LastFile { id: nonce()?, hash: *hash, other_files: false };
        let retired = last.path(dir);
        verified(&path, hash)?;
        if unsafe { MoveFileExW(wide(path.as_os_str()).as_ptr(), wide(retired.as_os_str()).as_ptr(), 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let pin = verified(&retired, hash)?;
        if running_image(&pin).is_ok() { return Ok(Cleanup::Pending(last)); }
        return Ok(last.defer());
    }
    Ok(Cleanup::Done)
}
