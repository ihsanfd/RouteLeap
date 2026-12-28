// SPDX-License-Identifier: AGPL-3.0-only
//! Stage only embedded files under Program Files. Never copy credentials, follow
//! reparse points, or remove a directory whose contents we cannot account for.
#[path = "shell.rs"]
mod shell;
#[path = "files/inventory.rs"]
mod inventory;
#[path = "files/journal.rs"]
mod journal;
#[cfg(not(routeleap_install_fixture))]
#[path = "scm.rs"]
mod scm;
use crate::paths::{folder, invalid, lock_dir, lock_tree};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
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
];
const MARKER: &str = "RouteLeap.install";
const OWNER: &[u8] = b"RouteLeap:desktop:1\n";
const LINK: &str = "RouteLeap.lnk";

#[cfg(not(routeleap_install_fixture))]
static RECOVERED: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();

#[cfg(not(routeleap_install_fixture))]
fn record_recovered(dir: &Path) -> io::Result<()> {
    inspect(dir)?;
    let marker = fs::read(dir.join(MARKER))?;
    let record = marker.strip_prefix(OWNER).ok_or_else(|| invalid("Kurulum kaydı geçersiz"))?;
    let payload = record.get(32..).ok_or_else(|| invalid("Kurulum kaydı eksik"))?;
    let version = inventory::previous(payload).unwrap_or(env!("CARGO_PKG_VERSION"));
    let _ = RECOVERED.set(version);
    Ok(())
}

#[cfg(not(routeleap_install_fixture))]
pub(super) fn recovered_version() -> Option<&'static str> {
    RECOVERED.get().copied()
}

fn hash(bytes: &[u8]) -> io::Result<[u8; 32]> {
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
fn create_link(target: &Path, link: &Path) -> io::Result<[u8; 32]> {
    let mut f = File::create_new(link)?;
    let result = shell::save_link(target, &mut f).and_then(|_| hash(&fs::read(link)?));
    drop(f);
    if result.is_err() {
        let _ = fs::remove_file(link);
    }
    result
}
fn owned_link(link: &Path, digest: &[u8]) -> io::Result<bool> {
    if !regular(link)? {
        return Ok(false);
    }
    if fs::metadata(link)?.len() > 65536 || hash(&fs::read(link)?)? != digest {
        return Err(invalid(
            "Mevcut kısayol RouteLeap'e ait değil veya değiştirilmiş",
        ));
    }
    Ok(true)
}

// A manually deployed four-file build has no installer marker. Preserve it
// verbatim outside the managed directory; never execute or delete its EXEs.
fn legacy(dir: &Path) -> io::Result<bool> {
    if !dir.try_exists()? {
        return Ok(false);
    }
    let _guard = lock_dir(dir)?;
    if regular(&dir.join(MARKER))? {
        return Ok(false);
    }
    if fs::read_dir(dir)?.count() != 4 {
        return Err(invalid("Tanınmayan kurulum klasörü"));
    }
    for (index, &(name, bytes, digest)) in FILES[..4].iter().enumerate() {
        let name = if index == 1 { "RouteLeapPacket.exe" } else { name };
        let path = dir.join(name);
        if !regular(&path)? {
            return Err(invalid("Eski paket eksik"));
        }
        if name.starts_with("WinDivert") {
            use std::io::Read;
            let mut data = Vec::with_capacity(bytes.len());
            File::open(path)?.take(bytes.len() as u64 + 1).read_to_end(&mut data)?;
            if &hash(&data)? != digest {
                return Err(invalid("Sürücü paketi farklı"));
            }
        }
    }
    Ok(true)
}

fn inspect(dir: &Path) -> io::Result<[u8; 32]> {
    inspect_install(dir, false)
}

// A v1 marker only authenticates the shortcut. A different v1 build may
// be moved intact to a dedicated backup, never deleted as a known package.
fn inspect_install(dir: &Path, preserve_v1: bool) -> io::Result<[u8; 32]> {
    let _guard = lock_dir(dir)?;
    #[cfg(not(routeleap_install_fixture))]
    scm::validate_acl(dir)?;
    let beta1 = regular(&dir.join("RouteLeapPacket.exe"))?;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if !(name == MARKER || FILES.iter().enumerate().any(|(index, &(file, _, _))|
            name == if beta1 && index == 1 { "RouteLeapPacket.exe" } else { file }))
            || !regular(&entry.path())?
        {
            return Err(invalid(
                "Klasörde tanınmayan dosyalar bulundu; değişiklik yapılmadı",
            ));
        }
        #[cfg(not(routeleap_install_fixture))]
        scm::validate_acl(&entry.path())?;
    }
    let marker = dir.join(MARKER);
    if !regular(&marker)?
        || ![(OWNER.len() + 32) as u64, (OWNER.len() + 32 + FILES.len() * 32) as u64]
            .contains(&fs::metadata(&marker)?.len())
    {
        return Err(invalid(
            "Bu klasör masaüstü kurulumuna ait değil; mevcut dosyalar korundu",
        ));
    }
    let bytes = fs::read(marker)?;
    let record = bytes
        .strip_prefix(OWNER)
        .ok_or_else(|| invalid("Kurulum kaydı geçersiz"))?;
    let digest = record.get(..32).ok_or_else(|| invalid("Kurulum kaydı eksik"))?
        .try_into().map_err(|_| invalid("Kurulum kaydı geçersiz"))?;
    if record.len() != 32 && record.len() != 32 + FILES.len() * 32 {
        return Err(invalid("Kurulum kaydı uzunluğu geçersiz"));
    }
    if preserve_v1 && record.len() != 32 {
        return Err(invalid("Kurulum kaydı değişti"));
    }
    if !preserve_v1 && record.len() > 32
        && inventory::previous(&record[32..]).is_none()
        && !FILES.iter().enumerate().all(|(index, member)| {
            &record[32 + index * 32..32 + (index + 1) * 32] == member.2
        })
    {
        return Err(invalid("Kurulum envanteri güvenilir değil / Untrusted installation inventory"));
    }
    for (index, &(name, _, current)) in FILES.iter().enumerate() {
        let name = if beta1 && index == 1 { "RouteLeapPacket.exe" } else { name };
        let expected: &[u8] = if record.len() == 32 {
            current
        } else {
            &record[32 + index * 32..32 + (index + 1) * 32]
        };
        let path = dir.join(name);
        if preserve_v1 && !name.starts_with("WinDivert") {
            continue;
        }
        if !regular(&path)? || fs::metadata(&path)?.len() > 64 * 1024 * 1024
            || hash(&fs::read(path)?)? != expected {
            return Err(invalid("Yönetilen dosya eksik veya değiştirilmiş / Managed file missing or modified"));
        }
    }
    Ok(digest)
}
fn cleanup(dir: &Path) -> io::Result<()> {
    let guard = lock_dir(dir)?;
    for name in FILES.iter().map(|m| m.0).chain(["RouteLeapPacket.exe", MARKER]) {
        let path = dir.join(name);
        if regular(&path)? {
            fs::remove_file(path)?;
        }
    }
    drop(guard);
    fs::remove_dir(dir)
}

struct Locations {
    dir: PathBuf,
    previous: PathBuf,
    link: PathBuf,
    _locks: Vec<File>,
    _exclusive: File,
}
impl Locations {
    fn acquire() -> io::Result<Self> {
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_DELETE_ON_CLOSE;
        let root = folder(&FOLDERID_ProgramFiles)?;
        let menu = folder(&FOLDERID_CommonPrograms)?;
        let mut locks = lock_tree(&root)?;
        locks.extend(lock_tree(&menu)?);
        let exclusive = OpenOptions::new()
            .write(true)
            .create_new(true)
            .share_mode(0)
            .custom_flags(FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(root.join("RouteLeap.setup.lock"))?;
        let dir = root.join("RouteLeap");
        let previous = root.join("RouteLeap.rollback");
        if journal::recover(&root, &dir, &previous)? {
            return Err(invalid("Kurtarma tamamlandı; kurulumu yeniden başlatın / Recovery completed; run setup again"));
        }
        if previous.try_exists()? {
            inspect(&previous)?;
            if dir.try_exists()? {
                return Err(invalid("Önceki kurulum korundu; kurtarma gerekli / Previous installation preserved; recovery required"));
            } else {
                fs::rename(&previous, &dir)?;
            }
        }
        Ok(Self {
            dir,
            previous,
            link: menu.join(LINK),
            _locks: locks,
            _exclusive: exclusive,
        })
    }

    // Keep the verified rollback directory through user-context panel and
    // service readiness. Uninstall instead waits for confirmed SCM deletion.
    fn replace(
        &self,
        stage: Option<&Path>,
        backup: Option<&Path>,
        trusted_previous: bool,
        verify: impl FnOnce(&Path) -> io::Result<()>,
    ) -> io::Result<()> {
        #[cfg(not(routeleap_install_fixture))]
        let mut service = scm::Registration::open(&self.dir)?;
        let journal = if let Some(staged) = stage.filter(|_| trusted_previous) {
            #[cfg(not(routeleap_install_fixture))]
            let state = service.snapshot()?;
            #[cfg(routeleap_install_fixture)]
            let state = [0; 6];
            Some(journal::Journal::begin(self.dir.parent().unwrap(), staged, &self.dir, state)?)
        } else {
            None
        };
        let stage = journal.as_ref().map(|j| j.stage.as_path()).or(stage);
        let mut saved = None;
        let mut promoted = None;
        let result = (|| {
            #[cfg(not(routeleap_install_fixture))]
            let dns_before = if trusted_previous && stage.is_some() {
                Some(crate::local_dns::snapshot()?)
            } else {
                None
            };
            #[cfg(not(routeleap_install_fixture))]
            service.pause(&self.dir, stage.is_some())?;
            #[cfg(routeleap_install_fixture)]
            if trusted_previous && stage.is_some() { fixture_failure(1)?; }
            if let Some(backup) = backup {
                wait_idle(&self.dir)?;
                fs::rename(&self.dir, backup)?;
                saved = Some(backup);
                verify(backup)?;
                if let Some(journal) = &journal {
                    journal.verify_previous(backup)?;
                }
                #[cfg(routeleap_install_fixture)]
                if trusted_previous { fixture_failure(2)?; }
            }
            if let Some(stage) = stage {
                if journal.is_some() { inspect(stage)?; }
                fs::rename(stage, &self.dir)?;
                promoted = Some(stage);
                #[cfg(routeleap_install_fixture)]
                if trusted_previous { fixture_failure(3)?; }
                #[cfg(not(routeleap_install_fixture))]
                service.activate()?;
                #[cfg(not(routeleap_install_fixture))]
                if trusted_previous {
                    super::verify_first_launch()?;
                    if dns_before.as_ref() != Some(&crate::local_dns::snapshot()?) {
                        return Err(invalid("DNS ayarları değişti; güncelleme geri alındı / DNS settings changed; update rolled back"));
                    }
                }
                #[cfg(routeleap_install_fixture)]
                if trusted_previous {
                    fixture_failure(4)?;
                    fixture_failure(6)?;
                    fixture_failure(7)?;
                }
                if let Some(journal) = &journal {
                    journal.commit()?;
                }
                #[cfg(routeleap_install_fixture)]
                if trusted_previous { fixture_failure(5)?; }
                #[cfg(not(routeleap_install_fixture))]
                if trusted_previous {
                    super::finish_first_launch(true)?;
                }
            } else {
                #[cfg(not(routeleap_install_fixture))]
                service.delete()?;
            }
            Ok(())
        })();
        if result.is_err() {
            if let Some(journal) = &journal {
                journal.uncommit()?;
            }
            if let Some(stage) = promoted {
                #[cfg(not(routeleap_install_fixture))]
                if trusted_previous {
                    super::finish_first_launch(false)?;
                }
                #[cfg(not(routeleap_install_fixture))]
                service.undo_activation()?;
                wait_idle(&self.dir)?;
                fs::rename(&self.dir, stage)?;
            }
            if let Some(backup) = saved {
                if trusted_previous {
                    inspect(backup)?;
                    if let Some(journal) = &journal {
                        journal.verify_previous(backup)?;
                    }
                }
                fs::rename(backup, &self.dir)?;
            }
            #[cfg(not(routeleap_install_fixture))]
            service.restore(promoted.is_some(), trusted_previous)?;
            #[cfg(not(routeleap_install_fixture))]
            if trusted_previous && saved.is_some() {
                record_recovered(&self.dir)?;
            }
            if let Some(journal) = journal {
                journal.remove()?;
            }
            return result;
        }
        if let Some(journal) = journal {
            if self.previous.try_exists()? {
                inspect(&self.previous)?;
                wait_idle(&self.previous)?;
                cleanup(&self.previous)?;
            }
            journal.remove()?;
        }
        result
    }
}

#[cfg(routeleap_install_fixture)]
static FIXTURE_FAILURE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

#[cfg(routeleap_install_fixture)]
pub(super) fn fixture_set_failure(phase: u8) {
    FIXTURE_FAILURE.store(phase, std::sync::atomic::Ordering::SeqCst);
}

#[cfg(routeleap_install_fixture)]
fn fixture_failure(phase: u8) -> io::Result<()> {
    if FIXTURE_FAILURE.compare_exchange(phase, 0, std::sync::atomic::Ordering::SeqCst,
        std::sync::atomic::Ordering::SeqCst).is_ok() {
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

pub(super) fn install() -> io::Result<()> {
    let p = Locations::acquire()?;
    let migrate = legacy(&p.dir)?;
    let preserve_v1 = !migrate && p.dir.try_exists()?
        && fs::symlink_metadata(p.dir.join(MARKER))?.len() == (OWNER.len() + 32) as u64;
    let beta1 = !migrate && p.dir.try_exists()? && regular(&p.dir.join("RouteLeapPacket.exe"))?;
    let backup = if migrate {
        p.dir.with_file_name("RouteLeap.pre-desktop")
    } else if preserve_v1 {
        p.dir.with_file_name("RouteLeap.pre-manifest")
    } else if beta1 {
        p.dir.with_file_name("RouteLeap.pre-beta2")
    } else {
        p.previous.clone()
    };
    if (migrate || preserve_v1 || beta1) && backup.try_exists()? {
        return Err(invalid("Eski yedeğin üzerine yazılamaz"));
    }
    let old = (!migrate && p.dir.try_exists()?)
        .then(|| inspect_install(&p.dir, preserve_v1))
        .transpose()?;
    let existing_link = if let Some(digest) = old {
        owned_link(&p.link, &digest)?
    } else {
        if regular(&p.link)? {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        false
    };
    let stage = p
        .dir
        .with_file_name(format!("RouteLeap.stage-{}", std::process::id()));
    #[cfg(routeleap_install_fixture)]
    fs::create_dir(&stage)?;
    #[cfg(not(routeleap_install_fixture))]
    scm::create_stage(&stage)?;
    let mut new_link = false;
    let result = (|| {
        let guard = lock_dir(&stage)?;
        for &(name, data, digest) in FILES {
            if &hash(data)? != digest {
                return Err(invalid("Kurulum paketi bozuk"));
            }
            let path = stage.join(name);
            #[cfg(routeleap_install_fixture)]
            if name == "RouteLeapService.exe" { fixture_failure(8)?; }
            create(&path, data)?;
            if &hash(&fs::read(path)?)? != digest {
                return Err(invalid("Yazılan dosya doğrulanamadı"));
            }
        }
        let digest = if existing_link {
            old.unwrap()
        } else {
            let digest = create_link(&p.dir.join("RouteLeap.exe"), &p.link)?;
            new_link = true;
            digest
        };
        let mut record = Vec::with_capacity(OWNER.len() + 32 + FILES.len() * 32);
        record.extend_from_slice(OWNER);
        record.extend_from_slice(&digest);
        for &(_, _, hash) in FILES {
            record.extend_from_slice(hash);
        }
        create(&stage.join(MARKER), &record)?;
        drop(guard);
        let previous = (old.is_some() || migrate).then_some(backup.as_path());
        p.replace(Some(&stage), previous, old.is_some() && !preserve_v1 && !beta1, |saved| {
            if migrate {
                if !legacy(saved)? {
                    return Err(invalid("Eski kurulum doğrulanamadı"));
                }
            } else if Some(inspect_install(saved, preserve_v1)?) != old {
                return Err(invalid("Kurulum kaydı değişti"));
            }
            Ok(())
        })
    })();
    if result.is_err() {
        if new_link {
            let _ = fs::remove_file(&p.link);
        }
        let _ = cleanup(&stage);
    }
    result
}

pub(super) fn remove(erase_backups: bool) -> io::Result<()> {
    let p = Locations::acquire()?;
    let backups = [
        p.dir.with_file_name("RouteLeap.pre-desktop"),
        p.dir.with_file_name("RouteLeap.pre-manifest"),
        p.dir.with_file_name("RouteLeap.pre-beta2"),
    ];
    let check_backup = |path: &Path| -> io::Result<()> {
        if path == backups[0] {
            if !legacy(path)? {
                return Err(invalid("Eski RouteLeap yedeği doğrulanamadı"));
            }
        } else {
            inspect_install(path, path == backups[1])?;
        }
        Ok(())
    };
    if erase_backups {
        for path in &backups {
            if path.try_exists()? {
                check_backup(path)?;
                wait_idle(path)?;
            }
        }
    }
    let installed = p.dir.try_exists()?;
    let digest = installed.then(|| inspect(&p.dir)).transpose()?;
    let linked = match digest {
        Some(digest) => owned_link(&p.link, &digest)?,
        None => false,
    };
    p.replace(None, installed.then_some(&p.previous), true, |saved| {
        let verified = inspect(saved)?;
        if Some(verified) != digest {
            return Err(invalid("Kurulum kaydı değişti"));
        }
        if owned_link(&p.link, &verified)? != linked {
            return Err(invalid("Kısayol değişti"));
        }
        Ok(())
    })?;
    if installed && let Err(e) = cleanup(&p.previous) {
        return Err(io::Error::new(
            e.kind(),
            format!("Kaldırma kısmen tamamlandı; kalan yönetilen dosyalar RouteLeap.rollback içinde korundu: {e}"),
        ));
    }
    if linked {
        fs::remove_file(&p.link)?;
    }
    if erase_backups {
        for path in &backups {
            // The legacy and pre-manifest layouts do not authenticate their
            // executable bytes. Even an explicit uninstall must preserve them.
            if path != &backups[0] && path != &backups[1] && path.try_exists()? {
                let guard = lock_dir(path)?;
                check_backup(path)?;
                drop(guard);
                cleanup(path)?;
            }
        }
    }
    if p.dir.try_exists()? || p.previous.try_exists()? || (linked && p.link.try_exists()?) {
        return Err(invalid("Kaldırma doğrulanamadı"));
    }
    Ok(())
}

fn trial_directory(name: &str) -> bool {
    let mut parts = name.split('-');
    matches!(parts.next(), Some("Trial"))
        && matches!(parts.next(), Some("Chrome" | "Brave" | "Edge" | "Firefox"))
        && parts.next().is_some_and(|s| s.len() == 13 && s.bytes().all(|b| b.is_ascii_digit()))
        && parts.next().is_some_and(|s| s.parse::<u16>().is_ok_and(|port| port != 0))
        && parts.next().is_none()
}

fn store_file(name: &str, erase: bool) -> bool {
    // Even "keep profiles" ends this installation's session. Never restore
    // an old connect request from disk after a later reinstall.
    if matches!(name, "intent.lock" | "events.lock") {
        return true;
    }
    if erase && matches!(name, "profiles.lock" | "profiles-enrolled-025.dat"
        | "profiles-before-025.dat" | "updates.json") {
        return true;
    }
    let file = if let Some(stem) = name.strip_suffix(".tmp") {
        let Some((prefix, sequence)) = stem.rsplit_once('-') else { return false };
        let Some((file, process)) = prefix.rsplit_once('-') else { return false };
        let decimal = |s: &str| {
            (s == "0" || !s.starts_with('0')) && s.bytes().all(|b| b.is_ascii_digit())
                && s.parse::<u32>().is_ok()
        };
        if process == "0" || !decimal(process) || !decimal(sequence) {
            return false;
        }
        file
    } else {
        name
    };
    matches!(file, "intent.dat" | "events.dat")
        || erase && matches!(file, "profiles.dat" | "filters.dat" | "direct.dat" | "hints.dat"
            | "rules.dat" | "rules-v2.dat")
}


// Never recurse through the user-data root: it may contain an original import
// or unrelated files. Only legacy per-run browser directories are disposable.
pub(super) fn remove_user_data(erase: bool, base: &Path) -> io::Result<bool> {
    let _parents = lock_tree(base)?;
    let dir = base.join("RouteLeap");
    if !dir.try_exists()? {
        return Ok(true);
    }
    let guard = lock_dir(&dir)?;
    let mut owned = Vec::new();
    let mut retained = false;
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let filename = entry.file_name();
        let name = filename.to_str().unwrap_or_default();
        let path = entry.path();
        if store_file(name, erase) && regular(&path)? {
            owned.push((path, false));
        } else if erase && trial_directory(name) {
            lock_dir(&path)?;
            owned.push((path, true));
        } else {
            retained = true;
        }
    }
    for (path, directory) in owned {
        if directory {
            fs::remove_dir_all(path)?;
        } else {
            fs::remove_file(path)?;
        }
    }
    drop(guard);
    if erase && !retained {
        fs::remove_dir(dir)?;
    }
    Ok(erase && !retained)
}

pub(super) fn desktop_shortcut(enable: bool, desktop: &Path, local_app_data: &Path) -> io::Result<()> {
    let _locks = lock_tree(desktop)?;
    let _local_locks = lock_tree(local_app_data)?;
    let link = desktop.join(LINK);
    let record = local_app_data.join("RouteLeap.desktop.sha256");
    if regular(&record)? {
        if fs::metadata(&record)?.len() != 32 {
            return Err(invalid("Kısayol kaydı geçersiz"));
        }
        if owned_link(&link, &fs::read(&record)?)? {
            if enable {
                return Ok(());
            }
            fs::remove_file(&link)?;
        }
        fs::remove_file(&record)?;
    }
    if enable {
        let target = folder(&FOLDERID_ProgramFiles)?
            .join("RouteLeap")
            .join("RouteLeap.exe");
        let digest = create_link(&target, &link)?;
        if let Err(e) = create(&record, &digest) {
            let _ = fs::remove_file(link);
            return Err(e);
        }
    }
    Ok(())
}
