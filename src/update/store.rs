// SPDX-License-Identifier: AGPL-3.0-only
use super::{Cache, Feed, Listing, MAX_SETUP, Release, http};
use crate::paths::{folder, hr, invalid, lock_dir, lock_tree, wide};
use ring::{
    digest,
    rand::{SecureRandom, SystemRandom},
};
use serde_json::{Value, json};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read},
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    ptr::null,
};
use windows_sys::{
    Win32::{
        Foundation::WAIT_OBJECT_0,
        Storage::FileSystem::{
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
            MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
        },
        System::{
            Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize},
            Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject},
        },
        UI::{
            Shell::{
                FOLDERID_System, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
                ShellExecuteExW,
            },
            WindowsAndMessaging::SW_HIDE,
        },
    },
    core::w,
};

const CACHE: &str = "updates.json";

fn directory(base: &Path, name: &str) -> io::Result<(PathBuf, Vec<File>)> {
    let mut locks = lock_tree(base)?;
    let dir = base.join(name);
    if let Err(e) = fs::create_dir(&dir)
        && e.kind() != io::ErrorKind::AlreadyExists
    {
        return Err(e);
    }
    locks.push(lock_dir(&dir)?);
    Ok((dir, locks))
}

fn exclusive(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

fn pin(path: &Path, limit: u64) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || meta.len() == 0
        || meta.len() > limit
    {
        return Err(invalid("Unsafe update file"));
    }
    Ok(file)
}

fn nonce() -> io::Result<u128> {
    let mut bytes = [0; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| io::Error::other("Randomness unavailable"))?;
    Ok(u128::from_le_bytes(bytes))
}

pub(super) fn load(feed: &Feed) -> io::Result<Cache> {
    let (dir, _locks) = directory(&feed.base, "RouteLeap")?;
    let file = match pin(&dir.join(CACHE), 4096) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Cache::default()),
        result => result?,
    };
    let data: Value = serde_json::from_reader(file)?;
    let mut cache = Cache {
        beta: data["beta"] == true,
        ..Cache::default()
    };
    if data["repo"] == feed.repo {
        cache.attempted = data["attempted"].as_u64().unwrap_or_default();
        if let Some(list) = data["listing"].as_object() {
            let tag = |field: &str| {
                list.get(field)
                    .and_then(Value::as_str)
                    .and_then(Release::parse)
            };
            cache.listing = Some(Listing {
                stable: tag("stable").filter(|r| !r.is_beta()),
                beta: tag("beta").filter(Release::is_beta),
                etag: list
                    .get("etag")
                    .and_then(Value::as_str)
                    .filter(|s| http::valid_etag(s))
                    .map(str::to_owned),
            });
        }
    }
    Ok(cache)
}

pub(super) fn save(feed: &Feed, cache: &Cache) -> io::Result<()> {
    let (dir, _locks) = directory(&feed.base, "RouteLeap")?;
    let listing = cache.listing.as_ref().map(|list| {
        json!({
            "etag": list.etag,
            "stable": list.stable.as_ref().map(|r| &r.tag),
            "beta": list.beta.as_ref().map(|r| &r.tag),
        })
    });
    let data = json!({"repo": feed.repo, "beta": cache.beta, "attempted": cache.attempted, "listing": listing});
    let temp = dir.join(format!(
        "{CACHE}-{}-{}.tmp",
        std::process::id(),
        nonce()? as u64
    ));
    let mut output = exclusive(&temp)?;
    let result = (|| {
        serde_json::to_writer(&mut output, &data)?;
        output.sync_all()?;
        drop(output);
        let from = wide(temp.as_os_str());
        let to = wide(dir.join(CACHE).as_os_str());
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
        let _ = fs::remove_file(temp);
    }
    result
}

pub(super) fn stage(
    feed: &Feed,
    name: &str,
    expected: [u8; 32],
    download: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    // Use a fresh directory, not a shared Downloads folder or an inherited TEMP
    // override. Setup normally closes the desktop; any orphan belongs in Temp.
    let (temp, _locks) = directory(&feed.base, "Temp")?;
    let dir = temp.join(format!("RouteLeap-{:032x}", nonce()?));
    fs::create_dir(&dir)?;
    let guard = lock_dir(&dir)?;
    let path = dir.join(name);
    let mut output = exclusive(&path)?;
    let result = (|| {
        download(&mut output)?;
        output.sync_all()?;
        drop(output);
        // The writable handle cannot be kept across image creation. Verify the
        // actual bytes *after* reopening without write/delete sharing. Every
        // ancestor and this exact file remain pinned through runas and wait.
        let mut input = pin(&path, MAX_SETUP as u64)?;
        let mut hash = digest::Context::new(&digest::SHA256);
        let mut buf = [0u8; 32 * 1024];
        loop {
            let read = input.read(&mut buf)?;
            if read == 0 {
                break;
            }
            hash.update(&buf[..read]);
        }
        if hash.finish().as_ref() != expected {
            return Err(invalid("Update hash mismatch"));
        }
        let launch = elevate;
        launch(&path)
    })();
    let _ = fs::remove_file(&path);
    drop(guard);
    let _ = fs::remove_dir(dir);
    result
}

pub(super) fn elevate(path: &Path) -> io::Result<()> {
    let exe = wide(path.as_os_str());
    let cwd = wide(folder(&FOLDERID_System)?.as_os_str());
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: w!("runas"),
        lpFile: exe.as_ptr(),
        lpParameters: w!("--setup-update"),
        lpDirectory: cwd.as_ptr(),
        nShow: SW_HIDE,
        ..Default::default()
    };
    unsafe {
        hr(CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32))?;
        let started = ShellExecuteExW(&mut info);
        let start_error = (started == 0).then(io::Error::last_os_error);
        CoUninitialize();
        if let Some(error) = start_error {
            return Err(if error.raw_os_error() == Some(1223) {
                io::ErrorKind::Interrupted.into()
            } else {
                io::ErrorKind::PermissionDenied.into()
            });
        }
        if info.hProcess.is_null() {
            return Err(io::Error::other(
                "Kurulum işlemi alınamadı / Setup process unavailable",
            ));
        }
        let child = OwnedHandle::from_raw_handle(info.hProcess);
        let mut code = 1;
        if WaitForSingleObject(child.as_raw_handle(), INFINITE) != WAIT_OBJECT_0
            || GetExitCodeProcess(child.as_raw_handle(), &mut code) == 0
            || code != 0
        {
            return Err(io::Error::other("Setup failed"));
        }
    }
    Ok(())
}
