// SPDX-License-Identifier: AGPL-3.0-only
//! Common trust boundary for the unelevated Settings button and elevated setup.
#[path = "installation/registration.rs"]
pub(crate) mod registration;

use crate::paths::{folder, invalid, lock_tree, wide};
use std::{
    fs::{File, OpenOptions},
    io::{self, Read},
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    ptr::null_mut,
};
use windows_sys::{
    Win32::{
        Foundation::LocalFree,
        Storage::FileSystem::{FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ},
        UI::Shell::FOLDERID_ProgramFiles,
    },
    core::w,
};

pub(crate) fn directory() -> io::Result<PathBuf> {
    Ok(folder(&FOLDERID_ProgramFiles)?.join("RouteLeap.Maintenance"))
}

// Only the digest contributes to the leaf name. Never interpret a command,
// version, relative path or environment expansion from the registry.
pub(crate) fn image(dir: &Path, digest: &[u8; 32]) -> PathBuf {
    use std::fmt::Write;
    let mut name = String::with_capacity(84);
    name.push_str("RouteLeap-Setup-");
    for byte in digest {
        write!(name, "{byte:02x}").unwrap();
    }
    name.push_str(".exe");
    dir.join(name)
}

pub(crate) fn pin(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new().read(true).share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || !(1..=256 * 1024 * 1024).contains(&meta.len())
    {
        return Err(invalid("Unsafe maintenance image"));
    }
    Ok(file)
}

pub(crate) fn digest(file: &mut File) -> io::Result<[u8; 32]> {
    let mut hash = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buffer = [0u8; 32 * 1024];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 { break; }
        hash.update(&buffer[..n]);
    }
    Ok(hash.finish().as_ref().try_into().unwrap())
}

pub(crate) fn verified(path: &Path, expected: &[u8; 32]) -> io::Result<File> {
    let mut file = pin(path)?;
    validate_acl(path)?;
    if digest(&mut file)? != *expected {
        return Err(invalid("Maintenance image changed"));
    }
    Ok(file)
}

pub(crate) fn registered() -> io::Result<(PathBuf, Vec<File>)> {
    let dir = directory()?;
    let mut locks = lock_tree(&dir)?;
    validate_acl(&dir)?;
    let record = registration::read(&dir)?.ok_or(io::ErrorKind::NotFound)?;
    if record.version != env!("CARGO_PKG_VERSION") {
        return Err(invalid("Maintenance package version mismatch"));
    }
    let path = image(&dir, &record.digest);
    locks.push(verified(&path, &record.digest)?);
    Ok((path, locks))
}

#[cfg(not(routeleap_setup))]
pub(crate) fn open() -> io::Result<()> {
    use std::{os::windows::io::{FromRawHandle, OwnedHandle}, ptr::null};
    use windows_sys::Win32::{
        Foundation::ERROR_CANCELLED,
        System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize},
        UI::{
            Shell::{FOLDERID_System, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SEE_MASK_FLAG_NO_UI,
                SHELLEXECUTEINFOW, ShellExecuteExW},
            WindowsAndMessaging::SW_SHOWNORMAL,
        },
    };
    if !routeleap::automatic::standard_user() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let (path, _pins) = registered()?;
    let exe = wide(path.as_os_str());
    let cwd = wide(folder(&FOLDERID_System)?.as_os_str());
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
        lpVerb: w!("runas"),
        lpFile: exe.as_ptr(),
        lpParameters: w!("--maintenance"),
        lpDirectory: cwd.as_ptr(),
        nShow: SW_SHOWNORMAL,
        ..Default::default()
    };
    unsafe {
        crate::paths::hr(CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32))?;
        let error = (ShellExecuteExW(&mut info) == 0).then(io::Error::last_os_error);
        CoUninitialize();
        if let Some(error) = error {
            return Err(if error.raw_os_error() == Some(ERROR_CANCELLED as i32) {
                io::ErrorKind::Interrupted.into()
            } else { error });
        }
        if info.hProcess.is_null() {
            return Err(io::Error::other("Maintenance process unavailable"));
        }
        // Setup may need to close this very panel; never wait for exit here.
        drop(OwnedHandle::from_raw_handle(info.hProcess));
    }
    Ok(())
}

// Shared with the service installer. Reject writable grants outside SYSTEM and
// Administrators, and check individual files as well as the protected parent.
pub(crate) fn validate_acl(path: &Path) -> io::Result<()> {
    use std::ffi::c_void;
    use windows_sys::Win32::Security::{
        ACL,
        Authorization::{ConvertStringSidToSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT},
        DACL_SECURITY_INFORMATION, EqualSid, GetAce, OWNER_SECURITY_INFORMATION,
    };

    struct Local(*mut c_void);
    impl Drop for Local {
        fn drop(&mut self) {
            if !self.0.is_null() { unsafe { LocalFree(self.0); } }
        }
    }
    fn sid(text: *const u16) -> io::Result<Local> {
        let mut value = null_mut();
        if unsafe { ConvertStringSidToSidW(text, &mut value) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Local(value))
    }
    let system = sid(w!("S-1-5-18"))?;
    let admins = sid(w!("S-1-5-32-544"))?;
    let users = sid(w!("S-1-5-32-545"))?;
    let mut owner = null_mut();
    let mut acl: *mut ACL = null_mut();
    let mut descriptor = null_mut();
    let status = unsafe {
        GetNamedSecurityInfoW(
            wide(path.as_os_str()).as_ptr(), SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner, null_mut(), &mut acl, null_mut(), &mut descriptor,
        )
    };
    let _descriptor = Local(descriptor);
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let denied = || invalid("Kurulum izinleri güvenilir değil / Untrusted installation permissions");
    if owner.is_null() || acl.is_null()
        || (unsafe { EqualSid(owner, system.0) } == 0 && unsafe { EqualSid(owner, admins.0) } == 0)
    {
        return Err(denied());
    }
    let mut seen = 0u8;
    for index in 0..unsafe { (*acl).AceCount } as u32 {
        let mut ace: *mut c_void = null_mut();
        if unsafe { GetAce(acl, index, &mut ace) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let raw = ace.cast::<u8>();
        if unsafe { *raw } != 0 { return Err(denied()); }
        let mask = unsafe { std::ptr::read_unaligned(raw.add(4).cast::<u32>()) };
        let principal = unsafe { raw.add(8).cast::<c_void>() };
        if unsafe { EqualSid(principal, system.0) } != 0 {
            seen |= 1;
        } else if unsafe { EqualSid(principal, admins.0) } != 0 {
            seen |= 2;
        } else if unsafe { EqualSid(principal, users.0) } != 0 {
            if mask & 0x500d_0156 != 0 { return Err(denied()); }
            seen |= 4;
        } else {
            return Err(denied());
        }
    }
    if seen != 7 { return Err(denied()); }
    Ok(())
}
