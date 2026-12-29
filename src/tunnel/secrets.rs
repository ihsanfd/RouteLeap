// SPDX-License-Identifier: AGPL-3.0-only
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{
    fmt, io, ptr,
    sync::atomic::{Ordering, compiler_fence},
};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    },
};

pub(super) struct Sensitive<T: AsMut<[u8]>>(pub(super) T);

impl<T: AsMut<[u8]>> Drop for Sensitive<T> {
    fn drop(&mut self) {
        for byte in self.0.as_mut() {
            // SAFETY: exclusive access to each initialized byte until drop returns.
            unsafe { ptr::write_volatile(byte, 0) };
        }
        compiler_fence(Ordering::SeqCst);
    }
}

pub(super) type KeyBytes = Sensitive<[u8; 32]>;

impl fmt::Debug for KeyBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

impl KeyBytes {
    pub(super) fn decode(text: &str) -> io::Result<Self> {
        let mut key = Sensitive([0; 32]);
        if text.len() != 44
            || !matches!(STANDARD.decode_slice(text, &mut key.0), Ok(32))
            || key.0 == [0; 32]
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid WireGuard key",
            ));
        }
        Ok(key)
    }
}

// Keep the DPAPI allocation under one owner, including on validation errors.
#[derive(Default)]
struct Output(CRYPT_INTEGER_BLOB);

impl Output {
    fn bytes(&mut self) -> &mut [u8] {
        if self.0.pbData.is_null() {
            return &mut [];
        }
        // SAFETY: DPAPI owns cbData bytes until LocalFree, borrowed only here.
        unsafe { std::slice::from_raw_parts_mut(self.0.pbData, self.0.cbData as usize) }
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        if !self.0.pbData.is_null() {
            drop(Sensitive(self.bytes()));
            // SAFETY: this is the original DPAPI allocation, released exactly once.
            unsafe { LocalFree(self.0.pbData.cast()) };
        }
    }
}

#[cfg(feature = "desktop")]
thread_local! {
    static SHELL_STOP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Only the synchronous intent transaction can borrow this authorization.
/// It neither opens the profile store nor changes packet/service admission.
#[cfg(feature = "desktop")]
pub(super) fn shell_stop(base: &std::path::Path) -> io::Result<()> {
    crate::automatic::shell_storage(base).ok_or(io::ErrorKind::PermissionDenied)?;
    let _tree = crate::paths::lock_tree(base)?;
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) { SHELL_STOP.set(false); }
    }
    if SHELL_STOP.replace(true) { return Err(io::ErrorKind::WouldBlock.into()); }
    let _reset = Reset;
    super::profiles::record_stop(base)
}

fn storage_principal() -> bool {
    #[cfg(feature = "desktop")]
    if SHELL_STOP.get() { return true; }
    crate::automatic::standard_user()
}

fn user_scope(interactive: bool) -> io::Result<()> {
    interactive.then_some(()).ok_or(io::ErrorKind::PermissionDenied.into())
}

pub(super) fn protect(bytes: &mut [u8]) -> io::Result<Vec<u8>> {
    user_scope(storage_principal())?;
    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(bytes.len()).map_err(|_| io::ErrorKind::InvalidInput)?,
        pbData: bytes.as_mut_ptr(),
    };
    let mut out = Output::default();
    if unsafe {
        CryptProtectData(
            &input,
            ptr::null(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out.0,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(out.bytes().to_vec())
}

pub(super) fn unprotect(bytes: &[u8], max: usize) -> io::Result<Sensitive<Vec<u8>>> {
    user_scope(storage_principal())?;
    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(bytes.len()).map_err(|_| io::ErrorKind::InvalidInput)?,
        pbData: bytes.as_ptr().cast_mut(),
    };
    let mut out = Output::default();
    if unsafe {
        CryptUnprotectData(
            &input,
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out.0,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if out.bytes().len() > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "profile store too large",
        ));
    }
    Ok(Sensitive(out.bytes().to_vec()))
}

pub(super) struct ProtectedKey(Vec<u8>);

impl fmt::Debug for ProtectedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

impl ProtectedKey {
    pub(super) fn import(encoded: &str) -> io::Result<Self> {
        let mut key = KeyBytes::decode(encoded)?;
        protect(&mut key.0).map(Self)
    }

    pub(super) fn open(&self) -> io::Result<KeyBytes> {
        let plaintext = unprotect(&self.0, 32)?;
        let bytes = plaintext.0.as_slice();
        if bytes.len() != 32 || bytes == [0; 32] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid protected key",
            ));
        }
        let mut key = Sensitive([0; 32]);
        key.0.copy_from_slice(bytes);
        Ok(key)
    }
}
