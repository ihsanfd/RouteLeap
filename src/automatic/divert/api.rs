// SPDX-License-Identifier: AGPL-3.0-only
//! WinDivert 2.2 x64 ABI. Packet lanes never install or search by name.
#[path = "temporary.rs"]
mod temporary;
use crate::automatic::{driver_evidence, watchdog};
use crate::paths::{folder, lock_tree};
use std::{
    ffi::{CStr, OsString},
    fs::{File, OpenOptions},
    io::{self, Read, Seek, SeekFrom},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    ptr::{null, null_mut},
};
pub(in crate::automatic) use temporary::{TemporaryDriver, require_absent};
use windows_sys::Win32::{
    Foundation::{ERROR_IO_PENDING, ERROR_NO_DATA, HANDLE, INVALID_HANDLE_VALUE},
    Security::{
        Cryptography::{BCRYPT_SHA256_ALG_HANDLE, BCryptHash},
        WinTrust::{
            WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
            WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_DISABLE_MD2_MD4,
            WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY,
            WTD_UI_NONE, WinVerifyTrustEx,
        },
    },
    Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
        GetFinalPathNameByHandleW, VOLUME_NAME_NT,
    },
    System::{
        IO::{GetOverlappedResult, OVERLAPPED},
        LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
        ProcessStatus::{EnumDeviceDrivers, GetDeviceDriverBaseNameW, GetDeviceDriverFileNameW},
        Threading::{CreateEventW, ResetEvent, SetEvent},
    },
    UI::Shell::FOLDERID_ProgramFiles,
};

pub(super) const MAX: usize = 65535 + 40;
const NO_INSTALL: u64 = 16;
const SNIFF_RECEIVE: u64 = 1 | 4;
const DLL_DIGEST: [u8; 32] = [
    0xc1, 0xe0, 0x60, 0xee, 0x19, 0x44, 0x4a, 0x25, 0x9b, 0x21, 0x62, 0xf8, 0xaf, 0x0f, 0x3f, 0xe8,
    0xc4, 0x42, 0x8a, 0x1c, 0x6f, 0x69, 0x4d, 0xce, 0x20, 0xde, 0x19, 0x4a, 0xc8, 0xd7, 0xd9, 0xa2,
];
const SYS_DIGEST: [u8; 32] = [
    0x8d, 0xa0, 0x85, 0x33, 0x27, 0x82, 0x70, 0x8d, 0x87, 0x67, 0xbc, 0xac, 0xe5, 0x32, 0x7a, 0x6e,
    0xc7, 0x28, 0x3c, 0x17, 0xcf, 0xb8, 0x5e, 0x40, 0xb0, 0x3c, 0xd2, 0x32, 0x3a, 0x90, 0xdd, 0xc2,
];

fn pinned(mut file: &File, expected: &[u8; 32], limit: u64) -> io::Result<()> {
    let mut data = Vec::new();
    file.take(limit + 1).read_to_end(&mut data)?;
    file.seek(SeekFrom::Start(0))?;
    let mut digest = [0; 32];
    if data.len() as u64 > limit
        || unsafe {
            BCryptHash(
                BCRYPT_SHA256_ALG_HANDLE,
                null(),
                0,
                data.as_ptr(),
                data.len() as u32,
                digest.as_mut_ptr(),
                32,
            )
        } != 0
        || &digest != expected
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Unapproved packet component",
        ));
    }
    Ok(())
}

// WTD_CHOICE_FILE verifies the embedded signature, not a catalog. URL retrieval
// is cache-only; missing trust or revocation information is not fetched.
fn signer_digest(state: HANDLE) -> Option<[u8; 32]> {
    use windows_sys::Win32::Security::WinTrust::{
        WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData,
    };
    if state.is_null() {
        return None;
    }
    // Inspect the actual trusted leaf, not an arbitrary certificate in the PE.
    // All pointers are owned by the provider until WTD_STATEACTION_CLOSE.
    unsafe {
        let data = WTHelperProvDataFromStateData(state);
        if data.is_null() {
            return None;
        }
        let signer = WTHelperGetProvSignerFromChain(data, 0, 0, 0);
        if signer.is_null() {
            return None;
        }
        let cert = WTHelperGetProvCertFromChain(signer, 0)
            .as_ref()
            .and_then(|c| c.pCert.as_ref())?;
        let mut digest = [0; 32];
        (BCryptHash(
            BCRYPT_SHA256_ALG_HANDLE,
            null(),
            0,
            cert.pbCertEncoded,
            cert.cbCertEncoded,
            digest.as_mut_ptr(),
            32,
        ) == 0).then_some(digest)
    }
}

fn signed(path: &Path, file: &File, signer: Option<&[u8; 32]>) -> io::Result<()> {
    let actual = publisher(path, file)?;
    if signer.is_some_and(|pin| actual.as_ref() != Some(pin)) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

pub(crate) fn publisher(path: &Path, file: &File) -> io::Result<Option<[u8; 32]>> {
    let name: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: name.as_ptr(),
        hFile: file.as_raw_handle(),
        ..Default::default()
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut info },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL
            | WTD_DISABLE_MD2_MD4
            | WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let trusted = unsafe { WinVerifyTrustEx(INVALID_HANDLE_VALUE, &mut action, &mut data) } == 0;
    let leaf = if trusted { signer_digest(data.hWVTStateData) } else { None };
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe { WinVerifyTrustEx(INVALID_HANDLE_VALUE, &mut action, &mut data) };
    if !trusted {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Packet component signature not trusted offline",
        ));
    }
    Ok(leaf)
}

// PSAPI is a read-only snapshot, not an attestation of kernel memory. A driver
// might have been loaded from older bytes at the same path, or change after the
// snapshot. The locked, pinned disk image therefore does not prove loaded bytes.
// Only a completely masked inventory may use independent load evidence.
// Never downgrade a partial inventory, lookup error or observed mismatch.
fn loaded_driver(
    file: &File,
    path: &Path,
    fresh_load: Option<&driver_evidence::Service>,
) -> io::Result<()> {
    let denied = || {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Loaded WinDivert identity unavailable or unapproved",
        )
    };
    let mut expected = vec![0u16; 32768];
    let len = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle(),
            expected.as_mut_ptr(),
            expected.len() as u32,
            VOLUME_NAME_NT,
        )
    } as usize;
    if len == 0 || len >= expected.len() {
        return Err(denied());
    }
    expected.truncate(len);
    let expected = OsString::from_wide(&expected);
    let mut dos = OsString::from(r"\??\");
    dos.push(path);

    let mut bases = vec![null_mut(); 16384];
    let mut needed = 0u32;
    let bytes = (bases.len() * size_of::<*mut std::ffi::c_void>()) as u32;
    if unsafe { EnumDeviceDrivers(bases.as_mut_ptr(), bytes, &mut needed) } == 0
        || needed == 0
        || needed > bytes
        || !(needed as usize).is_multiple_of(size_of::<*mut std::ffi::c_void>())
    {
        return Err(denied());
    }
    bases.truncate(needed as usize / size_of::<*mut std::ffi::c_void>());
    if driver_evidence::masked(&bases) {
        // Only a fresh, serialized absent -> running transition with the
        // locked vendor DLL, SYS, exact SCM image and live device qualifies.
        if let Some(service) = fresh_load {
            return service
                .running(path.to_str().ok_or_else(denied)?, true)
                .ok_or_else(denied);
        }
        return driver_evidence::verify(path, &SYS_DIGEST).ok_or_else(denied);
    }
    let mut matches = 0;
    let mut name = vec![0u16; 32768];
    let expected_name = b"WinDivert64.sys";
    for base in bases {
        if base.is_null() {
            return Err(denied());
        }
        let n = unsafe { GetDeviceDriverBaseNameW(base, name.as_mut_ptr(), name.len() as u32) }
            as usize;
        if n == 0 || n >= name.len() - 1 {
            return Err(denied());
        }
        if n != expected_name.len()
            || !name[..n]
                .iter()
                .zip(expected_name)
                .all(|(&c, b)| u8::try_from(c).is_ok_and(|x| x.eq_ignore_ascii_case(b)))
        {
            continue;
        }
        matches += 1;
        let n = unsafe { GetDeviceDriverFileNameW(base, name.as_mut_ptr(), name.len() as u32) }
            as usize;
        if n == 0 || n >= name.len() - 1 {
            return Err(denied());
        }
        let loaded = OsString::from_wide(&name[..n]);
        if !loaded.eq_ignore_ascii_case(&expected) && !loaded.eq_ignore_ascii_case(&dos) {
            return Err(denied());
        }
    }
    if matches != 1 {
        return Err(denied());
    }
    Ok(())
}

// Checking a Program Files prefix alone is insufficient. Ask Windows for
// the unelevated controller's effective rights without opening for write.
fn require_protected(paths: &[&Path]) -> io::Result<()> {
    use windows_sys::Win32::{
        Security::{
            AccessCheck, DACL_SECURITY_INFORMATION, DuplicateToken, GENERIC_MAPPING,
            GROUP_SECURITY_INFORMATION, GetFileSecurityW, OWNER_SECURITY_INFORMATION,
            SecurityIdentification, TOKEN_DUPLICATE, TOKEN_QUERY,
        },
        Storage::FileSystem::{
            DELETE, FILE_ALL_ACCESS, FILE_APPEND_DATA, FILE_DELETE_CHILD, FILE_GENERIC_EXECUTE,
            FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA,
            FILE_WRITE_EA, WRITE_DAC, WRITE_OWNER,
        },
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };
    const MAXIMUM_ALLOWED: u32 = 0x02000000;
    let mapping = GENERIC_MAPPING {
        GenericRead: FILE_GENERIC_READ,
        GenericWrite: FILE_GENERIC_WRITE,
        GenericExecute: FILE_GENERIC_EXECUTE,
        GenericAll: FILE_ALL_ACCESS,
    };
    let mut raw = null_mut();
    let token = unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &mut raw) == 0 {
            return Err(io::Error::last_os_error());
        }
        let primary = OwnedHandle::from_raw_handle(raw);
        if DuplicateToken(primary.as_raw_handle(), SecurityIdentification, &mut raw) == 0 {
            return Err(io::Error::last_os_error());
        }
        OwnedHandle::from_raw_handle(raw)
    };
    let mut descriptor = vec![0u64; 8192];
    for path in paths {
        let mut needed = 0;
        let mut privileges = [0u64; 64];
        let mut size = size_of_val(&privileges) as u32;
        let mut granted = 0;
        let mut allowed = 0;
        let sd = descriptor.as_mut_ptr().cast();
        unsafe {
            if GetFileSecurityW(
                crate::paths::wide(path.as_os_str()).as_ptr(),
                OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                sd,
                size_of_val(descriptor.as_slice()) as u32,
                &mut needed,
            ) == 0
                || AccessCheck(
                    sd,
                    token.as_raw_handle(),
                    MAXIMUM_ALLOWED,
                    &mapping,
                    privileges.as_mut_ptr().cast(),
                    &mut size,
                    &mut granted,
                    &mut allowed,
                ) == 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        let mutable = FILE_WRITE_DATA
            | FILE_APPEND_DATA
            | FILE_WRITE_ATTRIBUTES
            | FILE_WRITE_EA
            | FILE_DELETE_CHILD
            | DELETE
            | WRITE_DAC
            | WRITE_OWNER;
        if allowed == 0 || granted & mutable != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Unprotected packet installation",
            ));
        }
    }
    Ok(())
}

// Only an independently provisioned machine-wide copy can own the worker.
// Hold directory and file handles without delete sharing through launch/load.
pub(crate) struct Installation {
    pub(crate) exe: PathBuf,
    pub(crate) panel: PathBuf,
    pub(crate) live: bool,
    pub(crate) temporary: bool,
    dll: PathBuf,
    _locks: Vec<File>,
}

impl Installation {
    pub(crate) fn for_panel(
        live: bool,
        temporary: bool,
        image: &[u8; 32],
        signer: Option<&[u8; 32]>,
    ) -> io::Result<Self> {
        if !live && signer.is_none() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Self::approved(live, temporary, Some(image), signer)
    }

    pub(crate) fn for_worker(live: bool, temporary: bool) -> io::Result<Self> {
        Self::approved(live, temporary, None, None)
    }

    fn approved(
        live: bool,
        temporary: bool,
        image: Option<&[u8; 32]>,
        signer: Option<&[u8; 32]>,
    ) -> io::Result<Self> {
        let install = Self::verified(live, temporary, image, signer)?;
        watchdog::require_network(live)?;
        if temporary {
            require_absent()?;
        } else {
            let sys = install.exe.with_file_name("WinDivert64.sys");
            loaded_driver(install._locks.last().unwrap(), &sys, None)?;
        }
        Ok(install)
    }

    // Offline cleanup has no network or driver dependency. It still needs
    // the same installed path, ACL, file locks, digests and driver signature.
    #[cfg(feature = "desktop")]
    pub(crate) fn for_recovery(image: Option<&[u8; 32]>) -> io::Result<Self> {
        Self::verified(true, true, image, None)
    }

    fn verified(
        live: bool,
        temporary: bool,
        image: Option<&[u8; 32]>,
        signer: Option<&[u8; 32]>,
    ) -> io::Result<Self> {
        if (live && !cfg!(feature = "dev-live")) || (temporary && !live) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let dir = folder(&FOLDERID_ProgramFiles)?.join("RouteLeap");
        let panel = dir.join("RouteLeap.exe");
        let exe = dir.join("RouteLeapService.exe");
        let caller = if image.is_some() { &panel } else { &exe };
        if !cfg!(target_arch = "x86_64")
            || !std::env::current_exe()?
                .as_os_str()
                .eq_ignore_ascii_case(caller.as_os_str())
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut locks = lock_tree(&dir)?;
        let dll = dir.join("WinDivert.dll");
        let sys = dir.join("WinDivert64.sys");
        for path in [&panel, &exe, &dll, &sys] {
            let file = OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(path).map_err(|e| {
                    let component = if path == &exe { "packet helper" }
                        else if path == &panel { "controller" } else { "WinDivert driver" };
                    io::Error::new(e.kind(), component)
                })?;
            let meta = file.metadata()?;
            if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            locks.push(file);
        }
        if live && image.is_some() {
            require_protected(&[&dir, &panel, &exe, &dll, &sys])?;
        }
        let helper = &locks[locks.len() - 3];
        let dll_file = &locks[locks.len() - 2];
        let sys_file = &locks[locks.len() - 1];
        if let Some(expected) = image {
            pinned(helper, expected, 16 * 1024 * 1024)?;
        }
        if !live {
            signed(&exe, helper, signer)?;
        }
        pinned(dll_file, &DLL_DIGEST, 1024 * 1024)?;
        pinned(sys_file, &SYS_DIGEST, 1024 * 1024)?;
        signed(&sys, sys_file, None)?;
        Ok(Self {
            exe,
            panel,
            live,
            temporary,
            dll,
            _locks: locks,
        })
    }
}

#[derive(Clone, Copy)]
#[repr(C)]
struct Address {
    timestamp: i64,
    flags: u32,
    reserved: u32,
    interface: u32,
    sub: u32,
    unused: [u64; 7],
}
const _: () = assert!(size_of::<Address>() == 80);

// Exactly one module reference lives until the dedicated worker exits. Never
// unload it while overlapped completions or WinDivert's thread TLS are live.
type Open = unsafe extern "system" fn(*const i8, i32, i16, u64) -> HANDLE;
type Recv = unsafe extern "system" fn(
    HANDLE,
    *mut u8,
    u32,
    *mut u32,
    u64,
    *mut Address,
    *mut u32,
    *mut OVERLAPPED,
) -> i32;
type SendBatch = unsafe extern "system" fn(
    HANDLE,
    *const u8,
    u32,
    *mut u32,
    u64,
    *const Address,
    u32,
    *mut OVERLAPPED,
) -> i32;
type Checksum = unsafe extern "system" fn(*mut u8, u32, *mut Address, u64) -> i32;
type Shutdown = unsafe extern "system" fn(HANDLE, i32) -> i32;
type Close = unsafe extern "system" fn(HANDLE) -> i32;

struct DivertHandle(HANDLE, Close);
impl DivertHandle {
    fn as_raw_handle(&self) -> HANDLE {
        self.0
    }
}
// One run per worker. Preserve a failed WinDivertClose through the drain.
static CLOSE_ERROR: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
pub(super) fn check_close() -> io::Result<()> {
    match CLOSE_ERROR.load(std::sync::atomic::Ordering::Relaxed) {
        0 => Ok(()),
        code => Err(io::Error::from_raw_os_error(code)),
    }
}
impl Drop for DivertHandle {
    fn drop(&mut self) {
        if unsafe { (self.1)(self.0) } == 0 {
            let code = io::Error::last_os_error().raw_os_error().unwrap_or(6);
            CLOSE_ERROR.store(code, std::sync::atomic::Ordering::Relaxed);
        }
    }
}
type Param = unsafe extern "system" fn(HANDLE, i32, *mut u64) -> i32;
pub(super) struct Api {
    open: Open,
    close: Close,
    recv: Recv,
    send: SendBatch,
    checksum: Checksum,
    shutdown: Shutdown,
    param: Param,
}

impl Api {
    pub(super) fn load(installation: &Installation) -> io::Result<Self> {
        let name: Vec<_> = installation
            .dll
            .as_os_str()
            .encode_wide()
            .chain([0])
            .collect();
        unsafe {
            let module = LoadLibraryExW(name.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
            if module.is_null() {
                return Err(io::Error::last_os_error());
            }
            macro_rules! function {
                ($name:literal,$signature:ty) => {{
                    let raw = GetProcAddress(module, concat!($name, "\0").as_ptr())
                        .ok_or_else(io::Error::last_os_error)?;
                    std::mem::transmute::<unsafe extern "system" fn() -> isize, $signature>(raw)
                }};
            }
            Ok(Self {
                open: function!("WinDivertOpen", Open),
                close: function!("WinDivertClose", Close),
                recv: function!("WinDivertRecvEx", Recv),
                send: function!("WinDivertSendEx", SendBatch),
                checksum: function!("WinDivertHelperCalcChecksums", Checksum),
                shutdown: function!("WinDivertShutdown", Shutdown),
                param: function!("WinDivertGetParam", Param),
            })
        }
    }
}

// The OS can write to these fields until the receive completes. Keep one
// stable allocation per handle. No Rust references into outstanding storage.
struct Receive {
    io: OVERLAPPED,
    address: Address,
    bytes: [u8; MAX],
}
pub(super) struct Lane<'a> {
    api: &'a Api,
    handle: DivertHandle,
    event: OwnedHandle,
    slot: *mut Receive,
    pending: bool,
    sniff: bool,
}

impl<'a> Lane<'a> {
    pub(super) fn open(api: &'a Api, filter: &CStr, sniff: bool) -> io::Result<Self> {
        Self::open_at(api, filter, sniff, if sniff { -100 } else { 100 })
    }

    #[cfg(feature = "dev-live")]
    pub(super) fn bridge_observer(api: &'a Api, filter: &CStr) -> io::Result<Self> {
        // Impostor is not a reliable discriminator for a packet reinjected
        // through another WinDivert handle. A higher priority never sees it.
        Self::open_at(api, filter, true, 200)
    }

    fn open_at(api: &'a Api, filter: &CStr, sniff: bool, priority: i16) -> io::Result<Self> {
        let flags = NO_INSTALL | if sniff { SNIFF_RECEIVE } else { 0 };
        unsafe {
            let h = (api.open)(filter.as_ptr(), 0, priority, flags);
            if h == INVALID_HANDLE_VALUE || h.is_null() {
                return Err(io::Error::last_os_error());
            }
            let handle = DivertHandle(h, api.close);
            for key in [3, 4] {
                let mut version = 0;
                if (api.param)(h, key, &mut version) == 0 || version != 2 {
                    return Err(io::ErrorKind::Unsupported.into());
                }
            }
            let ev = CreateEventW(null(), 1, 0, null());
            if ev.is_null() {
                return Err(io::Error::last_os_error());
            }
            let event = OwnedHandle::from_raw_handle(ev);
            let slot = Box::into_raw(Box::new(std::mem::zeroed::<Receive>()));
            let mut lane = Self {
                api,
                handle,
                event,
                slot,
                pending: false,
                sniff,
            };
            lane.arm()?;
            Ok(lane)
        }
    }

    #[cfg(feature = "dev-live")]
    pub(super) fn finalize_held(&self, bytes: &mut [u8]) -> io::Result<()> {
        // The detached packet goes only to the tunnel, never to WinDivertSend.
        if unsafe { (self.api.checksum)(bytes.as_mut_ptr(), bytes.len() as u32, null_mut(), 0) } == 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(())
    }

    #[cfg(feature = "dev-live")]
    pub(super) fn deliver(&self, bytes: &mut [u8], (interface, sub): (u32, u32)) -> io::Result<()> {
        // Recreate only the NETWORK metadata learned on the matching outbound flow.
        // Inbound, impostor, no inherited checksum/offload bits or reserved fields.
        let mut address = Address {
            timestamp: 0,
            flags: 1 << 19,
            reserved: 0,
            interface,
            sub,
            unused: [0; 7],
        };
        if unsafe { (self.api.checksum)(bytes.as_mut_ptr(), bytes.len() as u32, &mut address, 0) }
            == 0
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let frame = Frame {
            api: self.api,
            handle: self.handle.as_raw_handle(),
            address,
            bytes,
        };
        frame.pass()
    }

    pub(super) fn event(&self) -> HANDLE {
        self.event.as_raw_handle()
    }

    pub(super) fn arm(&mut self) -> io::Result<()> {
        assert!(!self.pending);
        unsafe {
            let r = &mut *self.slot;
            let event = self.event();
            if ResetEvent(event) == 0 {
                return Err(io::Error::last_os_error());
            }
            r.io = OVERLAPPED {
                hEvent: event,
                ..OVERLAPPED::default()
            };
            if (self.api.recv)(
                self.handle.as_raw_handle(),
                r.bytes.as_mut_ptr(),
                MAX as u32,
                null_mut(),
                0,
                &mut r.address,
                null_mut(),
                &mut r.io,
            ) == 0
            {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                    return Err(err);
                }
                self.pending = true;
            } else {
                self.pending = true;
                if SetEvent(event) == 0 {
                    return Err(io::Error::last_os_error());
                }
            }
        }
        Ok(())
    }

    pub(super) fn complete(&mut self) -> io::Result<Frame<'_>> {
        assert!(self.pending);
        unsafe {
            let mut size = 0;
            let ok = GetOverlappedResult(
                self.handle.as_raw_handle(),
                &raw const (*self.slot).io,
                &mut size,
                1,
            );
            self.pending = false;
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            let r = &*self.slot;
            let bytes = r
                .bytes
                .get(..size as usize)
                .ok_or(io::ErrorKind::InvalidData)?;
            Ok(Frame {
                api: self.api,
                handle: self.handle.as_raw_handle(),
                address: r.address,
                bytes,
            })
        }
    }

    // Stop receiving new packets first. Forward previously diverted packets
    // unchanged, including a completion racing pause, expiry or shutdown.
    pub(super) fn drain(&mut self) -> io::Result<()> {
        self.drain_except(|_| false)
    }

    #[cfg_attr(not(feature = "dev-live"), allow(dead_code))]
    pub(super) fn drain_except(&mut self, skip: impl Fn(&[u8]) -> bool) -> io::Result<()> {
        if unsafe { (self.api.shutdown)(self.handle.as_raw_handle(), 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let sniff = self.sniff;
        loop {
            let next = if self.pending { Ok(()) } else { self.arm() };
            match next.and_then(|()| self.complete()) {
                Ok(packet) if !sniff => {
                    if !skip(packet.bytes) { packet.pass()?; }
                }
                Ok(_) => return Ok(()),
                Err(e) if e.raw_os_error() == Some(ERROR_NO_DATA as i32) => return Ok(()),
                Err(e) => return Err(e),
            }
        }
    }
}

impl Drop for Lane<'_> {
    fn drop(&mut self) {
        if self.pending {
            unsafe {
                (self.api.shutdown)(self.handle.as_raw_handle(), 1);
            }
            let sniff = self.sniff;
            if let Ok(frame) = self.complete()
                && !sniff
            {
                let _ = frame.pass();
            }
        }
        unsafe {
            drop(Box::from_raw(self.slot));
        }
    }
}

pub(super) struct Frame<'a> {
    api: &'a Api,
    handle: HANDLE,
    address: Address,
    pub(super) bytes: &'a [u8],
}
impl Frame<'_> {
    #[cfg(feature = "dev-live")]
    pub(super) fn indices(&self) -> (u32, u32) {
        (self.address.interface, self.address.sub)
    }

    #[cfg(feature = "dev-live")]
    pub(super) fn finalize_ip(&self, packet: &mut [u8]) -> io::Result<()> {
        let mut addr = self.address;
        addr.flags &= !(7 << 21);
        if unsafe { (self.api.checksum)(packet.as_mut_ptr(), packet.len() as u32, &mut addr, 0) }
            == 0
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(())
    }

    pub(super) fn interface(&self) -> u64 {
        self.address.interface.into()
    }
    pub(super) fn outbound(&self) -> bool {
        self.address.flags & (1 << 17) != 0
    }
    pub(super) fn timestamp(&self) -> i64 {
        self.address.timestamp
    }
    fn send(&self, bytes: &[u8], addresses: &[Address]) -> io::Result<()> {
        let mut sent = 0;
        if unsafe {
            (self.api.send)(
                self.handle,
                bytes.as_ptr(),
                bytes.len() as u32,
                &mut sent,
                0,
                addresses.as_ptr(),
                size_of_val(addresses) as u32,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if sent as usize != bytes.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }
    pub(super) fn pass(&self) -> io::Result<()> {
        self.send(self.bytes, std::slice::from_ref(&self.address))
    }
    pub(super) fn adjust(
        &self,
        bytes: &mut [u8],
        authorized: impl FnOnce() -> bool,
    ) -> io::Result<bool> {
        let mut address = self.address;
        if unsafe { (self.api.checksum)(bytes.as_mut_ptr(), bytes.len() as u32, &mut address, 0) }
            == 0
            || !authorized()
        {
            self.pass()?;
            return Ok(false);
        }
        self.send(bytes, &[address])?;
        Ok(true)
    }
    pub(super) fn split(
        &self,
        bytes: &mut [u8],
        sizes: [usize; 3],
        authorized: impl FnOnce() -> bool,
    ) -> io::Result<bool> {
        let mut addresses = [self.address; 3];
        let count = if sizes[2] == 0 { 2 } else { 3 };
        let mut offset = 0;
        for (&len, a) in sizes[..count].iter().zip(&mut addresses) {
            let p = &mut bytes[offset..offset + len];
            offset += len;
            if unsafe { (self.api.checksum)(p.as_mut_ptr(), p.len() as u32, a, 0) } == 0 {
                self.pass()?;
                return Ok(false);
            }
        }
        if !authorized() {
            self.pass()?;
            return Ok(false);
        }
        // Never replay on a partial batch: some data may already be on wire.
        self.send(&bytes[..offset], &addresses[..count])?;
        Ok(true)
    }
}
