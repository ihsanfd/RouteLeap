// SPDX-License-Identifier: AGPL-3.0-only
//! SCM identity and read-only load evidence. Never install/configure Sysmon.
use super::{Loads, service_path};
use std::{
    path::Path,
    ptr::null,
    time::{Duration, Instant},
};
use windows_sys::{
    Win32::{
        Foundation::{ERROR_NO_MORE_ITEMS, FILETIME, GetLastError},
        System::{
            EventLog::{
                EVT_HANDLE, EVT_VARIANT, EvtClose, EvtCreateRenderContext, EvtNext, EvtQuery,
                EvtQueryChannelPath, EvtQueryReverseDirection, EvtRender, EvtRenderContextValues,
                EvtRenderEventValues, EvtVarTypeFileTime, EvtVarTypeString,
            },
            Services::{
                CloseServiceHandle, OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW,
                QueryServiceConfigW, QueryServiceStatus, SC_HANDLE, SC_MANAGER_CONNECT,
                SERVICE_KERNEL_DRIVER, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
                SERVICE_STATUS,
            },
            SystemInformation::{GetSystemTimeAsFileTime, GetTickCount64},
        },
    },
    core::PCWSTR,
};

// Both Windows APIs return strings pointing back into a caller-owned buffer.
// Do not scan past the bytes returned by the API, even for malformed fields.
fn text(buffer: &[u64], bytes: usize, ptr: PCWSTR) -> Option<String> {
    let offset = (ptr as usize).checked_sub(buffer.as_ptr() as usize)?;
    if bytes > size_of_val(buffer) || offset >= bytes || !offset.is_multiple_of(2) {
        return None;
    }
    let units = unsafe {
        std::slice::from_raw_parts(
            buffer.as_ptr().cast::<u16>().add(offset / 2),
            (bytes - offset) / 2,
        )
    };
    String::from_utf16(&units[..units.iter().position(|&c| c == 0)?]).ok()
}

pub(in crate::automatic) struct Service(SC_HANDLE);
impl Drop for Service {
    fn drop(&mut self) {
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}
impl Service {
    pub(in crate::automatic) fn open(temporary: bool) -> std::io::Result<Option<Self>> {
        use windows_sys::Win32::{
            Foundation::ERROR_SERVICE_DOES_NOT_EXIST, System::Services::SERVICE_STOP,
        };
        let manager = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
        if manager.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let manager = Service(manager);
        let rights =
            SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG | if temporary { SERVICE_STOP } else { 0 };
        let service = unsafe { OpenServiceW(manager.0, windows_sys::w!("WinDivert"), rights) };
        if !service.is_null() {
            return Ok(Some(Service(service)));
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) {
            Ok(None)
        } else {
            Err(err)
        }
    }

    pub(in crate::automatic) fn stop(&self) -> std::io::Result<()> {
        use windows_sys::Win32::System::Services::{ControlService, SERVICE_CONTROL_STOP};
        let mut status = SERVICE_STATUS::default();
        if unsafe { ControlService(self.0, SERVICE_CONTROL_STOP, &mut status) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    pub(in crate::automatic) fn running(&self, path: &str, temporary: bool) -> Option<()> {
        use windows_sys::Win32::System::Services::{SERVICE_DEMAND_START, SERVICE_DISABLED};
        // QueryServiceConfigW has an 8 KiB documented maximum.
        let mut buf = [0u64; 1024];
        let config = buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
        let mut required = 0;
        let mut status = SERVICE_STATUS::default();
        if unsafe { QueryServiceConfigW(self.0, config, size_of_val(&buf) as u32, &mut required) }
            == 0
            || unsafe { QueryServiceStatus(self.0, &mut status) } == 0
            || status.dwCurrentState != SERVICE_RUNNING
            || status.dwServiceType != SERVICE_KERNEL_DRIVER
        {
            return None;
        }
        let config = unsafe { &*config };
        let image = text(&buf, size_of_val(&buf), config.lpBinaryPathName)?;
        if config.dwServiceType != SERVICE_KERNEL_DRIVER || !service_path(&image, path) {
            return None;
        }
        // WinDivertOpen calls DeleteService after a successful StartService.
        // SCM can already report DISABLED while the driver is still RUNNING.
        if temporary && config.dwStartType != SERVICE_DEMAND_START {
            use windows_sys::Win32::System::Registry::{
                HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW,
            };
            let mut deleted = 0u32;
            let mut bytes = size_of_val(&deleted) as u32;
            if config.dwStartType != SERVICE_DISABLED
                || unsafe {
                    RegGetValueW(
                        HKEY_LOCAL_MACHINE,
                        windows_sys::w!(r"SYSTEM\CurrentControlSet\Services\WinDivert"),
                        windows_sys::w!("DeleteFlag"),
                        RRF_RT_REG_DWORD,
                        std::ptr::null_mut(),
                        (&raw mut deleted).cast(),
                        &mut bytes,
                    )
                } != 0
                || bytes != 4
                || deleted != 1
            {
                return None;
            }
        }
        Some(())
    }
}

// This inspection is read-only: neither a matching SCM entry nor a device is
// authority to stop a shared driver.
#[cfg(feature = "desktop")]
pub(in crate::automatic) fn removal(install_dir: &Path) -> std::io::Result<()> {
    use std::{io, os::windows::ffi::OsStringExt, ffi::OsString, ptr::null_mut};
    use windows_sys::Win32::{
        Storage::FileSystem::QueryDosDeviceW,
        System::ProcessStatus::{EnumDeviceDrivers, GetDeviceDriverBaseNameW, GetDeviceDriverFileNameW},
    };

    let expected = install_dir.join("WinDivert64.sys");
    let expected = expected.to_str().ok_or_else(|| io::Error::new(
        io::ErrorKind::InvalidInput, "Installation driver path is not valid Unicode"))?;
    if !install_dir.is_absolute() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "Installation path is not absolute"));
    }
    let service = Service::open(false)
        .map_err(|error| io::Error::other(format!("WinDivert service inspection unavailable: {error}")))?;
    if let Some(service) = &service {
        let mut buf = [0u64; 1024];
        let config = buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
        let mut needed = 0;
        if unsafe { QueryServiceConfigW(service.0, config, size_of_val(&buf) as u32, &mut needed) } == 0 {
            return Err(io::Error::new(io::ErrorKind::Other, "WinDivert service identity is unavailable"));
        }
        let config = unsafe { &*config };
        let image = text(&buf, size_of_val(&buf), config.lpBinaryPathName)
            .ok_or_else(|| io::Error::new(io::ErrorKind::Other, "WinDivert service path is unknown"))?;
        if service_path(&image, expected) {
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "Installation WinDivert service is still present"));
        }
        let image = image.strip_prefix('"').and_then(|s| s.strip_suffix('"')).unwrap_or(&image);
        let image = image.strip_prefix(r"\??\").unwrap_or(image);
        if !Path::new(image).is_absolute() || image.contains('"') {
            return Err(io::Error::new(io::ErrorKind::Other, "WinDivert service path cannot be compared"));
        }
    }

    // An absent SCM entry and absent device establish that WinDivert is not
    // active, including when Windows masks the kernel driver inventory.
    if service.is_none() && super::super::divert::require_absent().is_ok() {
        return Ok(());
    }

    let drive = install_dir.components().next().and_then(|c| c.as_os_str().to_str())
        .filter(|s| s.len() == 2 && s.as_bytes()[1] == b':')
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Installation is not on a local drive"))?;
    let drive_name: Vec<u16> = drive[..2].encode_utf16().chain(Some(0)).collect();
    let mut device = vec![0u16; 32768];
    let n = unsafe { QueryDosDeviceW(drive_name.as_ptr(), device.as_mut_ptr(), device.len() as u32) } as usize;
    if n == 0 {
        return Err(io::Error::new(io::ErrorKind::Other, "Installation volume identity is unavailable"));
    }
    let end = device[..n].iter().position(|&c| c == 0)
        .ok_or_else(|| io::Error::new(io::ErrorKind::Other, "Installation volume identity is invalid"))?;
    let mut nt = OsString::from_wide(&device[..end]);
    nt.push(&expected[2..]);
    let nt = nt.to_string_lossy();
    let mut dos = OsString::from(r"\??\");
    dos.push(expected);
    let dos = dos.to_string_lossy();

    let mut bases = vec![null_mut(); 16384];
    let mut needed = 0u32;
    let bytes = (bases.len() * size_of::<*mut std::ffi::c_void>()) as u32;
    if unsafe { EnumDeviceDrivers(bases.as_mut_ptr(), bytes, &mut needed) } == 0
        || needed == 0 || needed > bytes
        || !(needed as usize).is_multiple_of(size_of::<*mut std::ffi::c_void>())
    {
        return Err(io::Error::new(io::ErrorKind::Other, "Driver inventory is unavailable"));
    }
    bases.truncate(needed as usize / size_of::<*mut std::ffi::c_void>());
    let mut name = vec![0u16; 32768];
    for base in bases {
        if base.is_null() {
            return Err(io::Error::new(io::ErrorKind::Other, "Driver inventory is masked or incomplete"));
        }
        let n = unsafe { GetDeviceDriverBaseNameW(base, name.as_mut_ptr(), name.len() as u32) } as usize;
        if n == 0 || n >= name.len() - 1 {
            return Err(io::Error::new(io::ErrorKind::Other, "Driver name is unavailable"));
        }
        if !OsString::from_wide(&name[..n]).to_string_lossy().eq_ignore_ascii_case("WinDivert64.sys") {
            continue;
        }
        let n = unsafe { GetDeviceDriverFileNameW(base, name.as_mut_ptr(), name.len() as u32) } as usize;
        if n == 0 || n >= name.len() - 1 {
            return Err(io::Error::new(io::ErrorKind::Other, "Loaded WinDivert path is unavailable"));
        }
        let loaded = OsString::from_wide(&name[..n]);
        let loaded = loaded.to_string_lossy();
        if removal_path_matches(&loaded, expected, &dos, &nt) {
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "Installation WinDivert driver is still loaded"));
        }
        if !loaded.starts_with(r"\Device\") && !loaded.starts_with(r"\??\")
            && !Path::new(loaded.as_ref()).is_absolute()
        {
            return Err(io::Error::new(io::ErrorKind::Other, "Loaded WinDivert path cannot be compared"));
        }
    }
    Ok(())
}

#[cfg(all(feature = "desktop", windows))]
fn removal_path_matches(loaded: &str, expected: &str, dos: &str, nt: &str) -> bool {
    loaded.eq_ignore_ascii_case(expected)
        || loaded.eq_ignore_ascii_case(dos)
        || loaded.eq_ignore_ascii_case(nt)
}


struct Event(EVT_HANDLE);
impl Drop for Event {
    fn drop(&mut self) {
        unsafe {
            EvtClose(self.0);
        }
    }
}
impl Event {
    fn checked(raw: EVT_HANDLE) -> Option<Self> {
        if raw == 0 {
            return None;
        }
        Some(Self(raw))
    }
    fn query(channel: PCWSTR, query: PCWSTR) -> Option<Self> {
        Self::checked(unsafe {
            EvtQuery(
                0,
                channel,
                query,
                EvtQueryChannelPath | EvtQueryReverseDirection,
            )
        })
    }
    fn next(&self) -> Option<Option<Self>> {
        let mut event = 0;
        let mut count = 0;
        if unsafe { EvtNext(self.0, 1, &mut event, 100, 0, &mut count) } == 0 {
            return (unsafe { GetLastError() } == ERROR_NO_MORE_ITEMS).then_some(None);
        }
        let event = Self::checked(event)?;
        (count == 1).then_some(Some(event))
    }
}

struct Fields {
    context: Event,
    buffer: Vec<u64>,
    count: usize,
    used: usize,
}
impl Fields {
    fn new(paths: &[PCWSTR]) -> Option<Self> {
        let context = Event::checked(unsafe {
            EvtCreateRenderContext(paths.len() as u32, paths.as_ptr(), EvtRenderContextValues)
        })?;
        Some(Self {
            context,
            buffer: vec![0; 2048],
            count: paths.len(),
            used: 0,
        })
    }
    fn render(&mut self, event: &Event) -> Option<u64> {
        let mut used = 0;
        let mut count = 0;
        let bytes = size_of_val(self.buffer.as_slice());
        if unsafe {
            EvtRender(
                self.context.0,
                event.0,
                EvtRenderEventValues,
                bytes as u32,
                self.buffer.as_mut_ptr().cast(),
                &mut used,
                &mut count,
            )
        } == 0
            || count as usize != self.count
            || used as usize > bytes
            || (used as usize) < self.count * size_of::<EVT_VARIANT>()
        {
            return None;
        }
        self.used = used as usize;
        let time = self.field(0, EvtVarTypeFileTime)?;
        Some(unsafe { time.Anonymous.FileTimeVal })
    }
    fn field(&self, index: usize, kind: i32) -> Option<&EVT_VARIANT> {
        if index >= self.count {
            return None;
        }
        let field = unsafe { &*self.buffer.as_ptr().cast::<EVT_VARIANT>().add(index) };
        (field.Type == kind as u32).then_some(field)
    }
    fn string(&self, index: usize) -> Option<String> {
        let value = self.field(index, EvtVarTypeString)?;
        text(&self.buffer, self.used, unsafe {
            value.Anonymous.StringVal
        })
    }
}

pub(in crate::automatic) fn verify(path: &Path, digest: &[u8; 32]) -> Option<()> {
    const TIME: PCWSTR = windows_sys::w!("Event/System/TimeCreated/@SystemTime");
    let path = path.to_str()?;
    let service = Service::open(false).ok()??;
    service.running(path, false)?;
    let boot_log = Event::query(
        windows_sys::w!("System"),
        windows_sys::w!(
            "*[System[Provider[@Name='Microsoft-Windows-Kernel-General'] and EventID=12]]"
        ),
    )?;
    let boot = Fields::new(&[TIME])?.render(&boot_log.next()??)?;
    let mut clock = FILETIME::default();
    unsafe { GetSystemTimeAsFileTime(&mut clock) };
    let now = ((clock.dwHighDateTime as u64) << 32) | clock.dwLowDateTime as u64;
    let uptime = unsafe { GetTickCount64() }.checked_mul(10_000)?;
    if boot == 0 || boot >= now {
        return None;
    }
    let mut loads = Loads {
        expected: path,
        digest,
        boot: boot.max(now.checked_sub(uptime)?),
        now,
        found: false,
    };
    let events = Event::query(
        windows_sys::w!("Microsoft-Windows-Sysmon/Operational"),
        windows_sys::w!(
            "*[System[Provider[@Name='Microsoft-Windows-Sysmon'] and EventID=6 and TimeCreated[timediff(@SystemTime) <= 600000]]]"
        ),
    )?;
    let mut fields = Fields::new(&[
        TIME,
        windows_sys::w!("Event/EventData/Data[@Name='ImageLoaded']"),
        windows_sys::w!("Event/EventData/Data[@Name='Hashes']"),
        windows_sys::w!("Event/EventData/Data[@Name='Signed']"),
        windows_sys::w!("Event/EventData/Data[@Name='SignatureStatus']"),
    ])?;
    let start = Instant::now();
    for _ in 0..1024 {
        if start.elapsed() >= Duration::from_millis(500) {
            return None;
        }
        let Some(event) = events.next()? else {
            if !loads.found {
                return None;
            }
            return service.running(path, false);
        };
        let time = fields.render(&event)?;
        loads.observe(
            time,
            &fields.string(1)?,
            &fields.string(2)?,
            &fields.string(3)?,
            &fields.string(4)?,
        )?;
    }
    None
}
