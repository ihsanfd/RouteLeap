// SPDX-License-Identifier: AGPL-3.0-only
//! Vendor-managed on-demand start. No service creation, reconfiguration or
//! deletion here. The watchdog only keeps the SCM object from this transition.
use super::{Api, DivertHandle, Installation, NO_INSTALL, SNIFF_RECEIVE, loaded_driver};
use crate::automatic::{driver_evidence::Service, supervisor::now};
use std::{
    ffi::OsString,
    io,
    os::windows::{
        ffi::OsStringExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_NO_DATA, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
        WAIT_TIMEOUT,
    },
    Storage::FileSystem::{QueryDosDeviceW, SYNCHRONIZE},
    System::{
        JobObjects::IsProcessInJob,
        Pipes::GetNamedPipeServerProcessId,
        Threading::{
            CreateMutexW, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
            QueryFullProcessImageNameW, ReleaseMutex, WaitForSingleObject,
        },
    },
};

const REFLECT: i32 = 4;
const DENIED: io::ErrorKind = io::ErrorKind::PermissionDenied;

pub(in crate::automatic) fn require_absent() -> io::Result<()> {
    if Service::open(false)?.is_some() {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    let mut device = [0u16; 1024];
    if unsafe {
        QueryDosDeviceW(
            windows_sys::w!("WinDivert"),
            device.as_mut_ptr(),
            device.len() as u32,
        )
    } != 0
    {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() != Some(ERROR_FILE_NOT_FOUND as i32) {
        return Err(error);
    }
    Ok(())
}

// WinDivert 2.2.2 uses this recursive mutex around its SCM transition. Never
// wait behind another installer. Keep it on the same thread through rollback.
struct VendorLock(OwnedHandle);
impl VendorLock {
    fn acquire() -> io::Result<Self> {
        let raw =
            unsafe { CreateMutexW(null(), 0, windows_sys::w!("WinDivertDriverInstallMutex")) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
        if unsafe { WaitForSingleObject(raw, 0) } != WAIT_OBJECT_0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        Ok(Self(handle))
    }
}
impl Drop for VendorLock {
    fn drop(&mut self) {
        unsafe {
            ReleaseMutex(self.0.as_raw_handle());
        }
    }
}

// A standalone invocation of the guardian is not authority to load a driver.
// Both parent-owned pipes, the locked image and the duplicated job must agree.
fn bound_worker(exe: &Path, job: HANDLE) -> io::Result<OwnedHandle> {
    let mut pid = 0;
    let mut other = 0;
    unsafe {
        if GetNamedPipeServerProcessId(io::stdin().as_raw_handle(), &mut pid) == 0
            || GetNamedPipeServerProcessId(io::stdout().as_raw_handle(), &mut other) == 0
            || pid == 0
            || other != pid
            || job.is_null()
            || job == INVALID_HANDLE_VALUE
        {
            return Err(DENIED.into());
        }
        let raw = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid);
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let process = OwnedHandle::from_raw_handle(raw);
        let mut path = [0u16; 1024];
        let mut len = path.len() as u32;
        let mut member = 0;
        if QueryFullProcessImageNameW(raw, 0, path.as_mut_ptr(), &mut len) == 0
            || !OsString::from_wide(&path[..len as usize]).eq_ignore_ascii_case(exe.as_os_str())
            || IsProcessInJob(raw, job, &mut member) == 0
            || member == 0
            || WaitForSingleObject(raw, 0) != WAIT_TIMEOUT
        {
            return Err(DENIED.into());
        }
        Ok(process)
    }
}

impl Api {
    fn reflect(&self, install: bool) -> io::Result<DivertHandle> {
        let flags = SNIFF_RECEIVE | if install { 0 } else { NO_INSTALL };
        let raw = unsafe { (self.open)(c"true".as_ptr(), REFLECT, 0, flags) };
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(DivertHandle(raw, self.close))
    }

    // A finite REFLECT snapshot, like the vendor's list operation. No network
    // packet is read. Any record, short buffer or API error vetoes a stop.
    fn idle(&self, handle: DivertHandle) -> io::Result<()> {
        unsafe {
            if (self.shutdown)(handle.0, 3) == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut buffer = [0u8; 4096];
            let mut addr = std::mem::MaybeUninit::<super::Address>::uninit();
            let mut size = size_of::<super::Address>() as u32;
            let mut count = 0;
            if (self.recv)(
                handle.0,
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                &mut count,
                0,
                addr.as_mut_ptr(),
                &mut size,
                null_mut(),
            ) != 0
            {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_NO_DATA as i32) {
                return Err(err);
            }
        }
        Ok(())
    }
}

pub(in crate::automatic) struct TemporaryDriver {
    job: Option<OwnedHandle>,
    verified: bool,
    worker: OwnedHandle,
    service: Service,
    api: Api,
    install: Installation,
    _lock: VendorLock,
}

impl TemporaryDriver {
    pub(in crate::automatic) fn wait_for_drain(&self) {
        // The job remains armed as a hard fallback if the packet loop is stuck.
        unsafe { WaitForSingleObject(self.worker.as_raw_handle(), 500); }
    }

    pub(in crate::automatic) fn acquire(job: u64, expires: u64) -> io::Result<Self> {
        let install = Installation::for_worker(true, true)?;
        let worker = bound_worker(&install.exe, job as HANDLE)?;
        // Keep the OS-owned job reference alive on startup failure until
        // the worker has forwarded the original error to its controller.
        let api = Api::load(&install)?;
        let lock = VendorLock::acquire()?;
        require_absent()?;
        if now() >= expires
            || unsafe { WaitForSingleObject(worker.as_raw_handle(), 0) } != WAIT_TIMEOUT
        {
            return Err(io::ErrorKind::Interrupted.into());
        }
        // Only REFLECT may provision. Network handles always use NO_INSTALL.
        let initial = api.reflect(true)?;
        let service = Service::open(true)?.ok_or(io::ErrorKind::NotFound)?;
        let path = install.dll.with_file_name("WinDivert64.sys");
        service
            .running(path.to_str().ok_or(DENIED)?, true)
            .ok_or(DENIED)?;
        let mut guard = Self {
            job: None,
            verified: false,
            worker,
            service,
            api,
            install,
            _lock: lock,
        };
        for parameter in [3, 4] {
            let mut version = 0;
            if unsafe { (guard.api.param)(initial.0, parameter, &mut version) } == 0 || version != 2
            {
                return Err(io::ErrorKind::Unsupported.into());
            }
        }
        guard.api.idle(initial)?;
        let sys = guard.install._locks.last().ok_or(DENIED)?;
        loaded_driver(sys, &path, Some(&guard.service))?;
        guard.verified = true;
        guard.job = Some(unsafe { OwnedHandle::from_raw_handle(job as HANDLE) });
        Ok(guard)
    }
}

impl Drop for TemporaryDriver {
    fn drop(&mut self) {
        // EOF, lost heartbeat, hotkey and normal exit all converge here. The
        // controller checks actual SCM/device disappearance, not a stop request.
        drop(self.job.take());
        if !self.verified
            || unsafe { WaitForSingleObject(self.worker.as_raw_handle(), 1500) } != WAIT_OBJECT_0
        {
            return;
        }
        let sys = self.install.dll.with_file_name("WinDivert64.sys");
        if sys
            .to_str()
            .and_then(|path| self.service.running(path, true))
            .is_none()
        {
            return;
        }
        if self
            .api
            .reflect(false)
            .and_then(|handle| self.api.idle(handle))
            .is_ok()
        {
            let _ = self.service.stop();
        }
    }
}
