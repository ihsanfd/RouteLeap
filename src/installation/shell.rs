// SPDX-License-Identifier: AGPL-3.0-only
use crate::paths::{hr, invalid, wide};
use std::ffi::c_void;
use std::fs::File;
use std::io::{self, Write};
use std::path::Path;
use std::ptr::{null, null_mut};
use windows_sys::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
    CoUninitialize,
};
use windows_sys::Win32::UI::Shell::SHCreateMemStream;
use windows_sys::core::GUID;

#[repr(C)]
struct UnknownVtable {
    query: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> i32,
    add_ref: usize,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
}
#[repr(C)]
struct LinkVtable {
    base: UnknownVtable,
    get_path: usize,
    get_id_list: usize,
    set_id_list: usize,
    get_description: usize,
    set_description: usize,
    get_working_directory: usize,
    set_working_directory: usize,
    get_arguments: usize,
    set_arguments: usize,
    get_hotkey: usize,
    set_hotkey: usize,
    get_show_cmd: usize,
    set_show_cmd: usize,
    get_icon_location: usize,
    set_icon_location: usize,
    set_relative_path: usize,
    resolve: usize,
    set_path: unsafe extern "system" fn(*mut c_void, *const u16) -> i32,
}
#[repr(C)]
struct PersistVtable {
    base: UnknownVtable,
    get_class_id: usize,
    is_dirty: usize,
    load: usize,
    save: unsafe extern "system" fn(*mut c_void, *mut c_void, i32) -> i32,
}
#[repr(C)]
struct StreamVtable {
    base: UnknownVtable,
    read: unsafe extern "system" fn(*mut c_void, *mut c_void, u32, *mut u32) -> i32,
    write: usize,
    seek: unsafe extern "system" fn(*mut c_void, i64, u32, *mut u64) -> i32,
}
struct Interface(*mut c_void);
impl Drop for Interface {
    fn drop(&mut self) {
        unsafe {
            ((**(self.0 as *mut *const UnknownVtable)).release)(self.0);
        }
    }
}
struct Apartment;
impl Drop for Apartment {
    fn drop(&mut self) {
        unsafe { CoUninitialize(); }
    }
}

// Persist into an in-memory IStream, not a pathname COM could overwrite.
pub(super) fn save_link(target: &Path, destination: &mut File) -> io::Result<()> {
    const CLSID: GUID = GUID::from_u128(0x00021401_0000_0000_c000_000000000046);
    const IID_LINK: GUID = GUID::from_u128(0x000214f9_0000_0000_c000_000000000046);
    const IID_PERSIST: GUID = GUID::from_u128(0x00000109_0000_0000_c000_000000000046);
    // All interfaces are released before uninitializing this thread's STA.
    unsafe {
        hr(CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32))?;
        let _apartment = Apartment;
        let mut ptr = null_mut();
        hr(CoCreateInstance(&CLSID, null_mut(), CLSCTX_INPROC_SERVER, &IID_LINK, &mut ptr))?;
        let link = Interface(ptr);
        let v = &**(link.0 as *mut *const LinkVtable);
        hr((v.set_path)(link.0, wide(target.as_os_str()).as_ptr()))?;
        let mut ptr = null_mut();
        hr((v.base.query)(link.0, &IID_PERSIST, &mut ptr))?;
        let persist = Interface(ptr);
        let p = &**(persist.0 as *mut *const PersistVtable);
        let raw = SHCreateMemStream(null(), 0);
        if raw.is_null() {
            return Err(io::ErrorKind::OutOfMemory.into());
        }
        let stream = Interface(raw);
        hr((p.save)(persist.0, stream.0, 1))?;
        let s = &**(stream.0 as *mut *const StreamVtable);
        hr((s.seek)(stream.0, 0, 0, null_mut()))?;
        let mut buf = [0u8; 4096];
        let mut total = 0;
        loop {
            let mut n = 0;
            hr((s.read)(stream.0, buf.as_mut_ptr().cast(), buf.len() as u32, &mut n))?;
            if n == 0 { break; }
            total += n;
            destination.write_all(&buf[..n as usize])?;
        }
        if total == 0 {
            return Err(invalid("Empty shell link"));
        }
        destination.sync_all()
    }
}
