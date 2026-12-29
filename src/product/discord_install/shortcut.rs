// SPDX-License-Identifier: AGPL-3.0-only
use std::{ffi::c_void, io::{self, Read}, path::Path, ptr::{null, null_mut}};
use windows_sys::{core::GUID, Win32::{System::Com::{CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED}, UI::Shell::SHCreateMemStream}};

#[repr(C)]
struct Unknown {
    query: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> i32,
    add_ref: usize,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
}
#[repr(C)]
struct Link {
    base: Unknown,
    get_path: unsafe extern "system" fn(*mut c_void, *mut u16, i32, *mut c_void, u32) -> i32,
    get_id_list: usize, set_id_list: usize, get_description: usize, set_description: usize,
    get_working_directory: usize, set_working_directory: usize,
    get_arguments: unsafe extern "system" fn(*mut c_void, *mut u16, i32) -> i32,
}
#[repr(C)]
struct Persist {
    base: Unknown, get_class_id: usize, is_dirty: usize,
    load: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32,
}
struct Interface(*mut c_void);
impl Drop for Interface {
    fn drop(&mut self) { unsafe { ((**(self.0 as *mut *const Unknown)).release)(self.0); } }
}
struct Apartment;
impl Drop for Apartment { fn drop(&mut self) { unsafe { CoUninitialize(); } } }

// Load a bounded, pinned local file into the built-in shell-link parser. Never
// call Resolve: that could contact a network target or run link resolution.
pub(super) fn target(path: &Path) -> io::Result<(Vec<u16>, Vec<u16>)> {
    let file = super::file(path)?;
    let mut bytes = Vec::new();
    file.take(1_048_577).read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() > 1_048_576 { return Err(io::ErrorKind::InvalidData.into()); }
    const CLSID: GUID = GUID::from_u128(0x00021401_0000_0000_c000_000000000046);
    const IID_LINK: GUID = GUID::from_u128(0x000214f9_0000_0000_c000_000000000046);
    const IID_PERSIST: GUID = GUID::from_u128(0x00000109_0000_0000_c000_000000000046);
    unsafe {
        crate::paths::hr(CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32))?;
        let _apartment = Apartment;
        let mut raw = null_mut();
        crate::paths::hr(CoCreateInstance(&CLSID, null_mut(), CLSCTX_INPROC_SERVER, &IID_LINK, &mut raw))?;
        let link = Interface(raw);
        let v = &**(link.0 as *mut *const Link);
        raw = null_mut();
        crate::paths::hr((v.base.query)(link.0, &IID_PERSIST, &mut raw))?;
        let persist = Interface(raw);
        let p = &**(persist.0 as *mut *const Persist);
        let raw = SHCreateMemStream(bytes.as_ptr(), bytes.len() as u32);
        if raw.is_null() { return Err(io::ErrorKind::OutOfMemory.into()); }
        let stream = Interface(raw);
        crate::paths::hr((p.load)(persist.0, stream.0))?;
        let mut path = vec![0u16; 32768];
        let mut args = vec![0u16; 32768];
        crate::paths::hr((v.get_path)(link.0, path.as_mut_ptr(), path.len() as i32, null_mut(), 4))?;
        crate::paths::hr((v.get_arguments)(link.0, args.as_mut_ptr(), args.len() as i32))?;
        let end = path.iter().position(|&c| c == 0).ok_or(io::ErrorKind::InvalidData)?;
        if end == 0 { return Err(io::ErrorKind::InvalidData.into()); }
        path.truncate(end);
        let end = args.iter().position(|&c| c == 0).ok_or(io::ErrorKind::InvalidData)?;
        args.truncate(end);
        Ok((path, args))
    }
}
