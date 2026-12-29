// SPDX-License-Identifier: AGPL-3.0-only
use std::{io, os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle}};
use windows_sys::Win32::{
    Foundation::{ERROR_NO_MORE_FILES, INVALID_HANDLE_VALUE},
    System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS},
};

fn conflict(image: &[u16]) -> bool {
    let end = image.iter().position(|&c| c == 0).unwrap_or(image.len());
    image[..end].windows(8).any(|part| {
        part.iter().zip(b"wiresock").all(|(&c, b)| c == u16::from(*b) || c == u16::from(b.to_ascii_uppercase()))
    })
}

pub(crate) fn require_wiresock_closed() -> io::Result<()> {
    // SAFETY: the snapshot is owned until enumeration finishes; no process is opened.
    unsafe {
        let raw = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if raw == INVALID_HANDLE_VALUE { return Err(io::Error::last_os_error()); }
        let snapshot = OwnedHandle::from_raw_handle(raw);
        let mut row = PROCESSENTRY32W { dwSize: size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
        let mut more = Process32FirstW(snapshot.as_raw_handle(), &mut row);
        while more != 0 {
            // Process32NextW reuses the buffer; bytes beyond the first NUL
            // can still contain a longer, previously enumerated image name.
            if conflict(&row.szExeFile) {
                return Err(io::Error::new(io::ErrorKind::AlreadyExists, "WireSock running; aborting probe"));
            }
            more = Process32NextW(snapshot.as_raw_handle(), &mut row);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(ERROR_NO_MORE_FILES as i32) { return Err(err); }
    }
    Ok(())
}
