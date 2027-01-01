// SPDX-License-Identifier: AGPL-3.0-only
//! The privileged service admits at most one interactive packet session.
#[cfg(windows)]
mod service;
#[cfg(all(windows, feature = "dev-live"))]
pub(crate) mod bridge;
#[cfg(all(windows, feature = "dev-live"))]
pub(crate) mod nrpt;
#[cfg(windows)]
mod divert;
#[cfg(all(windows, feature = "dev-live"))]
pub(crate) use divert::publisher;
#[cfg(any(windows, test))]
mod driver_evidence;
#[cfg(windows)]
mod owner;
#[cfg(all(windows, feature = "desktop"))]
pub(crate) use owner::shell_storage;
#[cfg(all(windows, feature = "desktop"))]
pub use watchdog::network::{Routes, snapshot as route_state};
#[cfg(all(windows, feature = "desktop"))]
pub(crate) use watchdog::network::internet_hint;
mod packet;
#[cfg(any(windows, test))]
mod safety;
mod select;
mod snapshot;
pub mod split;
#[cfg(windows)]
mod supervisor;
#[cfg(windows)]
mod watchdog;
use std::io;
#[cfg(windows)]
use std::os::windows::io::{FromRawHandle, OwnedHandle};
#[cfg(any(windows, test))]
mod approval;
#[cfg(windows)]
mod launch;

// Built-in connectivity controls never come from saved routes or browsing history.
pub const DIAGNOSTIC_HOSTS: [&str; 4] = [
    "www.mozilla.org",
    "www.microsoft.com",
    "www.cloudflare.com",
    "www.iana.org",
];

/// The resolver transport and the packet filters must agree on these endpoints.
pub const DOH_V4: [std::net::Ipv4Addr; 2] = [
    std::net::Ipv4Addr::new(1, 1, 1, 1),
    std::net::Ipv4Addr::new(1, 0, 0, 1),
];

// Only inspect the first bytes of a response to a TLS ClientHello. Keep a
// count, not the bytes or any part of the HTTP headers or response body.
#[cfg(all(windows, feature = "dev-live"))]
#[derive(Default)]
struct HttpPrefix(u8);

#[cfg(all(windows, feature = "dev-live"))]
impl HttpPrefix {
    fn feed(&mut self, bytes: &[u8]) -> Option<bool> {
        const HTTP: &[u8] = b"HTTP/";
        let left = HTTP.get(self.0 as usize..)?;
        let n = left.len().min(bytes.len());
        if left[..n] != bytes[..n] {
            self.0 = u8::MAX;
            return Some(false);
        }
        self.0 += n as u8;
        (n == left.len()).then_some(true)
    }
}

/// OONI blocking-fingerprints ooni.tr_6: exact match, not a whole ISP range.
/// Resolver disagreement alone is not a block-page fingerprint.
pub fn known_block_page(ip: std::net::IpAddr) -> bool {
    ip.to_canonical() == std::net::IpAddr::from([195, 175, 254, 2])
}

/// Only the panel that created the event can request this drain. Looking up
/// the global name here could stop an unrelated session during startup.
#[cfg(all(windows, feature = "desktop"))]
pub fn emergency_stop() -> io::Result<()> {
    supervisor::signal_own_worker()
}

/// Setup runs elevated. Use exactly the service's orphan cleanup, including
/// its worker exclusion and guardian check. Never stop a driver or service.
#[cfg(all(windows, feature = "desktop"))]
pub fn restore_offline() -> io::Result<()> {
    service::cleanup()
}

/// Verify network rollback while the setup service remains paused and idle.
/// Returns false if driver evidence is inconclusive. Never stops another driver.
#[cfg(all(windows, feature = "desktop"))]
pub fn verify_removal(install_dir: &std::path::Path) -> io::Result<bool> {
    service::verify_removal(install_dir)
}

#[cfg(windows)]
pub fn standard_user() -> bool {
    owner::standard_panel().is_some()
}

#[cfg(all(windows, feature = "desktop"))]
pub fn resume_event() -> io::Result<OwnedHandle> {
    service::resume_event()
}

#[cfg(all(windows, feature = "desktop"))]
pub fn repair_dns() -> io::Result<()> {
    launch::repair_dns()
}

#[cfg(all(windows, feature = "desktop"))]
pub fn network_ready() -> io::Result<()> {
    watchdog::require_network(true)
}

/// Read SCM state without opening a session, starting the service or waiting for boot.
#[cfg(all(windows, feature = "desktop"))]
pub fn service_ready() -> io::Result<()> {
    service::service_pid().map(drop)
}

/// Verify the authenticated panel-to-SCM request channel without changing state.
#[cfg(all(windows, feature = "desktop"))]
pub fn service_health() -> io::Result<()> {
    service::health()
}

#[cfg(windows)]
pub fn packet_entry() -> io::Result<()> {
    let mut args = std::env::args_os().skip(1);
    service::restrict_loader()?;
    if !owner::service_identity() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    match (args.next(), args.next(), args.next(), args.next()) {
        (None, None, None, None) => service::dispatch(),
        (Some(role), None, None, None) if role == "packet-watchdog" => watchdog::watchdog(),
        (Some(role), Some(id), Some(pid), None) if role == "session" => {
            let id = approval::channel_id(id.to_str().ok_or(io::ErrorKind::InvalidInput)?)?;
            let pid = pid.to_str().and_then(|p| p.parse::<u32>().ok())
                .filter(|p| *p > 4).ok_or(io::ErrorKind::InvalidInput)?;
            supervisor::worker(id, pid)
        }
        _ => Err(io::ErrorKind::InvalidInput.into()),
    }
}
#[cfg(windows)]
use windows_sys::Win32::{
    Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE},
    Storage::FileSystem::{CreateFileW, OPEN_EXISTING},
};

#[cfg(windows)]
fn exclusive() -> io::Result<OwnedHandle> {
    use windows_sys::Win32::{
        Foundation::{ERROR_ALREADY_EXISTS, GetLastError, SetLastError},
        System::Threading::CreateMutexW,
    };
    unsafe {
        SetLastError(0);
        let handle = CreateMutexW(
            std::ptr::null(),
            0,
            windows_sys::w!(r"Global\RouteLeap.Automatic"),
        );
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let exists = GetLastError() == ERROR_ALREADY_EXISTS;
        let guard = OwnedHandle::from_raw_handle(handle);
        if exists {
            Err(io::ErrorKind::AlreadyExists.into())
        } else {
            Ok(guard)
        }
    }
}

#[derive(Debug, Default, Eq, PartialEq)]
pub struct Stats {
    #[cfg(all(windows, feature = "dev-live"))]
    pub(crate) bridge: Option<bridge::Counts>,
    #[cfg(all(windows, feature = "dev-live"))]
    pub(crate) feedback: Option<bridge::Feedback>,
    pub resets: usize,
    pub retries: usize,
    pub pending: usize,
    pub udp: usize,
    pub retired: usize,
    pub discovery: [u32; 3],
    /// Matched direct DNS A responses and the subset with a block fingerprint.
    pub dns: [u32; 2],
    /// Receive completions, fully submitted two- and three-segment batches.
    pub packets: [u32; 3],
    /// First matched SYN-ACK and pre-reply RST hop bytes, never an attribution.
    pub reset_hops: Option<[u8; 2]>,
}

const WORKER_VERSION: u32 = 0x524c_000b;
const HOPS: usize = 14 * size_of::<u32>();
type WorkerFrame = [u8; HOPS + 2];

fn worker_frame(
    stats: [u32; 5],
    discovery: [u32; 3],
    dns: [u32; 2],
    packets: [u32; 3],
    hops: Option<[u8; 2]>,
) -> WorkerFrame {
    let mut frame = [0; size_of::<WorkerFrame>()];
    for (chunk, value) in frame.as_chunks_mut::<4>().0.iter_mut().zip(
        std::iter::once(WORKER_VERSION)
            .chain(stats)
            .chain(discovery)
            .chain(dns)
            .chain(packets),
    ) {
        chunk.copy_from_slice(&value.to_le_bytes());
    }
    if let Some(pair) = hops {
        frame[HOPS..].copy_from_slice(&pair);
    }
    frame
}

fn worker_stats(frame: WorkerFrame) -> io::Result<Stats> {
    let [
        version,
        resets,
        retries,
        pending,
        udp,
        retired,
        requests,
        replies,
        adjusted,
        matched,
        blocked,
        received,
        two,
        three,
    ] = std::array::from_fn(|i| u32::from_le_bytes(frame[4 * i..4 * i + 4].try_into().unwrap()));
    if version != WORKER_VERSION
        || pending > 128
        || replies > requests
        || adjusted > requests
        || blocked > matched
        || two.saturating_add(three) > received
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let reset_hops = match [frame[HOPS], frame[HOPS + 1]] {
        [0, 0] => None,
        [0, _] | [_, 0] => return Err(io::ErrorKind::InvalidData.into()),
        pair => Some(pair),
    };
    Ok(Stats {
        resets: resets as usize,
        retries: retries as usize,
        pending: pending as usize,
        udp: udp as usize,
        retired: retired as usize,
        discovery: [requests, replies, adjusted],
        dns: [matched, blocked],
        packets: [received, two, three],
        reset_hops,
        #[cfg(feature = "dev-live")]
        bridge: None,
        #[cfg(feature = "dev-live")]
        feedback: None,
    })
}


// Do not run concurrently with a still-loaded driver from an older installation.
fn require_no_legacy_device() -> io::Result<()> {
    let handle = unsafe {
        CreateFileW(
            windows_sys::w!(r"\\.\Global\RouteLeapStream"),
            GENERIC_READ | GENERIC_WRITE,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE && io::Error::last_os_error().kind() == io::ErrorKind::NotFound {
        return Ok(());
    }
    if handle != INVALID_HANDLE_VALUE {
        drop(unsafe { OwnedHandle::from_raw_handle(handle) });
    }
    Err(io::ErrorKind::AlreadyExists.into())
}
