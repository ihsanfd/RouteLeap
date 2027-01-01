// SPDX-License-Identifier: AGPL-3.0-only
//! One local message-mode pipe per authenticated controller/worker pair.
//! Control messages use separate authenticated pipes, not the L3 data stream.
mod control;
use super::{DOH_V4, known_block_page, launch};
use crate::paths::wide;
pub(crate) use control::*;
use std::{
    ffi::OsStr,
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    net::{Ipv4Addr, Ipv6Addr},
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    ptr::{null, null_mut},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{ERROR_ALREADY_EXISTS, GetLastError, INVALID_HANDLE_VALUE, SetLastError},
    Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION,
    },
    System::{
        Pipes::{
            CreateNamedPipeW, GetNamedPipeServerProcessId, PIPE_NOWAIT, PIPE_READMODE_MESSAGE,
            PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_MESSAGE, PeekNamedPipe, SetNamedPipeHandleState,
        },
        Threading::{CreateEventW, OpenEventW, SetEvent},
    },
};

pub(crate) const MAX_MTU: usize = 1420;
pub(crate) const ENVELOPE: usize = MAX_MTU + 8;
const DATA_MODE: u32 = PIPE_NOWAIT | PIPE_READMODE_MESSAGE;

#[derive(Clone, Copy)]
pub(crate) struct Spec {
    pub(crate) mtu: u16,
    pub(crate) targets: [Ipv4Addr; 4],
    pub(crate) tunnel: Ipv4Addr,
    pub(crate) tunnel6: Option<Ipv6Addr>,
    pub(crate) outer: u16,
    pub(crate) dns: u16,
    pub(crate) selective: bool,
    pub(crate) automatic: bool,
}

impl Spec {
    pub(super) fn write(self, stream: &mut File) -> io::Result<()> {
        let mut bytes = [0; 44];
        if let Some(addr) = self.tunnel6 {
            bytes[27] = 1;
            bytes[28..44].copy_from_slice(&addr.octets());
        }
        for (addr, chunk) in self.targets.into_iter().chain([self.tunnel]).zip(bytes.as_chunks_mut::<4>().0) {
            *chunk = addr.octets();
        }
        bytes[20..22].copy_from_slice(&self.outer.to_be_bytes());
        bytes[22..24].copy_from_slice(&self.dns.to_be_bytes());
        bytes[24] = if self.automatic {
            2
        } else {
            u8::from(self.selective)
        };
        bytes[25..27].copy_from_slice(&self.mtu.to_be_bytes());
        stream.write_all(&bytes)
    }

    pub(super) fn read(stream: &mut File) -> io::Result<Self> {
        let mut bytes = [0; 44];
        stream.read_exact(&mut bytes)?;
        let ip = |i: usize| Ipv4Addr::new(bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]);
        let spec = Self {
            targets: std::array::from_fn(|i| ip(4 * i)),
            tunnel: ip(16),
            tunnel6: (bytes[27] == 1).then(|| Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[28..44]).unwrap())),
            mtu: u16::from_be_bytes([bytes[25], bytes[26]]),
            outer: u16::from_be_bytes([bytes[20], bytes[21]]),
            dns: u16::from_be_bytes([bytes[22], bytes[23]]),
            selective: bytes[24] != 0,
            automatic: bytes[24] == 2,
        };
        if bytes[24] > 2
            || bytes[27] > 1
            || (bytes[27] == 0 && bytes[28..44].iter().any(|&b| b != 0))
            || spec.tunnel6.is_some_and(|ip| !spec.selective || ip.is_unspecified()
                || ip.is_loopback() || ip.is_multicast() || ip.is_unicast_link_local()
                || ip.to_ipv4_mapped().is_some())
            || !(1280..=MAX_MTU as u16).contains(&spec.mtu)
            || spec.targets.iter().any(|&addr| {
                if spec.selective {
                    return !addr.is_unspecified();
                }
                !crate::client_hello::public(addr.into())
                    || known_block_page(addr.into())
                    || DOH_V4.contains(&addr)
            })
            || spec.outer == 0
            || spec.dns == 0
            || spec.dns == spec.outer
            || spec.tunnel.is_loopback()
            || spec.tunnel.is_multicast()
            || spec.tunnel.is_unspecified()
            || spec.tunnel.is_broadcast()
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(spec)
    }
}

// Counters are in the fixed-width control reply, never queued behind packet data.
pub(super) const MEDIA_COUNTS: usize = 50;
pub(super) const DIRECT_OUT: usize = 28 + MEDIA_COUNTS;
pub(super) const DELIVERY: usize = DIRECT_OUT + 2;
pub(super) const DELIVERY_LEN: usize = 14;
pub(super) type Counts = [u32; DELIVERY + DELIVERY_LEN];
// Reject workers that cannot distinguish observations from direct exceptions.
pub(super) const VERSION: u32 = super::WORKER_VERSION | 0x1001_d000;
pub(super) const COUNTS_END: usize = size_of::<u32>() + size_of::<Counts>();
pub(super) const FRAME_SIZE: usize = COUNTS_END + FEEDBACK_LEN;

pub(crate) struct Pipe {
    file: File,
    readable: OwnedHandle,
    notify: OwnedHandle,
    stop: Option<OwnedHandle>,
    metrics: [u32; 3],
    // Lower bound on unread bytes from the last peek. Each side has one reader.
    queued: u32,
    // Controller only. No allocation until the kernel refuses a whole message.
    deferred: std::collections::VecDeque<(usize, [u8; ENVELOPE])>,
    // 50 us buckets; packet latency is bounded at one second.
    latency: [Option<Box<[u32; 256]>>; 79],
    outgoing: [u8; ENVELOPE],
    slow: [u32; 3],
}

// Kernel-wide monotonic 100 ns units, independent of the process, CPU
// and wall clock. No per-endpoint clock conversion or suspend time.
fn stamp() -> u64 {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn QueryUnbiasedInterruptTimePrecise(time: *mut u64);
    }
    let mut now = 0;
    unsafe {
        QueryUnbiasedInterruptTimePrecise(&mut now);
    }
    now
}

fn valid_frame(packet: &[u8]) -> bool {
    if !(20..=MAX_MTU).contains(&packet.len()) { return false; }
    match packet[0] >> 4 {
        4 => usize::from(u16::from_be_bytes([packet[2], packet[3]])) == packet.len(),
        6 if packet.len() >= 40 => 40 + usize::from(u16::from_be_bytes([packet[4], packet[5]])) == packet.len(),
        _ => false,
    }
}

// A stalled reader accepted 610 frames at MTU 1280 (at least 550 at 1420).
// Cover the remainder of a 1,536-frame burst without enlarging either pipe.
const BURST_RESERVE: usize = 1024;

impl Pipe {
    pub(super) fn server(id: u128) -> io::Result<Self> {
        let raw = unsafe { OpenEventW(0x0010_0000, 0, super::watchdog::STOP_EVENT) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        Self::with_stop(id, unsafe { OwnedHandle::from_raw_handle(raw) })
    }

    fn with_stop(id: u128, stop: OwnedHandle) -> io::Result<Self> {
        let path = wide(OsStr::new(&launch::name(id, "l3")));
        let acl = super::service::Security::private()?;
        let raw = unsafe {
            CreateNamedPipeW(
                path.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_MESSAGE
                    | PIPE_READMODE_MESSAGE
                    | PIPE_NOWAIT
                    | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                // Only the download direction needs room for simultaneous page bursts.
                // Keep writes nonblocking and the reverse queue small.
                768 * 1024,
                256 * 1024,
                0,
                acl.attributes(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Self::configure(unsafe { File::from_raw_handle(raw) }, id, Some(stop))
    }

    pub(super) fn accept(self, child: &OwnedHandle) -> io::Result<Self> {
        // Unlike the control channels, L3 writes must never block on a full queue.
        launch::accept(&self.file, child, Instant::now() + Duration::from_secs(2), DATA_MODE)?;
        Ok(self)
    }

    pub(super) fn client(id: u128, panel: u32) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(launch::name(id, "l3"))?;
        let mut pid = 0;
        if unsafe { GetNamedPipeServerProcessId(file.as_raw_handle(), &mut pid) } == 0
            || pid != panel
            || pid == 0
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Self::configure(file, id, None)
    }

    // Only the authenticated pipe carries bytes. Auto-reset events coalesce
    // notifications for bursts, so each consumer drains before sleeping.
    fn configure(file: File, id: u128, stop: Option<OwnedHandle>) -> io::Result<Self> {
        let server = stop.is_some();
        let event = |outbound: bool| -> io::Result<OwnedHandle> {
            let name = wide(OsStr::new(&format!(
                r"Global\RouteLeap.{id:032x}.l3.{}",
                u8::from(outbound)
            )));
            let raw = unsafe {
                if server {
                    let acl = super::service::Security::private()?;
                    SetLastError(0);
                    CreateEventW(acl.attributes(), 0, 0, name.as_ptr())
                } else {
                    OpenEventW(if outbound { 2 } else { 0x0010_0000 }, 0, name.as_ptr())
                }
            };
            if raw.is_null() {
                return Err(io::Error::last_os_error());
            }
            let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
            if server && unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
                return Err(io::Error::new(io::ErrorKind::AlreadyExists, "busy: L3 IPC event"));
            }
            Ok(handle)
        };
        if !server && unsafe { SetNamedPipeHandleState(file.as_raw_handle(), &DATA_MODE, null(), null()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            file,
            readable: event(server)?,
            notify: event(!server)?,
            stop,
            metrics: [0; 3],
            queued: 0,
            deferred: Default::default(),
            latency: std::array::from_fn(|_| None),
            outgoing: [0; ENVELOPE],
            slow: [0; 3],
        })
    }

    pub(crate) fn event(&self) -> windows_sys::Win32::Foundation::HANDLE {
        self.readable.as_raw_handle()
    }

    pub(crate) fn stop_event(&self) -> Option<windows_sys::Win32::Foundation::HANDLE> {
        self.stop.as_ref().map(AsRawHandle::as_raw_handle)
    }

    pub(crate) fn metrics(&self) -> [u32; 3] {
        self.metrics
    }

    pub(crate) fn latency_report(&self) -> [u32; 6] {
        let [n, max, _] = self.metrics;
        let ranks = [50u64, 95, 99].map(|pct| (u64::from(n) * pct).div_ceil(100));
        let mut report = [0; 6];
        report[3..].copy_from_slice(&self.slow);
        let mut next = 0;
        let mut seen = 0u64;
        if n == 0 {
            return report;
        }
        for (page, counts) in self.latency.iter().enumerate() {
            let Some(counts) = counts else { continue };
            for (offset, &count) in counts.iter().enumerate() {
                seen += u64::from(count);
                while seen >= ranks[next] {
                    report[next] = max.min((page * 256 + offset) as u32 * 50);
                    next += 1;
                    if next == ranks.len() {
                        return report;
                    }
                }
            }
        }
        report
    }
    fn wake_peer(&self) -> io::Result<()> {
        if unsafe { SetEvent(self.notify.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn write_frame(file: &mut File, frame: &[u8]) -> io::Result<bool> {
        // NOWAIT message writes are all-or-nothing. Never retry a partial write.
        match file.write(frame)? {
            0 => Ok(false),
            n if n == frame.len() => Ok(true),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "partial L3 message write",
            )),
        }
    }

    pub(crate) fn send(&mut self, packet: &[u8]) -> io::Result<bool> {
        if !valid_frame(packet) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let buf = &mut self.outgoing;
        let size = packet.len() + 8;
        buf[..8].copy_from_slice(&stamp().to_le_bytes());
        buf[8..size].copy_from_slice(packet);
        if self.deferred.is_empty() && Self::write_frame(&mut self.file, &buf[..size])? {
            self.wake_peer()?;
            return Ok(true);
        }
        // Never let a new datagram overtake a deferred one. The privileged
        // capture worker must not accumulate a second, outbound backlog.
        if self.stop.is_none() || self.deferred.len() == BURST_RESERVE {
            self.metrics[2] = self.metrics[2].saturating_add(1);
            return Ok(false);
        }
        if self.deferred.capacity() == 0 {
            self.deferred.reserve_exact(BURST_RESERVE);
        }
        self.deferred.push_back((size, *buf));
        Ok(true)
    }

    // The controller is the only producer. One WireGuard datagram can yield
    // at most one L3 frame, so a free slot guarantees admission after decrypt.
    pub(crate) fn return_credit(&self) -> bool {
        self.deferred.len() < BURST_RESERVE
    }

    pub(crate) fn flush_deferred(&mut self) -> io::Result<bool> {
        // Preserve admission timestamps, including for stale-frame rejection.
        // Bound each turn so that control, upload and WireGuard timers run too.
        let before = self.deferred.len();
        for _ in 0..before.min(64) {
            let (size, frame) = self.deferred.front().unwrap();
            if !Self::write_frame(&mut self.file, &frame[..*size])? {
                break;
            }
            self.deferred.pop_front();
        }
        if self.deferred.len() == before {
            return Ok(false);
        }
        self.wake_peer()?;
        Ok(true)
    }

    pub(crate) fn cancel_deferred(&mut self) -> u64 {
        let count = self.deferred.len();
        self.deferred.clear();
        count as u64
    }

    pub(crate) fn recv<'a>(&mut self, buf: &'a mut [u8; ENVELOPE]) -> io::Result<Option<&'a mut [u8]>> {
        // Peek only when the previous snapshot is exhausted. More writes may
        // append data, but cannot change the length of any queued message.
        // PIPE_READMODE_MESSAGE returns one complete envelope or ERROR_MORE_DATA.
        let mut first = 0;
        if self.queued == 0 {
            if unsafe {
                PeekNamedPipe(
                    self.file.as_raw_handle(),
                    null_mut(),
                    0,
                    null_mut(),
                    &mut self.queued,
                    &mut first,
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            if self.queued == 0 {
                return Ok(None);
            }
            if !(28..=ENVELOPE as u32).contains(&first) {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
        let read_start = stamp();
        let n = self.file.read(buf)?;
        if n < 28 || n > self.queued as usize || (first != 0 && n != first as usize) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.queued -= n as u32;
        // Reuse the reverse doorbell as a space notification. A sender blocked
        // by a full download pipe must wake even if there are no more UDP reads.
        if self.stop.is_none()
            && self.queued >= 32 * ENVELOPE as u32
            && self.metrics[0].is_multiple_of(32)
        {
            self.wake_peer()?;
        }
        if !valid_frame(&buf[8..n]) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid IP frame"));
        }
        let sent = u64::from_le_bytes(buf[..8].try_into().unwrap());
        let received = stamp();
        let elapsed = received
            .checked_sub(sent)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "L3 clock regression"))?;
        // Independent observations, not mutually exclusive causal diagnoses.
        if elapsed > 100_000 {
            self.slow[0] = self.slow[0].saturating_add(1);
            self.slow[1] = self.slow[1].saturating_add(u32::from(self.queued != 0));
            self.slow[2] = self.slow[2].saturating_add(u32::from(received.saturating_sub(read_start) > 100_000));
        }
        // The entire stale datagram was consumed. Do not tear down otherwise
        // healthy TCP/UDP flows; the separate control lease still bounds stalls.
        if elapsed > 10_000_000 {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "stale L3 datagram"));
        }
        self.metrics[0] = self.metrics[0].saturating_add(1);
        let us = elapsed.div_ceil(10) as u32;
        self.metrics[1] = self.metrics[1].max(us);
        let index = us.div_ceil(50) as usize;
        let page = self.latency[index / 256].get_or_insert_with(|| Box::new([0; 256]));
        page[index % 256] = page[index % 256].saturating_add(1);
        Ok(Some(&mut buf[8..n]))
    }
}
