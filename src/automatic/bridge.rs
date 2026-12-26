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
    net::Ipv4Addr,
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
    pub(crate) outer: u16,
    pub(crate) dns: u16,
    pub(crate) selective: bool,
    pub(crate) automatic: bool,
}

impl Spec {
    pub(super) fn write(self, stream: &mut File) -> io::Result<()> {
        let mut bytes = [0; 27];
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
        let mut bytes = [0; 27];
        stream.read_exact(&mut bytes)?;
        let ip = |i: usize| Ipv4Addr::new(bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]);
        let spec = Self {
            targets: std::array::from_fn(|i| ip(4 * i)),
            tunnel: ip(16),
            mtu: u16::from_be_bytes([bytes[25], bytes[26]]),
            outer: u16::from_be_bytes([bytes[20], bytes[21]]),
            dns: u16::from_be_bytes([bytes[22], bytes[23]]),
            selective: bytes[24] != 0,
            automatic: bytes[24] == 2,
        };
        if bytes[24] > 2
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
pub(super) type Counts = [u32; DIRECT_OUT + 2];
// Wide route indices and two 2,048-bit masks are not compatible with 64-slot frames.
pub(super) const VERSION: u32 = super::WORKER_VERSION | 0x1000_4000;
pub(super) const COUNTS_END: usize = size_of::<u32>() + size_of::<Counts>();
pub(super) const FRAME_SIZE: usize = COUNTS_END + FEEDBACK_LEN;

pub(crate) struct Pipe {
    file: File,
    readable: OwnedHandle,
    notify: OwnedHandle,
    stop: Option<OwnedHandle>,
    metrics: [u32; 3],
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

impl Pipe {
    pub(super) fn server(id: u128) -> io::Result<Self> {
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
                256 * 1024,
                256 * 1024,
                0,
                acl.attributes(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Self::configure(unsafe { File::from_raw_handle(raw) }, id, true)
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
        Self::configure(file, id, false)
    }

    // Only the authenticated pipe carries bytes. Auto-reset events coalesce
    // notifications for bursts, so each consumer drains before sleeping.
    fn configure(file: File, id: u128, server: bool) -> io::Result<Self> {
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
        let stop = if server {
            let raw = unsafe { OpenEventW(0x0010_0000, 0, super::watchdog::STOP_EVENT) };
            if raw.is_null() {
                return Err(io::Error::last_os_error());
            }
            Some(unsafe { OwnedHandle::from_raw_handle(raw) })
        } else {
            None
        };
        Ok(Self {
            file,
            readable: event(server)?,
            notify: event(!server)?,
            stop,
            metrics: [0; 3],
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
    pub(crate) fn send(&mut self, packet: &[u8]) -> io::Result<bool> {
        if !(20..=MAX_MTU).contains(&packet.len())
            || packet[0] >> 4 != 4
            || usize::from(u16::from_be_bytes([packet[2], packet[3]])) != packet.len()
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let buf = &mut self.outgoing;
        let size = packet.len() + 8;
        buf[..8].copy_from_slice(&stamp().to_le_bytes());
        buf[8..size].copy_from_slice(packet);
        // NOWAIT message writes are all-or-nothing: never append a partial frame.
        match self.file.write(&buf[..size])? {
            0 => {
                self.metrics[2] = self.metrics[2].saturating_add(1);
                Ok(false)
            }
            n if n == size => {
                if unsafe { SetEvent(self.notify.as_raw_handle()) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(true)
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "partial L3 message write",
            )),
        }
    }

    pub(crate) fn recv<'a>(&mut self, buf: &'a mut [u8; ENVELOPE]) -> io::Result<Option<&'a mut [u8]>> {
        // File::read may report an empty NOWAIT pipe as Ok(0). Probe the
        // connection separately; there is only one reader on either end.
        let mut available = 0;
        let mut first = 0;
        if unsafe {
            PeekNamedPipe(
                self.file.as_raw_handle(),
                null_mut(),
                0,
                null_mut(),
                &mut available,
                &mut first,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if available == 0 || first == 0 {
            return Ok(None);
        }
        // available counts *all* queued bytes. first describes only the next
        // atomic message. Never consume a partial frame as a fresh IP packet.
        let read_start = stamp();
        let expected = first as usize;
        if !(28..=buf.len()).contains(&expected) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid L3 envelope size {expected}"),
            ));
        }
        let n = self.file.read(&mut buf[..expected])?;
        if n == 0 {
            // A disconnect is detected by PeekNamedPipe on the next iteration.
            return Ok(None);
        }
        if n != expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("short L3 message {n}/{expected}"),
            ));
        }
        let ip_len = usize::from(u16::from_be_bytes([buf[10], buf[11]]));
        if buf[8] >> 4 != 4 || ip_len != n - 8 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid IPv4 frame: wire={n} ip_len={ip_len}"),
            ));
        }
        let sent = u64::from_le_bytes(buf[..8].try_into().unwrap());
        let received = stamp();
        let elapsed = received
            .checked_sub(sent)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "L3 clock regression"))?;
        // Independent observations, not mutually exclusive causal diagnoses.
        if elapsed > 100_000 {
            self.slow[0] = self.slow[0].saturating_add(1);
            self.slow[1] = self.slow[1].saturating_add(u32::from(available > first));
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
