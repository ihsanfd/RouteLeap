// SPDX-License-Identifier: AGPL-3.0-only
use super::{BUFFER, Session, TICK, random};
use crate::automatic::bridge::{Pipe, Spec};
use crate::tunnel::TunnelConfig;
use boringtun::noise::{TunnResult, errors::WireGuardError};
use std::os::windows::io::{AsRawHandle, AsRawSocket, FromRawHandle, OwnedHandle};
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, UdpSocket},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT},
    NetworkManagement::IpHelper::{GetBestRoute2, MIB_IPFORWARD_ROW2},
    Networking::WinSock::{
        AF_INET, FD_READ, IP_MTU, IPPROTO_IP, SO_RCVBUF, SOCKADDR_INET, SOL_SOCKET, WSAEMSGSIZE,
        WSAEnumNetworkEvents, WSAEventSelect, WSAGetLastError, WSANETWORKEVENTS, getsockopt,
        setsockopt,
    },
    System::Threading::{CreateEventW, WaitForMultipleObjects, WaitForSingleObject},
};

// Size for the whole scheduling gap, not just the tail after IPC fills:
// Winsock can discard datagrams before the controller gets its first turn.
fn prepare_return_socket(socket: &UdpSocket, target: i32) -> bool {
    const FALLBACK: i32 = 4 * 1024 * 1024;
    let raw = socket.as_raw_socket() as _;
    let capacity = || {
        let mut current = 0i32;
        let mut len = size_of::<i32>() as i32;
        // SAFETY: SO_RCVBUF reads one Winsock int on the borrowed socket.
        let status = unsafe {
            getsockopt(
                raw,
                SOL_SOCKET,
                SO_RCVBUF,
                (&raw mut current).cast(),
                &mut len,
            )
        };
        (status == 0 && len == size_of::<i32>() as i32).then_some(current)
    };
    let Some(mut current) = capacity() else {
        return false;
    };
    for size in [target, FALLBACK] {
        if current >= size {
            break;
        }
        // SAFETY: size is an initialized Winsock int, live for this call.
        let status = unsafe {
            setsockopt(
                raw,
                SOL_SOCKET,
                SO_RCVBUF,
                (&raw const size).cast(),
                size_of::<i32>() as i32,
            )
        };
        if status == 0 {
            // A provider may clamp a successful request. Never shrink an
            // existing larger window, or report unverified capacity.
            let Some(actual) = capacity() else {
                return false;
            };
            current = actual;
        }
    }
    current >= target
}

struct ReturnWindow<'a> {
    socket: &'a UdpSocket,
    expandable: bool,
}

impl<'a> ReturnWindow<'a> {
    // One 100 ms scheduling gap at 1 Gbit/s. Allow a second gap only
    // when both the pipe and the bounded plaintext reserve actually fill.
    const WINDOW: i32 = 1_000_000_000 / 8 / 10;

    fn new(socket: &'a UdpSocket) -> Self {
        let expandable = prepare_return_socket(socket, Self::WINDOW);
        if !expandable {
            eprintln!("wire_receive_window=limited");
        }
        Self { socket, expandable }
    }

    fn receive(&mut self, pipe: &Pipe, buf: &mut [u8]) -> io::Result<Option<usize>> {
        if !pipe.return_credit() {
            // At most one change under pressure per socket. Never shrink
            // a live receive queue, spin on a failed resize, or decrypt
            // another datagram without room for its return frame.
            if std::mem::take(&mut self.expandable)
                && !prepare_return_socket(self.socket, Self::WINDOW * 2)
            {
                eprintln!("wire_receive_burst=limited");
            }
            return Ok(None);
        }
        match self.socket.recv(buf) {
            Ok(n) => Ok(Some(n)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e),
        }
    }
}

// WSAPoll's short timeouts can round up to an entire Windows timer tick.
// Wait for actual WireGuard reads or IPC writes, not periodic packet polls.
struct SocketEvent(usize, OwnedHandle);
impl SocketEvent {
    fn new(socket: &UdpSocket) -> io::Result<Self> {
        let raw = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let event = Self(socket.as_raw_socket() as usize, unsafe {
            OwnedHandle::from_raw_handle(raw)
        });
        if unsafe { WSAEventSelect(event.0, raw as _, FD_READ as i32) } != 0 {
            return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
        }
        Ok(event)
    }

    fn wait(&self, pipe: &Pipe, deadline: Instant) -> io::Result<()> {
        let mut events = [self.1.as_raw_handle(), pipe.event(), std::ptr::null_mut()];
        let count = if let Some(stop) = pipe.stop_event() {
            events[2] = stop;
            3
        } else {
            2
        };
        let ms = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .min(250) as u32;
        // A readable UDP socket must not spin the loop while the reader is
        // stalled. Keep the pipe's space/upload event, stop event and timers.
        let skip = usize::from(!pipe.return_credit());
        let handles = &events[skip..count];
        let result =
            unsafe { WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, ms.max(1)) };
        match result {
            0 if skip != 0 => (),
            0 => {
                let mut info = WSANETWORKEVENTS::default();
                if unsafe { WSAEnumNetworkEvents(self.0, events[0] as _, &mut info) } != 0 {
                    return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
                }
                if info.iErrorCode[0] != 0 {
                    return Err(io::Error::from_raw_os_error(info.iErrorCode[0]));
                }
            }
            1 | 2 | WAIT_TIMEOUT => (),
            _ => return Err(io::Error::last_os_error()),
        }
        Ok(())
    }
}
impl Drop for SocketEvent {
    fn drop(&mut self) {
        unsafe {
            WSAEventSelect(self.0, 0 as _, 0);
        }
    }
}

pub(crate) use super::wiresock::require_wiresock_closed;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Route {
    interface: u32,
    source: u32,
    gateway: u32,
}

// A route lookup only: no packet is sent and no address is logged.
fn route(peer: std::net::SocketAddr) -> Option<Route> {
    let std::net::SocketAddr::V4(peer) = peer else { return None };
    let mut destination = SOCKADDR_INET::default();
    destination.Ipv4.sin_family = AF_INET;
    destination.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(peer.ip().octets());
    let mut row = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    if unsafe {
        GetBestRoute2(std::ptr::null(), 0, std::ptr::null(), &destination, 0, &mut row, &mut source)
    } != 0 {
        return None;
    }
    Some(Route {
        interface: row.InterfaceIndex,
        source: unsafe { source.Ipv4.sin_addr.S_un.S_addr },
        gateway: unsafe { row.NextHop.Ipv4.sin_addr.S_un.S_addr },
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NetworkAction { Continue, Revalidate, Restart }

fn network_action(baseline: Option<Route>, current: Option<Route>, resumed: bool) -> NetworkAction {
    if current != baseline {
        NetworkAction::Restart
    } else if resumed {
        NetworkAction::Revalidate
    } else {
        NetworkAction::Continue
    }
}

// IP_MTU is the Windows estimate for this connected IPv4 socket, including
// the selected local interface. No packets or privileged operations are needed.
fn effective_mtu(socket: &UdpSocket, profile: u16) -> io::Result<u16> {
    let mut outer = 0u32;
    let mut len = std::mem::size_of_val(&outer) as i32;
    if unsafe {
        getsockopt(
            socket.as_raw_socket() as _,
            IPPROTO_IP,
            IP_MTU,
            (&mut outer as *mut u32).cast(),
            &mut len,
        )
    } != 0
    {
        let error = io::Error::from_raw_os_error(unsafe { WSAGetLastError() });
        return Err(io::Error::other(format!("cannot determine WireGuard outer path MTU: {error}")));
    }
    if len != std::mem::size_of_val(&outer) as i32 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid WireGuard outer path MTU response"));
    }
    inner_mtu(outer, profile)
}

fn inner_mtu(outer: u32, profile: u16) -> io::Result<u16> {
    // IPv4 + UDP + WireGuard data header and tag: 20 + 8 + 32.
    // Round down before applying the profile so even 16-byte padded payloads fit.
    let ceiling = (outer.saturating_sub(60) / 16) * 16;
    let mtu = ceiling.min(u32::from(profile)).min(1420);
    if mtu < 1280 {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "WireGuard outer path MTU cannot support the minimum inner MTU of 1280"));
    }
    Ok(mtu as u16)
}

#[derive(Default)]
pub(crate) struct Counters {
    tx: AtomicU64,
    rx: AtomicU64,
    drops: AtomicU64,
    ipc_failures: AtomicU64,
    shutdown_aborted: AtomicU64,
    stale_out: AtomicU64,
    packet_too_big: AtomicU64,
    rehandshakes: AtomicU64,
    reconnect_attempts: AtomicU64,
    reconnect_successes: AtomicU64,
}
impl Counters {
    pub fn bytes(&self) -> [u64; 2] {
        [
            self.tx.load(Ordering::Relaxed),
            self.rx.load(Ordering::Relaxed),
        ]
    }
    pub(crate) fn reconnects(&self) -> u32 {
        self.reconnect_successes.load(Ordering::Relaxed).min(u32::MAX as u64) as u32
    }

    pub(crate) fn packet_too_big(&self) -> u64 {
        self.packet_too_big.load(Ordering::Relaxed)
    }

    pub(crate) fn health(&self) -> [u64; 3] {
        [
            self.drops.load(Ordering::Relaxed),
            self.ipc_failures.load(Ordering::Relaxed),
            self.rehandshakes.load(Ordering::Relaxed),
        ]
    }
    pub(crate) fn report(&self) {
        let [tx, rx] = self.bytes();
        println!("icmpv6_packet_too_big={}", self.packet_too_big());
        println!(
            "tunnel payload tx={tx} rx={rx} drops={} ipc_failures={} rehandshakes={} stale_out={} active_dropped={} active_ipc_errors={} shutdown_aborted={} reconnect_attempts={} reconnect_successes={}",
            self.drops.load(Ordering::Relaxed),
            self.ipc_failures.load(Ordering::Relaxed),
            self.rehandshakes.load(Ordering::Relaxed),
            self.stale_out.load(Ordering::Relaxed),
            self.drops.load(Ordering::Relaxed),
            self.ipc_failures.load(Ordering::Relaxed),
            self.shutdown_aborted.load(Ordering::Relaxed),
            self.reconnect_attempts.load(Ordering::Relaxed),
            self.reconnect_successes.load(Ordering::Relaxed)
        );
    }
}

// Binding does not send traffic. A successful bind means this inner address is
// already assigned locally and must not be used by the virtual tunnel.
fn check_ipv6_conflict(address: Option<Ipv6Addr>) -> io::Result<()> {
    let Some(address) = address else { return Ok(()) };
    match UdpSocket::bind((address, 0)) {
        Ok(_) => Err(io::Error::new(io::ErrorKind::AddrInUse, "inner IPv6 address is assigned locally")),
        Err(error) if error.kind() == io::ErrorKind::AddrNotAvailable => Ok(()),
        Err(error) => Err(error),
    }
}

pub(crate) fn prepare<'a>(
    config: &'a TunnelConfig,
    targets: [Ipv4Addr; 4],
    timeout: Duration,
    cancelled: &dyn Fn() -> bool,
) -> io::Result<(Session<'a>, Spec, UdpSocket)> {
    if !config.supported_peer() || !crate::client_hello::public(config.endpoint().ip()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid tunnel endpoint",
        ));
    }
    let dns = Ipv4Addr::new(1, 1, 1, 1);
    let tunnel = config.probe_source(dns)?;
    let selective = targets == [Ipv4Addr::UNSPECIFIED; 4];
    if !selective {
        for target in targets {
            config.probe_source(target)?;
        }
    }
    let tunnel6 = if selective { config.tunnel_v6() } else { None };
    check_ipv6_conflict(tunnel6)?;
    require_wiresock_closed()?;
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    socket.connect((dns, 53))?;
    socket.set_read_timeout(Some(Duration::from_secs(8)))?;
    let dns_port = socket.local_addr()?.port();
    let session = Session::connect_cancellable(
        config,
        timeout,
        Some(config.keepalive_secs().unwrap_or(25)),
        cancelled,
    )?;
    let spec = Spec {
        targets,
        mtu: effective_mtu(&session.socket, config.mtu())?,
        tunnel,
        tunnel6,
        outer: session.local_port()?,
        dns: dns_port,
        selective,
        automatic: false,
    };
    Ok((session, spec, socket))
}

fn send_wire(socket: &UdpSocket, packet: &[u8], counters: &Counters) -> io::Result<()> {
    match socket.send(packet) {
        Ok(n) if n == packet.len() => Ok(()),
        Ok(_) => Err(io::ErrorKind::WriteZero.into()),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
            counters.drops.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
        Err(e) => Err(e),
    }
}

fn ipv6_valid(packet: &[u8], spec: Spec, outbound: bool) -> bool {
    let Some(tunnel) = spec.tunnel6 else { return false };
    if !spec.selective || packet.len() < 40 || packet.len() > usize::from(spec.mtu)
        || packet[0] >> 4 != 6
        || 40 + usize::from(u16::from_be_bytes([packet[4], packet[5]])) != packet.len()
    {
        return false;
    }
    let src = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).unwrap());
    let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).unwrap());
    let remote = if outbound {
        if src != tunnel { return false; }
        dst
    } else {
        if dst != tunnel { return false; }
        src
    };
    if !crate::client_hello::public(remote.into()) || crate::automatic::known_block_page(remote.into()) {
        return false;
    }
    let payload = &packet[40..];
    match packet[6] {
        6 if payload.len() >= 20 => {
            let header = usize::from(payload[12] >> 4) * 4;
            (20..=payload.len()).contains(&header)
        }
        17 if payload.len() >= 8 =>
            usize::from(u16::from_be_bytes([payload[4], payload[5]])) == payload.len(),
        _ => false,
    }
}

// Count only authenticated ICMPv6 errors quoting our own IPv6 source. This
// is diagnostic evidence, not a data packet or permission to change the MTU.
fn packet_too_big(packet: &[u8], spec: Spec) -> bool {
    let Some(local) = spec.tunnel6 else {
        return false;
    };
    packet.len() >= 88
        && packet[0] >> 4 == 6
        && packet[6] == 58
        && 40 + usize::from(u16::from_be_bytes([packet[4], packet[5]])) == packet.len()
        && packet[24..40] == local.octets()
        && packet[40..42] == [2, 0]
        && packet[44..48] != [0; 4]
        && packet[48] >> 4 == 6
        && packet[56..72] == local.octets()
}

fn inbound_valid(packet: &[u8], spec: Spec) -> bool {
    if packet.first().is_some_and(|v| v >> 4 == 6) {
        return ipv6_valid(packet, spec, false);
    }
    if packet.len() < 20 || packet.len() > usize::from(spec.mtu) || packet[0] >> 4 != 4 {
        return false;
    }
    let header = usize::from(packet[0] & 15) * 4;
    if header < 20
        || header > packet.len()
        || usize::from(u16::from_be_bytes([packet[2], packet[3]])) != packet.len()
    {
        return false;
    }
    let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    dst == spec.tunnel
        && (if spec.selective {
            crate::client_hello::public(src.into())
        } else {
            spec.targets.contains(&src) || src == Ipv4Addr::new(1, 1, 1, 1)
        })
}

fn stopping(stop: &AtomicBool, pipe: &Pipe) -> io::Result<bool> {
    if stop.load(Ordering::Acquire) {
        return Ok(true);
    }
    match pipe.stop_event() {
        Some(event) => match unsafe { WaitForSingleObject(event, 0) } {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            _ => Err(io::Error::last_os_error()),
        },
        None => Ok(false),
    }
}

use super::{network_error as recoverable, peer_address};

// Discard redirected traffic until the new peer session is authenticated. In
// particular, never let BoringTun queue old redirected packets across a reset.
fn discard_pending(pipe: &mut Pipe, counters: &Counters) -> io::Result<bool> {
    let mut packet = [0; crate::automatic::bridge::ENVELOPE];
    for _ in 0..32 {
        match pipe.recv(&mut packet) {
            Ok(Some(_)) => {
                counters.drops.fetch_add(1, Ordering::Relaxed);
                counters.stale_out.fetch_add(1, Ordering::Relaxed);
            }
            Ok(None) => return Ok(true),
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                counters.drops.fetch_add(1, Ordering::Relaxed);
                counters.stale_out.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(false)
}

/// The current route is no longer valid for the authenticated session.
#[derive(Debug)]
pub(crate) struct NetworkChanged;

impl std::fmt::Display for NetworkChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("network changed; drain the current session")
    }
}

impl std::error::Error for NetworkChanged {}

impl NetworkChanged {
    fn error() -> io::Error {
        io::Error::new(io::ErrorKind::AddrNotAvailable, Self)
    }

    pub(crate) fn matches(error: &io::Error) -> bool {
        error.get_ref().is_some_and(|cause| cause.is::<Self>())
    }
}

fn revalidate_peer(
    pipe: &mut Pipe,
    stop: &AtomicBool,
    counters: &Counters,
    revalidate: &(dyn Fn() -> io::Result<bool> + Sync),
) -> io::Result<bool> {
    for attempt in 0..6 {
        if stopping(stop, pipe)? {
            return Ok(false);
        }
        match revalidate() {
            Ok(true) => return Ok(true),
            Ok(false) => return Err(NetworkChanged::error()),
            Err(e) if matches!(e.kind(), io::ErrorKind::PermissionDenied | io::ErrorKind::Interrupted | io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput) || attempt == 5 => return Err(e),
            Err(_) => (),
        }
        let end = Instant::now() + Duration::from_millis(250u64 << attempt);
        while Instant::now() < end {
            if stopping(stop, pipe)? {
                return Ok(false);
            }
            discard_pending(pipe, counters)?;
            std::thread::sleep(end.saturating_duration_since(Instant::now()).min(Duration::from_millis(100)));
        }
    }
    unreachable!()
}

fn reconnect(
    session: &mut Session<'_>,
    pipe: &mut Pipe,
    stop: &AtomicBool,
    counters: &Counters,
    baseline: Option<Route>,
) -> io::Result<bool> {
    let ready = SocketEvent::new(&session.socket)?;
    let port = session.local_port()?;
    let mut wire = [0; BUFFER];
    let mut output = [0; BUFFER];
    for attempt in 0..6 {
        let delay = Duration::from_millis(250u64 << attempt);
        let until = Instant::now() + delay;
        while Instant::now() < until {
            if stopping(stop, pipe)? {
                return Ok(false);
            }
            discard_pending(pipe, counters)?;
            match ready.wait(pipe, until) {
                Ok(()) => (),
                Err(e) if recoverable(&e) => (),
                Err(e) => return Err(e),
            }
        }
        if route(peer_address(session.config, session.peer_index)) != baseline {
            return Err(NetworkChanged::error());
        }
        counters.reconnect_attempts.fetch_add(1, Ordering::Relaxed);
        session.reset_tunnel()?;
        // The UDP socket and its exclusion port stay unchanged across peers.
        session.peer_index = (session.peer_index + 1) % (1 + session.config.alternatives.len());
        let endpoint = peer_address(session.config, session.peer_index);
        if route(endpoint) != baseline {
            return Err(NetworkChanged::error());
        }
        if let Err(e) = session.socket.connect(endpoint) {
            if recoverable(&e) {
                continue;
            }
            return Err(e);
        }
        if session.local_port()? != port {
            return Err(io::Error::other("WireGuard socket exclusion changed"));
        }
        let end = Instant::now() + Duration::from_secs(5);
        match session.tunnel.format_handshake_initiation(&mut output, false) {
            TunnResult::WriteToNetwork(data) => {
                match session.socket.send(data) {
                    Ok(n) if n == data.len() => (),
                    Ok(_) => return Err(io::ErrorKind::WriteZero.into()),
                    Err(e) if recoverable(&e) || e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(e) => return Err(e),
                }
            }
            _ => return Err(io::Error::other("WireGuard handshake state error")),
        }
        while Instant::now() < end {
            if stopping(stop, pipe)? {
                return Ok(false);
            }
            discard_pending(pipe, counters)?;
            match session.socket.recv(&mut wire) {
                Ok(n) if n > 0 => {
                    let mut input = &wire[..n];
                    while let TunnResult::WriteToNetwork(data) =
                        session.tunnel.decapsulate(Some(endpoint.ip()), input, &mut output)
                    {
                        match session.socket.send(data) {
                            Ok(n) if n == data.len() => (),
                            Ok(_) => return Err(io::ErrorKind::WriteZero.into()),
                            Err(e) if recoverable(&e) || e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(e) => return Err(e),
                        }
                        input = &[];
                    }
                    if session.tunnel.time_since_last_handshake().is_some() {
                        // Drop anything queued during authentication before reopening forwarding.
                        while !discard_pending(pipe, counters)? {
                            if stopping(stop, pipe)? {
                                return Ok(false);
                            }
                            if Instant::now() >= end {
                                return Err(io::Error::new(io::ErrorKind::TimedOut, "redirected traffic did not drain"));
                            }
                        }
                        if route(peer_address(session.config, session.peer_index)) != baseline {
                            return Err(NetworkChanged::error());
                        }
                        counters.reconnect_successes.fetch_add(1, Ordering::Relaxed);
                        session.next_tick = Instant::now() + TICK;
                        return Ok(true);
                    }
                }
                Ok(_) => (),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
                Err(e) if e.raw_os_error() == Some(WSAEMSGSIZE) => (),
                Err(e) if recoverable(&e) => break,
                Err(e) => return Err(e),
            }
            let now = Instant::now();
            if now >= session.next_tick {
                match session.tunnel.update_timers(&mut output) {
                    TunnResult::WriteToNetwork(data) => {
                        match session.socket.send(data) {
                            Ok(n) if n == data.len() => (),
                            Ok(_) => return Err(io::ErrorKind::WriteZero.into()),
                            Err(e) if recoverable(&e) || e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(e) => return Err(e),
                        }
                    }
                    TunnResult::Done => (),
                    TunnResult::Err(WireGuardError::ConnectionExpired) => break,
                    _ => return Err(io::Error::other("WireGuard timer state error")),
                }
                session.next_tick = now + TICK;
            }
            match ready.wait(pipe, session.next_tick.min(end)) {
                Ok(()) => (),
                Err(e) if recoverable(&e) => break,
                Err(e) => return Err(e),
            }
        }
    }
    Err(io::Error::new(io::ErrorKind::TimedOut, "WireGuard reconnect exhausted"))
}

pub(crate) fn run(
    session: &mut Session<'_>,
    pipe: &mut Pipe,
    spec: Spec,
    stop: &AtomicBool,
    counters: &Counters,
    mut resumes: Option<(&AtomicU64, u64)>,
    revalidate: &(dyn Fn() -> io::Result<bool> + Sync),
) -> io::Result<()> {
    let baseline = Some(route(peer_address(session.config, session.peer_index)).ok_or(io::ErrorKind::NetworkUnreachable)?);
    loop {
        let result = run_connected(session, pipe, spec, stop, counters, baseline, &mut resumes);
        // A deferred download is bound to this peer session, never its successor.
        let canceled = pipe.cancel_deferred();
        if result.is_ok() {
            counters
                .shutdown_aborted
                .fetch_add(canceled, Ordering::Relaxed);
        } else {
            counters.drops.fetch_add(canceled, Ordering::Relaxed);
        }
        match result {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted || recoverable(&e) => {
                if stopping(stop, pipe)? {
                    return Ok(());
                }
                if network_action(baseline, route(peer_address(session.config, session.peer_index)), false) == NetworkAction::Restart {
                    return Err(NetworkChanged::error());
                }
                if !revalidate_peer(pipe, stop, counters, revalidate)?
                    || !reconnect(session, pipe, stop, counters, baseline)? {
                    return Ok(());
                }
            }
            Err(e) => return Err(e),
        }
    }
}

fn run_connected(
    session: &mut Session<'_>,
    pipe: &mut Pipe,
    spec: Spec,
    stop: &AtomicBool,
    counters: &Counters,
    baseline: Option<Route>,
    resumes: &mut Option<(&AtomicU64, u64)>,
) -> io::Result<()> {
    let mut envelope = [0u8; crate::automatic::bridge::ENVELOPE];
    let mut wire = [0u8; BUFFER];
    let mut output = [0u8; BUFFER];
    let mut returns = ReturnWindow::new(&session.socket);
    let ready = SocketEvent::new(&session.socket)?;
    let (_, initial_tx, initial_rx, _, _) = session.tunnel.stats();
    let [base_tx, base_rx] = counters.bytes();
    let mut last_iteration = Instant::now();
    let mut next_mtu_check = last_iteration;
    let mut next_route_check = last_iteration;
    while !stopping(stop, pipe)? {
        let now = Instant::now();
        let resumed = resumes.as_mut().is_some_and(|(counter, last)| {
            let current = counter.load(Ordering::Acquire);
            std::mem::replace(last, current) != current
        }) || now.duration_since(last_iteration) > Duration::from_secs(5);
        if resumed || now >= next_route_check {
            let current = route(peer_address(session.config, session.peer_index));
            match network_action(baseline, current, resumed) {
                NetworkAction::Restart => return Err(NetworkChanged::error()),
                NetworkAction::Revalidate => return Err(io::ErrorKind::Interrupted.into()),
                NetworkAction::Continue => (),
            }
            next_route_check = now + Duration::from_secs(2);
        }
        if now >= next_mtu_check {
            if effective_mtu(&session.socket, session.config.mtu())? < spec.mtu {
                return Err(io::Error::new(io::ErrorKind::Unsupported, "WireGuard outer path MTU decreased; restart the tunnel with a smaller MTU"));
            }
            next_mtu_check = now + Duration::from_secs(5);
        }
        last_iteration = now;
        let mut active = match pipe.flush_deferred() {
            Ok(progress) => progress,
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe && stopping(stop, pipe)? => break,
            Err(e) => {
                counters.ipc_failures.fetch_add(1, Ordering::Relaxed);
                return Err(io::Error::other(e));
            }
        };
        for _ in 0..32 {
            if stopping(stop, pipe)? {
                break;
            }
            let packet = match pipe.recv(&mut envelope) {
                Ok(Some(packet)) if packet.len() <= usize::from(spec.mtu) => packet,
                Ok(Some(_)) => {
                    counters.drops.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                Ok(None) => break,
                Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                    if stopping(stop, pipe)? {
                        counters.shutdown_aborted.fetch_add(1, Ordering::Relaxed);
                        break;
                    }
                    counters.drops.fetch_add(1, Ordering::Relaxed);
                    counters.stale_out.fetch_add(1, Ordering::Relaxed);
                    active = true;
                    continue;
                }
                Err(e) => {
                    if e.kind() == io::ErrorKind::BrokenPipe && stopping(stop, pipe)? {
                        break;
                    }
                    counters.ipc_failures.fetch_add(1, Ordering::Relaxed);
                    counters.drops.fetch_add(1, Ordering::Relaxed);
                    return Err(io::Error::other(e));
                }
            };
            if stopping(stop, pipe)? {
                counters.shutdown_aborted.fetch_add(1, Ordering::Relaxed);
                break;
            }
            active = true;
            if packet[0] >> 4 == 6 {
                if session.config.tunnel_v6() != spec.tunnel6 || !ipv6_valid(packet, spec, true) {
                    counters.drops.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            } else if spec.selective {
                let dst = Ipv4Addr::from(<[u8; 4]>::try_from(&packet[16..20]).unwrap());
                if !crate::client_hello::public(dst.into())
                    || session.config.probe_source(dst)? != spec.tunnel
                {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
            }
            match session.tunnel.encapsulate(packet, &mut output) {
                TunnResult::WriteToNetwork(data) => {
                    if stopping(stop, pipe)? {
                        counters.shutdown_aborted.fetch_add(1, Ordering::Relaxed);
                        break;
                    }
                    send_wire(&session.socket, data, counters)?;
                }
                TunnResult::Done => {
                    counters.drops.fetch_add(1, Ordering::Relaxed);
                }
                TunnResult::Err(WireGuardError::ConnectionExpired) => {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                _ => {
                    counters.drops.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        for _ in 0..32 {
            if stopping(stop, pipe)? {
                break;
            }
            let size = match returns.receive(pipe, &mut wire) {
                Ok(Some(n)) => n,
                Ok(None) => break,
                Err(e) if e.raw_os_error() == Some(WSAEMSGSIZE) => {
                    counters.drops.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                Err(e) => return Err(e),
            };
            active = true;
            let mut input = &wire[..size];
            let previous_age = session.tunnel.time_since_last_handshake();
            for _ in 0..32 {
                match session.tunnel.decapsulate(
                    Some(peer_address(session.config, session.peer_index).ip()),
                    input,
                    &mut output,
                ) {
                    TunnResult::WriteToNetwork(data) => {
                        if stopping(stop, pipe)? {
                            break;
                        }
                        send_wire(&session.socket, data, counters)?;
                        input = &[];
                    }
                    TunnResult::WriteToTunnelV4(data, _) | TunnResult::WriteToTunnelV6(data, _) => {
                        if stopping(stop, pipe)? {
                            counters.shutdown_aborted.fetch_add(1, Ordering::Relaxed);
                            break;
                        }
                        if inbound_valid(data, spec) {
                            match pipe.send(data) {
                                Ok(true) => (),
                                Ok(false) => {
                                    if stopping(stop, pipe)? {
                                        counters.shutdown_aborted.fetch_add(1, Ordering::Relaxed);
                                    } else {
                                        counters.drops.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                                Err(e) => {
                                    if e.kind() == io::ErrorKind::BrokenPipe
                                        && stopping(stop, pipe)?
                                    {
                                        counters.shutdown_aborted.fetch_add(1, Ordering::Relaxed);
                                        break;
                                    }
                                    counters.ipc_failures.fetch_add(1, Ordering::Relaxed);
                                    counters.drops.fetch_add(1, Ordering::Relaxed);
                                    return Err(io::Error::other(e));
                                }
                            }
                        } else {
                            if packet_too_big(data, spec) {
                                counters.packet_too_big.fetch_add(1, Ordering::Relaxed);
                            }
                            counters.drops.fetch_add(1, Ordering::Relaxed);
                        }
                        break;
                    }
                    TunnResult::Done => break,
                    _ => {
                        counters.drops.fetch_add(1, Ordering::Relaxed);
                        break;
                    }
                }
            }
            let age = session.tunnel.time_since_last_handshake();
            if let (Some(before), Some(after)) = (previous_age, age) && after < before {
                counters.rehandshakes.fetch_add(1, Ordering::Relaxed);
            }
        }
        if stopping(stop, pipe)? {
            break;
        }
        let now = Instant::now();
        if now >= session.next_tick {
            match session.tunnel.update_timers(&mut output) {
                TunnResult::WriteToNetwork(data) => {
                    if stopping(stop, pipe)? {
                        break;
                    }
                    send_wire(&session.socket, data, counters)?;
                }
                TunnResult::Done => (),
                TunnResult::Err(WireGuardError::ConnectionExpired) => {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                _ => {
                    counters.drops.fetch_add(1, Ordering::Relaxed);
                }
            }
            session.next_tick = now + TICK;
        }
        let (_, tx, rx, _, _) = session.tunnel.stats();
        counters
            .tx
            .store(base_tx.saturating_add(tx.saturating_sub(initial_tx) as u64), Ordering::Relaxed);
        counters
            .rx
            .store(base_rx.saturating_add(rx.saturating_sub(initial_rx) as u64), Ordering::Relaxed);
        if !active {
            ready.wait(pipe, session.next_tick)?;
        }
    }
    Ok(())
}

const QUESTION: &[u8; 17] = b"\x07example\x03com\0\0\x01\0\x01";

fn skip_name(data: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let n = *data.get(pos)?;
        pos += 1;
        if n == 0 {
            return Some(pos);
        }
        if n & 0xc0 == 0xc0 {
            data.get(pos)?;
            return Some(pos + 1);
        }
        if n & 0xc0 != 0 {
            return None;
        }
        pos = pos.checked_add(n as usize)?;
        if pos > data.len() {
            return None;
        }
    }
}

pub(crate) fn dns_test(socket: UdpSocket) -> io::Result<()> {
    let mut query = [0u8; 29];
    query[..2].copy_from_slice(&random::<2>()?);
    query[2] = 1;
    query[5] = 1;
    query[12..].copy_from_slice(QUESTION);
    let start = Instant::now();
    if socket.send(&query)? != query.len() {
        return Err(io::ErrorKind::WriteZero.into());
    }
    let mut response = [0u8; 1280];
    let (n, source) = socket.recv_from(&mut response)?;
    let data = &response[..n];
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid DNS response");
    if source != socket.peer_addr()?
        || n < 29
        || data[..2] != query[..2]
        || data[2] & 0xfa != 0x80
        || data[3] & 15 != 0
        || data[4..6] != [0, 1]
        || !data[12..29].eq_ignore_ascii_case(QUESTION)
    {
        return Err(invalid());
    }
    let answers = u16::from_be_bytes([data[6], data[7]]);
    let mut pos = 29;
    let mut count = 0u16;
    for _ in 0..answers {
        pos = skip_name(data, pos).ok_or_else(invalid)?;
        let rr = data.get(pos..pos + 10).ok_or_else(invalid)?;
        let len = usize::from(u16::from_be_bytes([rr[8], rr[9]]));
        if rr[..4] == [0, 1, 0, 1] && len == 4 {
            count += 1;
        }
        pos = pos
            .checked_add(10 + len)
            .filter(|&p| p <= data.len())
            .ok_or_else(invalid)?;
    }
    if count == 0 {
        return Err(invalid());
    }
    println!("DNS A answers={count} rtt={:?}", start.elapsed());
    Ok(())
}
