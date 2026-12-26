// SPDX-License-Identifier: AGPL-3.0-only
use super::TunnelConfig;
use boringtun::noise::{Tunn, TunnResult, errors::WireGuardError};
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, UdpSocket},
    os::windows::io::AsRawSocket,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Networking::WinSock::{
        POLLRDNORM, POLLWRNORM, WSAEMSGSIZE, WSAGetLastError, WSAPOLLFD, WSAPoll,
    },
    Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom},
};

#[cfg(all(windows, feature = "dev-live"))]
pub(crate) mod bridge;
#[cfg(any(test, all(windows, feature = "dev-live")))]
mod wiresock;

const TICK: Duration = Duration::from_millis(250);
// Largest accepted inner MTU plus WireGuard overhead and padding.
const BUFFER: usize = 1536;

#[derive(Debug, Clone, Copy)]
pub struct ProbeResult {
    pub local_port: u16,
    pub handshake_age: Duration,
    /// Authenticated IP payload counters, not handshake or keepalive bytes.
    pub tx_bytes: usize,
    pub rx_bytes: usize,
    pub round_trip: Duration,
}

pub struct Session<'a> {
    config: &'a TunnelConfig,
    socket: UdpSocket,
    peer_index: usize,
    tunnel: Tunn,
    next_tick: Instant,
    keepalive: Option<u16>,
}

fn deadline(timeout: Duration) -> io::Result<Instant> {
    Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or(io::ErrorKind::InvalidInput.into())
}

fn wait(socket: &UdpSocket, events: i16, until: Instant) -> io::Result<()> {
    let mut fd = WSAPOLLFD {
        fd: socket.as_raw_socket() as usize,
        events,
        revents: 0,
    };
    let left = until.saturating_duration_since(Instant::now());
    let ms = left.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32;
    // SAFETY: fd describes the single borrowed, connected UDP socket.
    if unsafe { WSAPoll(&mut fd, 1, ms) } < 0 {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(())
}

fn send(socket: &UdpSocket, data: &[u8], end: Instant) -> io::Result<()> {
    while Instant::now() < end {
        match socket.send(data) {
            Ok(n) if n == data.len() => return Ok(()),
            Ok(_) => return Err(io::ErrorKind::WriteZero.into()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => wait(socket, POLLWRNORM, end)?,
            Err(e) => return Err(e),
        }
    }
    Err(io::ErrorKind::TimedOut.into())
}

fn outbound(socket: &UdpSocket, result: TunnResult<'_>, end: Instant) -> io::Result<()> {
    match result {
        TunnResult::WriteToNetwork(data) => send(socket, data, end),
        TunnResult::Done => Ok(()),
        TunnResult::Err(WireGuardError::ConnectionExpired) => Err(io::ErrorKind::TimedOut.into()),
        _ => Err(io::Error::other("WireGuard outbound state error")),
    }
}

pub(super) fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    // SAFETY: system RNG writes exactly N bytes; no provider handle is needed.
    if unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            bytes.as_mut_ptr(),
            N as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    } != 0
    {
        return Err(io::Error::other("system RNG failed"));
    }
    Ok(bytes)
}

fn peer_address(config: &TunnelConfig, index: usize) -> std::net::SocketAddr {
    if index == 0 { config.endpoint } else { config.alternatives[index - 1] }
}

fn network_error(e: &io::Error) -> bool {
    matches!(e.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::ConnectionReset |
        io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionAborted |
        io::ErrorKind::NotConnected | io::ErrorKind::NetworkUnreachable |
        io::ErrorKind::HostUnreachable
    ) || matches!(e.raw_os_error(), Some(10050 | 10052 | 10065))
}

impl<'a> Session<'a> {
    /// One connected socket per peer. No driver, routes or DNS changes.
    pub fn connect(config: &'a TunnelConfig, timeout: Duration) -> io::Result<Self> {
        Self::connect_with_keepalive(config, timeout, config.keepalive)
    }

    fn connect_with_keepalive(config: &'a TunnelConfig, timeout: Duration, keepalive: Option<u16>) -> io::Result<Self> {
        Self::connect_cancellable(config, timeout, keepalive, &|| false)
    }

    fn connect_cancellable(
        config: &'a TunnelConfig,
        timeout: Duration,
        keepalive: Option<u16>,
        cancelled: &dyn Fn() -> bool,
    ) -> io::Result<Self> {
        let end = deadline(timeout)?;
        let count = config.alternatives.len() + 1;
        for index in 0..count {
            if cancelled() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let remaining = end.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let until = end - (remaining - remaining / (count - index) as u32);
            match Self::authenticate(config, keepalive, index, until, cancelled) {
                Err(e) if index + 1 < count && network_error(&e) => continue,
                result => return result,
            }
        }
        Err(io::ErrorKind::TimedOut.into())
    }

    fn authenticate(
        config: &'a TunnelConfig,
        keepalive: Option<u16>,
        peer_index: usize,
        end: Instant,
        cancelled: &dyn Fn() -> bool,
    ) -> io::Result<Self> {
        let socket = if config.endpoint.is_ipv4() {
            UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?
        } else {
            UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0))?
        };
        socket.set_nonblocking(true)?;
        socket.connect(peer_address(config, peer_index))?;
        let mut tunnel = Self::new_tunnel(config, keepalive)?;
        let mut buf = [0; BUFFER];
        outbound(
            &socket,
            tunnel.format_handshake_initiation(&mut buf, false),
            end,
        )?;
        let mut session = Self {
            config,
            socket,
            peer_index,
            tunnel,
            next_tick: Instant::now() + TICK,
            keepalive,
        };
        session.drive_cancellable(end, cancelled, |tun, _| tun.time_since_last_handshake().is_some())?;
        Ok(session)
    }

    fn new_tunnel(config: &TunnelConfig, keepalive: Option<u16>) -> io::Result<Tunn> {
        let private = config.private.open()?;
        let psk = config.psk.as_ref().map(|key| key.open()).transpose()?;
        Ok(Tunn::new(
            private.0.into(),
            config.peer.0.into(),
            psk.as_ref().map(|k| k.0),
            keepalive,
            u32::from_ne_bytes(random()?) >> 8,
            None,
        ))
    }

    fn reset_tunnel(&mut self) -> io::Result<()> {
        self.tunnel = Self::new_tunnel(self.config, self.keepalive)?;
        self.next_tick = Instant::now() + TICK;
        Ok(())
    }

    pub fn local_port(&self) -> io::Result<u16> {
        Ok(self.socket.local_addr()?.port())
    }

    /// Continue driving WireGuard timers while idle. No background thread survives the session.
    pub fn maintain_for(&mut self, duration: Duration) -> io::Result<()> {
        let end = deadline(duration)?;
        match self.drive(end, |_, _| false) {
            Err(e) if e.kind() == io::ErrorKind::TimedOut && Instant::now() >= end => Ok(()),
            other => other,
        }
    }

    fn drive(
        &mut self,
        end: Instant,
        done: impl FnMut(&Tunn, &[u8]) -> bool,
    ) -> io::Result<()> {
        self.drive_cancellable(end, &|| false, done)
    }

    fn drive_cancellable(
        &mut self,
        end: Instant,
        cancelled: &dyn Fn() -> bool,
        mut done: impl FnMut(&Tunn, &[u8]) -> bool,
    ) -> io::Result<()> {
        let mut wire = [0; BUFFER];
        let mut output = [0; BUFFER];
        while Instant::now() < end {
            if cancelled() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let now = Instant::now();
            if now >= self.next_tick {
                outbound(&self.socket, self.tunnel.update_timers(&mut output), end)?;
                self.next_tick = now + TICK;
            }
            let size = match self.socket.recv(&mut wire) {
                Ok(0) => continue,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    wait(&self.socket, POLLRDNORM, self.next_tick.min(end))?;
                    continue;
                }
                Err(e) if e.raw_os_error() == Some(WSAEMSGSIZE) => continue,
                Err(e) => return Err(e),
            };
            let mut input = &wire[..size];
            let payload = loop {
                match self
                    .tunnel
                    .decapsulate(Some(peer_address(self.config, self.peer_index).ip()), input, &mut output)
                {
                    TunnResult::WriteToNetwork(bytes) => {
                        send(&self.socket, bytes, end)?;
                        input = &[]; // drain any queued transmissions after handshake
                    }
                    TunnResult::WriteToTunnelV4(bytes, _) => break &bytes[..],
                    TunnResult::WriteToTunnelV6(_, _) | TunnResult::Done => break &[][..],
                    TunnResult::Err(_) => break &[][..], // unauthenticated or stale datagram
                }
            };
            if Instant::now() < end && done(&self.tunnel, payload) {
                return Ok(());
            }
        }
        Err(io::ErrorKind::TimedOut.into())
    }

    /// One ICMP echo inside the tunnel, never on the physical interface.
    /// A handshake alone cannot increase BoringTun's IP payload counters.
    pub fn probe(&mut self, timeout: Duration) -> io::Result<ProbeResult> {
        let end = deadline(timeout)?;
        let target = crate::automatic::DOH_V4[0];
        let source = self.config.probe_source(target)?;
        let echo = Echo::new(source, target)?;
        self.exchange(&echo.0, end, |packet| echo.matches(packet))
    }

    fn exchange(
        &mut self,
        request: &[u8],
        end: Instant,
        mut matches: impl FnMut(&[u8]) -> bool,
    ) -> io::Result<ProbeResult> {
        let mut output = [0; BUFFER];
        let before = self.tunnel.stats().2;
        let start = Instant::now();
        outbound(
            &self.socket,
            self.tunnel.encapsulate(request, &mut output),
            end,
        )?;
        self.drive(end, |_, packet| matches(packet))?;
        let (age, tx_bytes, rx_bytes, _, _) = self.tunnel.stats();
        if rx_bytes <= before {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(ProbeResult {
            local_port: self.local_port()?,
            handshake_age: age.ok_or(io::ErrorKind::NotConnected)?,
            tx_bytes,
            rx_bytes,
            round_trip: start.elapsed(),
        })
    }
}

struct Echo([u8; 36]);

fn checksum(bytes: &[u8]) -> u16 {
    let (words, tail) = bytes.as_chunks::<2>();
    let sum = words.iter().map(|p| u32::from(u16::from_be_bytes(*p))).sum::<u32>();
    let sum = sum + (u32::from(tail.first().copied().unwrap_or(0)) << 8);
    let folded = (sum & 0xffff) + (sum >> 16);
    !((folded + (folded >> 16)) as u16)
}

impl Echo {
    fn new(source: Ipv4Addr, target: Ipv4Addr) -> io::Result<Self> {
        let mut p = [0; 36];
        p[0] = 0x45;
        p[3] = 36;
        p[6] = 0x40;
        p[8] = 64;
        p[9] = 1;
        p[12..16].copy_from_slice(&source.octets());
        p[16..20].copy_from_slice(&target.octets());
        let ip_sum = checksum(&p[..20]);
        p[10..12].copy_from_slice(&ip_sum.to_be_bytes());
        p[20] = 8;
        p[24..].copy_from_slice(&random::<12>()?);
        let icmp_sum = checksum(&p[20..]);
        p[22..24].copy_from_slice(&icmp_sum.to_be_bytes());
        Ok(Self(p))
    }

    fn matches(&self, p: &[u8]) -> bool {
        p.len() == self.0.len()
            && p[0] == 0x45
            && p[9] == 1
            && p[12..16] == self.0[16..20]
            && p[16..20] == self.0[12..16]
            && p[20..22] == [0, 0]
            && p[24..] == self.0[24..]
            && checksum(&p[..20]) == 0
            && checksum(&p[20..]) == 0
    }
}
