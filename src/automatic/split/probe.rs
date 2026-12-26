// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded, payload-free TLS probes and direct physical-adapter DNS rechecks.
use std::{
    cell::Cell,
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket},
    os::windows::io::AsRawSocket,
    rc::Rc,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    NetworkManagement::{
        IpHelper::{GetAdaptersAddresses, GetIfEntry2, IP_ADAPTER_ADDRESSES_LH, MIB_IF_ROW2},
        Ndis::IfOperStatusUp,
    },
    Networking::WinSock::{AF_INET, IP_UNICAST_IF, IPPROTO_IP, SOCKADDR_IN, setsockopt},
};

const WAIT: Duration = Duration::from_secs(3);

fn safe(ip: Ipv4Addr) -> bool {
    crate::client_hello::public(ip.into())
        && !crate::automatic::known_block_page(ip.into())
        && !crate::automatic::DOH_V4.contains(&ip)
}

fn valid_name(name: &str) -> bool {
    crate::client_hello::valid_name(name.as_bytes()) && crate::automatic::bridge::exact(name)
}

struct Deadline {
    stream: TcpStream,
    end: Instant,
    failure: Rc<Cell<Option<io::ErrorKind>>>,
}
impl Deadline {
    fn remaining(&self) -> io::Result<Duration> {
        self.end
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(io::ErrorKind::TimedOut.into())
    }
    fn record<T>(&self, result: io::Result<T>) -> io::Result<T> {
        if let Err(error) = &result {
            self.failure.set(Some(error.kind()));
        }
        result
    }
}
impl Read for Deadline {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let timeout = match self.remaining() {
            Ok(d) => d,
            Err(e) => return self.record(Err(e)),
        };
        self.stream.set_read_timeout(Some(timeout))?;
        let result = self.stream.read(buf);
        self.record(result)
    }
}
impl Write for Deadline {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let timeout = match self.remaining() {
            Ok(d) => d,
            Err(e) => return self.record(Err(e)),
        };
        self.stream.set_write_timeout(Some(timeout))?;
        let result = self.stream.write(buf);
        self.record(result)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[derive(Clone, Copy)]
enum Tls {
    Verified,
    Failed,
    Unknown,
}
fn network_failure(kind: io::ErrorKind) -> bool {
    matches!(
        kind,
        io::ErrorKind::ConnectionReset | io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
}

// native-tls does not expose its Windows io::Error. Recognize only explicit
// Schannel/certificate HRESULTs in its OS-error suffix, never arbitrary text.
fn certificate_failure(error: &native_tls::Error) -> bool {
    const CERT_ERRORS: [u32; 9] = [
        0x800b0101, // expired
        0x800b0109, // untrusted root
        0x800b010a, // incomplete chain
        0x800b010c, // revoked
        0x800b010f, // hostname mismatch
        0x80090322, // wrong principal
        0x80090325, // untrusted root
        0x80090327, // certificate unknown
        0x80090328, // certificate expired
    ];
    let text = error.to_string();
    let Some(code) = text
        .rsplit_once("(os error ")
        .and_then(|(_, s)| s.strip_suffix(')'))
        .and_then(|s| s.parse::<i32>().ok())
    else {
        return false;
    };
    CERT_ERRORS.contains(&(code as u32))
}
fn tls(name: &str, ip: Ipv4Addr) -> Tls {
    if !valid_name(name) || !safe(ip) {
        return Tls::Unknown;
    }
    let connector = match native_tls::TlsConnector::new() {
        Ok(c) => c,
        Err(_) => return Tls::Unknown,
    };
    let end = Instant::now() + WAIT;
    let stream = match TcpStream::connect_timeout(&SocketAddr::from((ip, 443)), WAIT) {
        Ok(s) => s,
        Err(e) => {
            return if network_failure(e.kind()) {
                Tls::Failed
            } else {
                Tls::Unknown
            };
        }
    };
    handshake(name, stream, connector, end)
}

// Direct probing treats timeouts as inconclusive, unlike the existing recheck.
pub(super) fn first_tls(name: &str, ip: Ipv4Addr, deadline: Instant) -> Option<bool> {
    if !valid_name(name) || !safe(ip) {
        return None;
    }
    let connector = native_tls::TlsConnector::new().ok()?;
    let end = deadline.min(Instant::now() + WAIT);
    let left = end.checked_duration_since(Instant::now()).filter(|d| !d.is_zero())?;
    let stream = match TcpStream::connect_timeout(&SocketAddr::from((ip, 443)), left) {
        Ok(stream) => stream,
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => return Some(false),
        Err(_) => return None,
    };
    let failure = Rc::new(Cell::new(None));
    let stream = Deadline { stream, end, failure: failure.clone() };
    match connector.connect(name, stream) {
        Ok(_) => Some(true),
        Err(_) if failure.get() == Some(io::ErrorKind::ConnectionReset) => Some(false),
        Err(native_tls::HandshakeError::Failure(error)) if certificate_failure(&error) => Some(false),
        Err(_) => None,
    }
}

fn handshake(
    name: &str,
    stream: TcpStream,
    connector: native_tls::TlsConnector,
    end: Instant,
) -> Tls {
    let failure = Rc::new(Cell::new(None));
    let stream = Deadline {
        stream,
        end,
        failure: failure.clone(),
    };
    match connector.connect(name, stream) {
        Ok(_) => Tls::Verified,
        Err(_) if failure.get().is_some_and(network_failure) => Tls::Failed,
        Err(native_tls::HandshakeError::Failure(error)) if certificate_failure(&error) => {
            Tls::Failed
        }
        // Unrecognized handshake and local failures are inconclusive.
        Err(_) => Tls::Unknown,
    }
}

// Port leases disambiguate simultaneous probes, including shared CDN IPs.
// No other controller connection, even one to this same IP, may use a lease.
pub(super) struct Bound {
    socket: tokio::net::TcpSocket,
    pub port: u16,
}
impl Bound {
    pub fn new() -> io::Result<Self> {
        let socket = tokio::net::TcpSocket::new_v4()?;
        socket.bind((Ipv4Addr::UNSPECIFIED, 0).into())?;
        let port = socket.local_addr()?.port();
        Ok(Self { socket, port })
    }
    fn connect(self, name: &str, ip: Ipv4Addr, deadline: Instant) -> Option<(TcpStream, native_tls::TlsConnector)> {
        if !valid_name(name) || !safe(ip) {
            return None;
        }
        let connector = native_tls::TlsConnector::new().ok()?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .ok()?;
        let stream = runtime
            .block_on(async {
                let left = deadline.checked_duration_since(Instant::now())?;
                tokio::time::timeout(left, self.socket.connect((ip, 443).into()))
                    .await
                    .ok()?
                    .ok()
            })?
            .into_std()
            .ok()?;
        stream.set_nonblocking(false).ok()?;
        Some((stream, connector))
    }

    pub fn verify(self, name: &str, ip: Ipv4Addr, deadline: Instant) -> bool {
        self.connect(name, ip, deadline)
            .is_some_and(|(stream, connector)| matches!(handshake(name, stream, connector, deadline), Tls::Verified))
    }

    // Call only for an explicitly requested Doctor check or a manual site.
    pub(super) fn inspect(self, name: &str, ip: Ipv4Addr, deadline: Instant) -> u16 {
        let Some((stream, connector)) = self.connect(name, ip, deadline) else {
            return 0;
        };
        let stream = Deadline {
            stream,
            end: deadline,
            failure: Rc::new(Cell::new(None)),
        };
        let Ok(mut stream) = connector.connect(name, stream) else {
            return 0;
        };
        let request = format!("HEAD / HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n");
        if stream.write_all(request.as_bytes()).is_err() {
            return 1;
        }
        http_status(&mut stream).unwrap_or(1)
    }
}

// Read only the header, never a response body, and cap all server input.
fn http_status(reader: &mut impl Read) -> Option<u16> {
    let mut header = Vec::with_capacity(1024);
    let mut byte = [0; 1];
    while header.len() < 8192 {
        if reader.read(&mut byte).ok()? != 1 {
            return None;
        }
        header.push(byte[0]);
        if header.ends_with(b"\r\n\r\n") {
            let text = std::str::from_utf8(&header).ok()?;
            let mut lines = text.split("\r\n");
            let mut status = lines.next()?.split_whitespace();
            if !matches!(status.next()?, "HTTP/1.0" | "HTTP/1.1") {
                return None;
            }
            let code = status.next()?;
            if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let code: u16 = code.parse().ok()?;
            if !(100..=599).contains(&code) {
                return None;
            }
            for line in lines {
                let Some((name, value)) = line.split_once(':') else { continue };
                if (name.eq_ignore_ascii_case("cf-mitigated") && value.trim().eq_ignore_ascii_case("challenge"))
                    || name.eq_ignore_ascii_case("x-captcha")
                    || name.eq_ignore_ascii_case("x-captcha-required")
                {
                    return Some(403);
                }
            }
            return Some(code);
        }
    }
    None
}


// A bound, non-listening socket gives a controlled local connection refusal.
// Subsequent rechecks use physical DNS and real TLS, never simulated success.
pub(super) fn control(
    name: &str,
    recovery: bool,
    resolve: fn(&str) -> io::Result<Ipv4Addr>,
) -> Option<(Ipv4Addr, bool)> {
    let ip = resolve("example.com").ok().filter(|ip| safe(*ip))?;
    if recovery {
        let socket = tokio::net::TcpSocket::new_v4().ok()?;
        socket.bind((Ipv4Addr::LOCALHOST, 0).into()).ok()?;
        let error = TcpStream::connect_timeout(&socket.local_addr().ok()?, WAIT).err()?;
        return (error.kind() == io::ErrorKind::ConnectionRefused).then_some((ip, true));
    }
    (!matches!(tls(name, ip), Tls::Verified)).then_some((ip, true))
}

// A saved name is a hint, not a routing grant. A fresh DoH answer already
// demonstrates live Internet connectivity; don't contact a fixed control site.
pub(super) fn cached(
    name: &str,
    answers: &[Ipv4Addr],
    upstream: &[(u32, Ipv4Addr)],
) -> Option<(Ipv4Addr, bool)> {
    if !valid_name(name) {
        return None;
    }
    let observed = physical_dns(name, upstream)?;
    let blocked = crate::automatic::known_block_page(observed.into());
    if !blocked && !safe(observed) {
        return None;
    }
    let clean = if answers.contains(&observed) {
        observed
    } else {
        answers.iter().copied().find(|ip| safe(*ip))?
    };
    // A different CDN answer is not a failure. Validate the physical path,
    // never send client bytes or other credentials during either TLS probe.
    match tls(name, if blocked { clean } else { observed }) {
        Tls::Verified => Some((clean, blocked)),
        Tls::Failed => Some((clean, true)),
        Tls::Unknown => None,
    }
}

pub(super) fn direct(
    name: &str,
    observed: Ipv4Addr,
    recheck: bool,
    resolve: fn(&str) -> io::Result<Ipv4Addr>,
    candidate: Option<Ipv4Addr>,
    upstream: &[(u32, Ipv4Addr)],
    healthy_until: &std::sync::atomic::AtomicU64,
) -> Option<(Ipv4Addr, bool)> {
    if !valid_name(name) {
        return None;
    }
    if recheck {
        let ip = physical_dns(name, upstream)?;
        return matches!(tls(name, ip), Tls::Verified).then_some((ip, false));
    }
    let blocked = crate::automatic::known_block_page(IpAddr::V4(observed));
    if !blocked && !safe(observed) {
        return None;
    }
    let clean = candidate
        .or_else(|| resolve(name).ok())
        .filter(|ip| safe(*ip))?;
    // An outage must not be learned as site-specific interference. Use the
    // physical resolver and require an independently authenticated connection.
    use std::sync::atomic::Ordering;
    if super::now() >= healthy_until.load(Ordering::Relaxed) {
        let control = physical_dns("example.com", upstream).filter(|ip| safe(*ip))?;
        if !matches!(tls("example.com", control), Tls::Verified) {
            return None;
        }
        healthy_until.store(super::now() + 10_000, Ordering::Relaxed);
    }
    // The passive address is only a trigger: DNS may have changed between
    // observation and verification. Test the independently resolved address,
    // and authorize it only after the separate authenticated tunnel proof.
    match tls(name, clean) {
        Tls::Verified if blocked && clean != observed => Some((clean, true)),
        Tls::Verified => Some((clean, false)),
        Tls::Failed => Some((clean, true)),
        Tls::Unknown => None,
    }
}

#[link(name = "advapi32")]
unsafe extern "system" {
    #[link_name = "SystemFunction036"]
    fn random(buffer: *mut u8, length: u32) -> u8;
}

// Use the physical adapter's configured resolvers, without overriding their order.
pub(super) fn servers() -> Vec<(u32, Ipv4Addr)> {
    let mut size = 15_000u32;
    for _ in 0..3 {
        if size > 1_048_576 {
            break;
        }
        let mut storage = vec![0u64; (size as usize).div_ceil(8)];
        let status = unsafe {
            GetAdaptersAddresses(
                AF_INET as u32,
                0,
                std::ptr::null(),
                storage.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut size,
            )
        };
        if status == 111 {
            continue;
        }
        if status != 0 {
            break;
        }
        let mut result = Vec::new();
        let mut adapter = storage.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        while !adapter.is_null() && result.len() < 8 {
            let a = unsafe { &*adapter };
            let index = unsafe { a.Anonymous1.Anonymous.IfIndex };
            let mut row = MIB_IF_ROW2 { InterfaceIndex: index, ..Default::default() };
            if index != 0
                && a.OperStatus == IfOperStatusUp
                && unsafe { GetIfEntry2(&mut row) } == 0
                && row.InterfaceAndOperStatusFlags._bitfield & 1 != 0
            {
                let mut dns = a.FirstDnsServerAddress;
                while !dns.is_null() && result.len() < 8 {
                    let d = unsafe { &*dns };
                    if d.Address.iSockaddrLength as usize >= std::mem::size_of::<SOCKADDR_IN>()
                        && !d.Address.lpSockaddr.is_null()
                    {
                        let addr = unsafe { &*d.Address.lpSockaddr.cast::<SOCKADDR_IN>() };
                        if addr.sin_family == AF_INET {
                            let ip =
                                Ipv4Addr::from(unsafe { addr.sin_addr.S_un.S_addr }.to_ne_bytes());
                            if !ip.is_unspecified()
                                && !ip.is_loopback()
                                && !ip.is_multicast()
                                && !ip.is_broadcast()
                                && !crate::automatic::known_block_page(ip.into())
                                && !result.contains(&(index, ip))
                            {
                                result.push((index, ip));
                            }
                        }
                    }
                    dns = d.Next;
                }
            }
            adapter = a.Next;
        }
        return result;
    }
    Vec::new()
}

fn physical_dns(name: &str, servers: &[(u32, Ipv4Addr)]) -> Option<Ipv4Addr> {
    let mut id = [0u8; 2];
    if unsafe { random(id.as_mut_ptr(), id.len() as u32) } == 0 {
        return None;
    }
    let mut query = Vec::with_capacity(272);
    query.extend_from_slice(&id);
    query.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
    let end = Instant::now() + WAIT;
    for &(index, server) in servers {
        let Some(left) = end
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
        else {
            break;
        };
        let Ok(socket) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) else {
            continue;
        };
        let if_index = index.to_be();
        let rc = unsafe {
            setsockopt(
                socket.as_raw_socket() as _,
                IPPROTO_IP,
                IP_UNICAST_IF,
                (&if_index as *const u32).cast(),
                4,
            )
        };
        if rc != 0
            || socket
                .set_read_timeout(Some(left.min(Duration::from_secs(1))))
                .is_err()
            || socket
                .set_write_timeout(Some(left.min(Duration::from_secs(1))))
                .is_err()
            || socket.connect((server, 53)).is_err()
            || socket.send(&query).is_err()
        {
            continue;
        }
        let mut response = [0u8; 4096];
        if let Ok(n) = socket.recv(&mut response) {
            return crate::tunnel::dns::physical_answer(&response[..n], &query);
        }
    }
    None
}
