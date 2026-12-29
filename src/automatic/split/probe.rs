// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded, payload-free TLS probes and direct physical-adapter DNS rechecks.
use crate::{automatic::HttpPrefix, tunnel::dns::DirectFailure};
use super::race::{Race, Verdict};
use std::sync::{Arc, Mutex, atomic::{AtomicUsize, Ordering}, mpsc};
use std::{
    cell::Cell,
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket},
    os::windows::io::AsRawSocket,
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

struct Deadline<'a> {
    stream: TcpStream,
    end: Instant,
    failure: &'a Cell<Option<Tls>>,
    first_byte_by: Option<Instant>,
    prefix: HttpPrefix,
    awaiting_first_byte: bool,
}
impl Deadline<'_> {
    fn remaining(&self) -> io::Result<Duration> {
        self.end
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(io::ErrorKind::TimedOut.into())
    }
    fn record<T>(&self, result: io::Result<T>) -> io::Result<T> {
        if let Err(error) = &result && self.failure.get().is_none() {
            self.failure.set(match error.kind() {
                io::ErrorKind::ConnectionReset => Some(Tls::Failed(DirectFailure::Reset)),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Some(Tls::TimedOut),
                _ => None,
            });
        }
        result
    }
}
impl Read for Deadline<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let timeout = match self.remaining() {
            Ok(d) => d,
            Err(e) => return self.record(Err(e)),
        };
        // Only an established connection actually waiting on its first TLS
        // read can contribute silence evidence. A queue or SYN timeout cannot.
        let window = self
            .first_byte_by
            .take()
            .filter(|_| self.awaiting_first_byte)
            .and_then(|end| end.checked_duration_since(Instant::now()))
            .filter(|d| *d >= Duration::from_millis(100) && *d < timeout);
        self.stream
            .set_read_timeout(Some(window.unwrap_or(timeout)))?;
        let result = self.stream.read(buf);
        if window.is_some()
            && result.as_ref().is_err_and(|err| {
                matches!(
                    err.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                )
            })
        {
            self.failure.set(Some(Tls::Failed(DirectFailure::Silent)));
        }
        let n = self.record(result)?;
        if n == 0 && !buf.is_empty() && self.awaiting_first_byte && self.failure.get().is_none() {
            // FIN before any TLS bytes is not a TCP reset or certificate error.
            // It can justify a comparison, never a durable route by itself.
            self.failure.set(Some(Tls::Failed(DirectFailure::Closed)));
        }
        if n > 0 {
            self.awaiting_first_byte = false;
        }
        // Schannel can report SEC_E_INVALID_TOKEN for many unrelated errors.
        // Only an actual plaintext HTTP prefix is positive protocol evidence.
        if n > 0 && self.prefix.feed(&buf[..n]) == Some(true) {
            self.failure.set(Some(Tls::Failed(DirectFailure::InvalidTls)));
        }
        Ok(n)
    }
}
impl Write for Deadline<'_> {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Tls {
    Verified,
    Failed(DirectFailure),
    TimedOut,
    Unknown,
}

// native-tls does not expose its Windows io::Error. Recognize only explicit
// Schannel/certificate HRESULTs in its OS-error suffix, never arbitrary text.
fn certificate_failure(error: &native_tls::Error) -> Option<u32> {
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
    let code = text
        .rsplit_once("(os error ")
        .and_then(|(_, s)| s.strip_suffix(')'))
        .and_then(|s| s.parse::<i32>().ok())?;
    CERT_ERRORS.contains(&(code as u32)).then_some(code as u32)
}
fn tls(name: &str, ip: Ipv4Addr) -> Tls {
    first_tls(name, ip, Instant::now() + WAIT)
}

fn public_peer(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => safe(ip),
        IpAddr::V6(_) => crate::client_hello::public(ip),
    }
}

// A stalled SYN must release its global permit when a different peer wins,
// not just after Winsock's connect timeout. TLS uses a blocking stream.
struct Cancel(Mutex<Option<Vec<PendingIo>>>);
enum PendingIo {
    Connecting(IpAddr, tokio::task::AbortHandle),
    Handshake(TcpStream),
}
impl Cancel {
    fn track(&self, job: PendingIo) -> bool {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let Some(jobs) = guard.as_mut() else { return false };
        jobs.push(job);
        true
    }
    fn connecting(&self, ip: IpAddr) -> bool {
        let guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        guard.iter().flatten().any(|io| {
            matches!(io, PendingIo::Connecting(peer, task) if *peer == ip && !task.is_finished())
        })
    }
    fn stop(&self) {
        let jobs = self.0.lock().unwrap_or_else(|e| e.into_inner()).take();
        for job in jobs.into_iter().flatten() {
            match job {
                PendingIo::Connecting(_, handle) => handle.abort(),
                PendingIo::Handshake(s) => { let _ = s.shutdown(std::net::Shutdown::Both); }
            }
        }
    }
}
static TASKS: AtomicUsize = AtomicUsize::new(0);
struct Permit;
impl Drop for Permit {
    fn drop(&mut self) { TASKS.fetch_sub(1, Ordering::Release); }
}
fn first_tls(name: &str, ip: Ipv4Addr, deadline: Instant) -> Tls {
    connect_direct(name, ip.into(), deadline, None, None, || {})
}
fn connect_peer(addr: SocketAddr, end: Instant, cancel: &Cancel) -> io::Result<TcpStream> {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_io().enable_time().build()?;
    let connect = runtime.spawn(async move {
        tokio::time::timeout_at(end.into(), tokio::net::TcpStream::connect(addr)).await?
    });
    if !cancel.track(PendingIo::Connecting(addr.ip(), connect.abort_handle())) {
        return Err(io::ErrorKind::Interrupted.into());
    }
    let stream = runtime.block_on(connect).map_err(|_| io::ErrorKind::Interrupted)??.into_std()?;
    stream.set_nonblocking(false)?;
    if !cancel.track(PendingIo::Handshake(stream.try_clone()?)) {
        return Err(io::ErrorKind::Interrupted.into());
    }
    Ok(stream)
}

fn connect_direct(
    name: &str,
    ip: IpAddr,
    deadline: Instant,
    cancel: Option<&Cancel>,
    first_byte_by: Option<Instant>,
    connected: impl FnOnce(),
) -> Tls {
    if !valid_name(name) || !public_peer(ip) {
        return Tls::Unknown;
    }
    let Ok(connector) = native_tls::TlsConnector::new() else { return Tls::Unknown };
    let end = deadline.min(Instant::now() + WAIT);
    let left = end.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Tls::Unknown;
    }
    let addr = SocketAddr::from((ip, 443));
    let stream = match cancel {
        Some(token) => connect_peer(addr, end, token),
        None => TcpStream::connect_timeout(&addr, left),
    };
    match stream {
        Ok(stream) => {
            connected();
            handshake(name, stream, connector, end, first_byte_by).direct()
        }
        Err(e) if e.kind() == io::ErrorKind::ConnectionReset => Tls::Failed(DirectFailure::Reset),
        Err(e) if e.kind() == io::ErrorKind::TimedOut => Tls::TimedOut,
        Err(_) => Tls::Unknown,
    }
}

pub(super) fn first_available(
    name: &str,
    peers: &[IpAddr],
    deadline: Instant,
    stagger: Duration,
    extend: impl FnMut(),
) -> (Option<IpAddr>, Tls) {
    race_peers(name, peers, deadline, stagger, false, extend)
}

// Leave one scheduler turn to report a fully silent set before the existing
// DNS release deadline. Partial sets, late starts and contention never qualify.
pub(super) fn race_peers(
    name: &str,
    peers: &[IpAddr],
    deadline: Instant,
    stagger: Duration,
    compare_silence: bool,
    mut extend: impl FnMut(),
) -> (Option<IpAddr>, Tls) {
    if let [ip] = peers {
        // The single-peer path has no race timer. Signal actual TCP progress,
        // never a pending SYN, so the DNS owner can budget for the TLS result.
        let result = connect_direct(name, *ip, deadline, None, None, extend);
        return ((result == Tls::Verified).then_some(*ip), result);
    }
    let start = Instant::now();
    let mut plan = Race::estimated(peers.iter().copied().filter(|ip| public_peer(*ip)),
        deadline.saturating_duration_since(start), stagger);
    let (tx, rx) = mpsc::sync_channel(super::race::LIMIT);
    let cancel = Arc::new(Cancel(Mutex::new(Some(Vec::new()))));
    let revisions = crate::routing::revisions();
    let mut extended = false;
    let mut ready = None;
    let mut silent = 0;
    while !plan.done() {
        if crate::routing::revisions() != revisions {
            cancel.stop();
            return (None, Tls::Unknown);
        }
        let now = start.elapsed();
        // Drain signalled sockets before firing a stagger timer. A delayed
        // coordinator wake is not evidence of a slow first address.
        if let Some((ip, result)) = ready.take().or_else(|| rx.try_recv().ok()) {
            let accepted = plan.complete(
                now,
                ip,
                match result {
                    Tls::Failed(DirectFailure::Silent) => Verdict::Inconclusive,
                    Tls::Verified => Verdict::Verified,
                    Tls::Failed(DirectFailure::Reset) => Verdict::Reset,
                    Tls::Failed(DirectFailure::Closed) => Verdict::Closed,
                    Tls::Failed(DirectFailure::InvalidTls) => Verdict::Certificate,
                    Tls::TimedOut => Verdict::Timeout,
                    Tls::Unknown => Verdict::Inconclusive,
                },
            );
            if accepted && result == Tls::Failed(DirectFailure::Silent) {
                silent += 1;
            }
            if accepted && !extended && matches!(result, Tls::Failed(_)) {
                extend();
                extended = true;
            }
            continue;
        }
        if let Some(ip) = plan.start(now, |peer| cancel.connecting(peer)) {
            if TASKS.try_update(Ordering::AcqRel, Ordering::Relaxed, |n| (n < 8).then_some(n+1)).is_err() {
                plan.complete(now, ip, Verdict::Inconclusive);
                continue;
            }
            // A second attempt means the preferred peer failed or stayed
            // silent past the stagger. Do not delay a healthy first peer.
            if !extended && plan.pending() > 1 {
                extend();
                extended = true;
            }
            let attempt = start + plan.deadline(ip);
            let first_byte_by = if compare_silence {
                attempt.checked_sub(Duration::from_millis(40))
            } else {
                None
            };
            let permit = Permit;
            let cancel = cancel.clone();
            let tx = tx.clone();
            let name = name.to_owned();
            if std::thread::Builder::new()
                .spawn(move || {
                    let result =
                        connect_direct(&name, ip, attempt, Some(&cancel), first_byte_by, || {});
                    drop(permit);
                    let _ = tx.try_send((ip, result));
                })
                .is_err()
            {
                plan.complete(now, ip, Verdict::Inconclusive);
            }
            continue;
        }
        if plan.done() { break; }
        // Keep the existing multi-peer DNS window independent of whether
        // the next address is already eligible for a connection.
        let mut wake = plan.wake();
        if !extended {
            let guard = Duration::from_millis(105);
            if now >= guard {
                extend();
                extended = true;
            } else {
                wake = wake.min(guard);
            }
        }
        ready = rx.recv_timeout(wake.saturating_sub(start.elapsed())).ok();
    }
    cancel.stop();
    (
        plan.winner(),
        race_result(plan.verdict(), silent, peers.len()),
    )
}

fn race_result(verdict: Verdict, silent: usize, peers: usize) -> Tls {
    match verdict {
        Verdict::Inconclusive if silent > 1 && silent == peers => {
            Tls::Failed(DirectFailure::Silent)
        }
        Verdict::Verified => Tls::Verified,
        Verdict::Reset => Tls::Failed(DirectFailure::Reset),
        Verdict::Closed => Tls::Failed(DirectFailure::Closed),
        Verdict::Certificate => Tls::Failed(DirectFailure::InvalidTls),
        Verdict::Timeout => Tls::TimedOut,
        Verdict::Inconclusive => Tls::Unknown,
    }
}

// Never persist an OS error string, certificate, endpoint or peer name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Verification {
    Tcp(io::ErrorKind),
    Certificate(u32),
    Tls(Tls),
}

impl Verification {
    fn direct(self) -> Tls {
        match self {
            Self::Certificate(_) => Tls::Failed(DirectFailure::InvalidTls),
            Self::Tls(outcome) => outcome,
            Self::Tcp(_) => Tls::Unknown,
        }
    }

    pub(super) fn verified(self) -> bool {
        self == Self::Tls(Tls::Verified)
    }

    pub(super) fn stage(self) -> &'static str {
        match self {
            Self::Tcp(io::ErrorKind::TimedOut) => "tcp_timeout",
            Self::Tcp(io::ErrorKind::ConnectionReset) => "tcp_reset",
            Self::Tcp(_) => "tcp_failed",
            Self::Certificate(0x800b0101 | 0x80090328) => "cert_expired",
            Self::Certificate(0x800b010f | 0x80090322) => "cert_name",
            Self::Certificate(0x800b0109 | 0x80090325) => "cert_root",
            Self::Certificate(0x800b010a) => "cert_chain",
            Self::Certificate(0x800b010c) => "cert_revoked",
            Self::Certificate(_) => "cert_other",
            Self::Tls(Tls::Failed(DirectFailure::Reset)) => "tls_reset",
            Self::Tls(Tls::Failed(DirectFailure::Closed)) => "tls_closed",
            Self::Tls(Tls::Failed(DirectFailure::InvalidTls)) => "plaintext",
            Self::Tls(Tls::Failed(DirectFailure::Silent) | Tls::TimedOut) => "tls_timeout",
            Self::Tls(Tls::Unknown) => "tls_unknown",
            Self::Tls(Tls::Verified) => "verified",
        }
    }
}

fn handshake(
    name: &str,
    stream: TcpStream,
    connector: native_tls::TlsConnector,
    end: Instant,
    first_byte_by: Option<Instant>,
) -> Verification {
    let failure = Cell::new(None);
    let stream = Deadline {
        stream,
        end,
        failure: &failure,
        first_byte_by,
        prefix: HttpPrefix::default(),
        awaiting_first_byte: true,
    };
    match connector.connect(name, stream) {
        Ok(_) if Instant::now() < end => Verification::Tls(Tls::Verified),
        Ok(_) => Verification::Tls(Tls::TimedOut),
        Err(native_tls::HandshakeError::Failure(error))
            if let Some(code) = certificate_failure(&error) =>
        {
            Verification::Certificate(code)
        }
        Err(_) => Verification::Tls(failure.get().unwrap_or(Tls::Unknown)),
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
    pub fn new_v6() -> io::Result<Self> {
        let socket = tokio::net::TcpSocket::new_v6()?;
        socket.bind((std::net::Ipv6Addr::UNSPECIFIED, 0).into())?;
        let port = socket.local_addr()?.port();
        Ok(Self { socket, port })
    }
    fn connect(
        self,
        name: &str,
        ip: impl Into<IpAddr>,
        deadline: Instant,
    ) -> io::Result<(TcpStream, native_tls::TlsConnector)> {
        let ip = ip.into();
        if !valid_name(name) || !public_peer(ip) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let connector = native_tls::TlsConnector::new().map_err(io::Error::other)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()?;
        let stream = runtime
            .block_on(async {
                let left = deadline
                    .checked_duration_since(Instant::now())
                    .ok_or(io::ErrorKind::TimedOut)?;
                tokio::time::timeout(left, self.socket.connect((ip, 443).into()))
                    .await
                    .map_err(|_| io::ErrorKind::TimedOut)?
            })?
            .into_std()?;
        stream.set_nonblocking(false)?;
        Ok((stream, connector))
    }

    pub(super) fn verify(
        self,
        name: &str,
        ip: impl Into<IpAddr>,
        deadline: Instant,
    ) -> Verification {
        match self.connect(name, ip, deadline) {
            Ok((stream, connector)) => handshake(name, stream, connector, deadline, None),
            Err(error) => Verification::Tcp(error.kind()),
        }
    }

    // Call only for an explicitly requested Doctor check.
    pub(super) fn inspect(self, name: &str, ip: Ipv4Addr, deadline: Instant) -> crate::doctor::Inspection {
        let started = Instant::now();
        let Ok((stream, connector)) = self.connect(name, ip, deadline) else {
            return crate::doctor::Inspection::default();
        };
        let failure = Cell::new(None);
        let stream = Deadline {
            stream,
            end: deadline,
            failure: &failure,
            first_byte_by: None,
            prefix: HttpPrefix::default(),
            awaiting_first_byte: true,
        };
        let Ok(mut stream) = connector.connect(name, stream) else {
            return crate::doctor::Inspection::default();
        };
        let request = format!("GET / HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n");
        let mut result = if stream.write_all(request.as_bytes()).is_ok() {
            read_head_and_sample(&mut stream, started)
        } else {
            crate::doctor::Inspection { tls: true, ..Default::default() }
        };
        result.elapsed = started.elapsed();
        result
    }
}


fn retry_delay(value: &str, now: std::time::SystemTime) -> Option<Duration> {
    use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
    if let Ok(seconds) = value.parse::<u64>() {
        return Some(Duration::from_secs(seconds.max(1)));
    }
    if value.len() > 64 || !value.is_ascii() || value.contains('\0') {
        return None;
    }
    #[link(name = "winhttp")]
    unsafe extern "system" {
        fn WinHttpTimeToSystemTime(text: *const u16, time: *mut SYSTEMTIME) -> i32;
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SystemTimeToFileTime(time: *const SYSTEMTIME, file: *mut FILETIME) -> i32;
    }
    let utc: Vec<_> = value.encode_utf16().chain([0]).collect();
    let mut parsed = SYSTEMTIME::default();
    let mut file = FILETIME::default();
    // SAFETY: NUL-terminated input; both output structures remain live.
    unsafe {
        if WinHttpTimeToSystemTime(utc.as_ptr(), &mut parsed) == 0
            || SystemTimeToFileTime(&parsed, &mut file) == 0
        {
            return None;
        }
    }
    let ticks = u64::from(file.dwHighDateTime) << 32 | u64::from(file.dwLowDateTime);
    let seconds = (ticks / 10_000_000).checked_sub(11_644_473_600)?;
    let date = std::time::UNIX_EPOCH.checked_add(Duration::from_secs(seconds))?;
    Some(date.duration_since(now).unwrap_or_default().max(Duration::from_secs(1)))
}

// Only the explicit doctor performs a GET. Do not follow redirects, store
// headers, retain the sampled octet, or infer rendered content from it.
fn read_head_and_sample(reader: &mut impl Read, started: Instant) -> crate::doctor::Inspection {
    let mut result = crate::doctor::Inspection { tls: true, ..Default::default() };
    let mut header = Vec::with_capacity(1024);
    let mut byte = [0; 1];
    while header.len() < 8192 {
        if reader.read(&mut byte).ok() != Some(1) { return result; }
        if header.is_empty() {
            result.first_byte = Some(started.elapsed());
        }
        header.push(byte[0]);
        if header.ends_with(b"\r\n\r\n") {
            let Ok(text) = std::str::from_utf8(&header) else { return result };
            let mut lines = text.split("\r\n");
            let mut status = lines.next().unwrap_or("").split_whitespace();
            if !matches!(status.next(), Some("HTTP/1.0" | "HTTP/1.1")) { return result; }
            let Some(code) = status.next().filter(|s| s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|s| s.parse::<u16>().ok()).filter(|n| (100..=599).contains(n))
                else { return result };
            result.code = Some(code);
            let mut chunked = false;
            let mut empty = matches!(code, 204 | 205 | 304);
            for line in lines {
                let Some((name, value)) = line.split_once(':') else { continue };
                let value = value.trim();
                if name.eq_ignore_ascii_case("cf-mitigated") && value.eq_ignore_ascii_case("challenge") {
                    result.challenge = true;
                } else if name.eq_ignore_ascii_case("retry-after") {
                    result.retry_after = retry_delay(value, std::time::SystemTime::now());
                } else if code == 530 && name.eq_ignore_ascii_case("cf-error-code") {
                    result.subcode = value.parse().ok().filter(|v| (1000..=1999).contains(v));
                } else if name.eq_ignore_ascii_case("content-length") && value == "0" {
                    empty = true;
                } else if name.eq_ignore_ascii_case("transfer-encoding") {
                    chunked = value.split(',').any(|v| v.trim().eq_ignore_ascii_case("chunked"));
                }
            }
            if !result.challenge && (200..300).contains(&code) && !empty {
                if chunked {
                    let mut size = Vec::new();
                    while size.len() < 128 && reader.read(&mut byte).ok() == Some(1) {
                        size.push(byte[0]);
                        if size.ends_with(b"\r\n") { break; }
                    }
                    let n = size.strip_suffix(b"\r\n").and_then(|s| s.split(|b| *b == b';').next())
                        .and_then(|s| std::str::from_utf8(s).ok())
                        .and_then(|s| u64::from_str_radix(s.trim(), 16).ok()).unwrap_or(0);
                    if n == 0 { return result; }
                }
                result.body = reader.read(&mut byte).ok() == Some(1);
            }
            return result;
        }
    }
    result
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
    deadline: Instant,
    stagger: Duration,
) -> Option<(Ipv4Addr, bool)> {
    if !valid_name(name) {
        return None;
    }
    // Only silence or transient failure can reuse the fresh DoH lookup.
    // Neither a negative DNS answer nor a private address grants a route.
    let verified = answers.iter().copied().find(|ip| safe(*ip))?;
    let observed = physical_lookup(name, upstream, Some(verified), deadline)?;
    let blocked = crate::automatic::known_block_page(observed.into());
    if !blocked && !safe(observed) {
        return None;
    }
    let clean = if answers.contains(&observed) { observed } else { verified };
    // A different CDN answer is not a failure. Validate the physical path,
    // never send client bytes or other credentials during either TLS probe.
    if blocked { return Some((clean, true)); }
    let peers:Vec<_> = std::iter::once(observed).chain(answers.iter().copied())
        .filter(|&ip|safe(ip)).map(IpAddr::V4).collect();
    let (winner,tls)=first_available(name,&peers,deadline,stagger,||{});
    match tls {
        Tls::Verified => match winner {Some(IpAddr::V4(ip))=>Some((ip,false)),_=>None},
        Tls::Failed(_) => Some((clean, true)),
        Tls::TimedOut | Tls::Unknown => None,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum DirectMode {
    Verify,
    Stalled,
    Recheck,
}

pub(super) struct DirectPeers<'a> {
    pub candidate: Option<(Ipv4Addr, Option<DirectFailure>)>,
    pub others: &'a [Ipv4Addr],
    pub tested: &'a [(Ipv4Addr, Instant)],
    pub deadline: Instant,
    pub stagger: Duration,
}

// Only the physical control is shared, never a destination verdict. No lock
// spans network IO, and every observer still has its own absolute deadline.
#[derive(Default)]
pub(super) struct Health {
    until: std::sync::atomic::AtomicU64,
    running: Mutex<bool>,
    changed: std::sync::Condvar,
    measured: Mutex<Option<crate::routing::Check>>,
}
impl Health {
    pub(super) fn latest(&self) -> Option<crate::routing::Check> {
        *self.measured.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(super) fn valid(&self) -> bool {
        super::now() < self.until.load(Ordering::Acquire)
    }

    pub(super) fn check(&self, deadline: Instant, check: impl FnOnce() -> bool) -> bool {
        if self.valid() { return true; }
        let Some(left) = deadline.checked_duration_since(Instant::now()) else { return false };
        let running = self.running.lock().unwrap_or_else(|e| e.into_inner());
        if *running {
            let _wait = self.changed.wait_timeout_while(running, left, |busy| *busy)
                .unwrap_or_else(|e| e.into_inner());
            return self.valid() && Instant::now() < deadline;
        }
        if self.valid() { return true; }
        let mut running = running;
        *running = true;
        drop(running);
        let success = check() && Instant::now() < deadline;
        // A cache hit or a waiter timing out is not a fresh measurement.
        use crate::routing::{Check, Outcome};
        *self.measured.lock().unwrap_or_else(|e| e.into_inner()) = Some(Check {
            at: Instant::now(), outcome: if success { Outcome::Verified } else { Outcome::DirectFailed },
        });
        if success {
            self.until.store(super::now() + 10_000, Ordering::Release);
        }
        *self.running.lock().unwrap_or_else(|e| e.into_inner()) = false;
        self.changed.notify_all();
        success
    }
}
pub(super) fn healthy(upstream: &[(u32, Ipv4Addr)], deadline: Instant, health: &Health) -> bool {
    health.check(deadline, || {
        physical_lookup("example.com", upstream, None, deadline)
            .filter(|ip| safe(*ip))
            .is_some_and(|ip| first_tls("example.com", ip, deadline) == Tls::Verified)
    })
}

pub(super) fn direct(
    name: &str,
    observed: Ipv4Addr,
    mode: DirectMode,
    resolve: fn(&str) -> io::Result<Ipv4Addr>,
    peers: DirectPeers<'_>,
    upstream: &[(u32, Ipv4Addr)],
    healthy_until: &Health,
) -> Option<(Ipv4Addr, bool)> {
    if !valid_name(name) {
        return None;
    }
    let observed = if mode == DirectMode::Recheck {
        let ip = physical_lookup(name, upstream, None, peers.deadline)?;
        if safe(ip) && matches!(first_tls(name, ip, peers.deadline), Tls::Verified) {
            return Some((ip, false));
        }
        ip
    } else {observed};
    let blocked = crate::automatic::known_block_page(IpAddr::V4(observed));
    if !blocked && !safe(observed) {
        return None;
    }
    let (clean, failure) = peers.candidate.or_else(|| resolve(name).ok().map(|ip| (ip, None)))?;
    if !safe(clean) {
        return None;
    }
    let failed = || healthy(upstream, peers.deadline, healthy_until).then_some((clean, true));
    if blocked && clean != observed {
        return failed();
    }
    if mode == DirectMode::Stalled && clean != observed {
        return None;
    }
    // A preflight can prove only addresses in the physical answer. Never
    // transfer its result to an untested peer from a rotating authenticated RRset.
    let candidates = untested(clean, &peers, Instant::now());
    if candidates.is_empty() {
        failure?;
        return failed();
    }
    if failure == Some(DirectFailure::Silent)
        && !peers
            .tested
            .iter()
            .any(|&(ip, until)| ip == clean && Instant::now() < until)
    {
        return None;
    }
    if mode == DirectMode::Stalled && !healthy(upstream, peers.deadline, healthy_until) {
        return None;
    }
    let limit = comparison_deadline(mode, peers.deadline, Instant::now(), peers.stagger)?;
    let stalled = mode == DirectMode::Stalled;
    let (winner, result) = race_peers(name, &candidates, limit, peers.stagger, stalled, || {});
    match result {
        Tls::Verified => match winner { Some(IpAddr::V4(peer)) => Some((peer, false)), _ => None },
        Tls::Failed(DirectFailure::Silent) if !stalled => None,
        Tls::Failed(_) => failed(),
        Tls::TimedOut if stalled && candidates.len() == 1 => failed(),
        Tls::TimedOut | Tls::Unknown => None,
    }
}

fn untested(clean: Ipv4Addr, peers: &DirectPeers<'_>, now: Instant) -> Vec<IpAddr> {
    let mut addresses = Vec::new();
    for ip in std::iter::once(clean).chain(peers.others.iter().copied()) {
        let address = IpAddr::V4(ip);
        if !safe(ip) || addresses.contains(&address) {
            continue;
        }
        if peers
            .candidate
            .is_some_and(|(_, failure)| failure.is_some() && failure != Some(DirectFailure::Silent))
            && peers
                .tested
                .iter()
                .any(|&(old, expiry)| old == ip && now < expiry)
        {
            continue;
        }
        addresses.push(address);
        if addresses.len() == super::race::LIMIT {
            break;
        }
    }
    addresses
}

// A separately observed application stall may justify a temporary comparison,
// but never consume the whole transaction in the direct leg or classify a
// queue delay as a peer timeout.
fn comparison_deadline(mode: DirectMode, end: Instant, now: Instant, estimate: Duration) -> Option<Instant> {
    if mode != DirectMode::Stalled { return (now < end).then_some(end); }
    let remaining = end.checked_duration_since(now)?;
    let reserve = (estimate * 4).clamp(Duration::from_millis(650), Duration::from_millis(850));
    let direct = remaining.checked_sub(reserve)?;
    (direct >= Duration::from_millis(500)).then_some(now + direct)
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

fn physical_lookup(
    name: &str,
    servers: &[(u32, Ipv4Addr)],
    authenticated: Option<Ipv4Addr>,
    deadline: Instant,
) -> Option<Ipv4Addr> {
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
    let attempt = if authenticated.is_some() { Duration::from_millis(180) } else { Duration::from_secs(1) };
    let end = deadline.min(Instant::now() + WAIT.min(attempt * 3));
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
                .set_read_timeout(Some(left.min(attempt)))
                .is_err()
            || socket
                .set_write_timeout(Some(left.min(attempt)))
                .is_err()
            || socket.connect((server, 53)).is_err()
            || socket.send(&query).is_err()
        {
            continue;
        }
        let mut response = [0u8; 4096];
        if let Ok(n) = socket.recv(&mut response) {
            if n >= 12 && response[..2] == id && response[2] & 0xfa == 0x80 && response[3] & 15 == 2 {
                continue;
            }
            return crate::tunnel::dns::physical_answer(&response[..n], &query);
        }
    }
    authenticated
}
