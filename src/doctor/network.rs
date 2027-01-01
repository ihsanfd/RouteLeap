// SPDX-License-Identifier: AGPL-3.0-only
//! Ordinary Windows-policy DNS and hostname-validated HTTPS measurements.
//! A successful control does not prove the route or application functionality.
use super::{Duration, Https, Instant, WindowsDns};
use std::{
    cell::Cell,
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream},
    ptr,
};

// DNS_RECORDW's fixed header followed by its A/AAAA/PTR union. The system owns
// the list until DnsRecordListFree; only answer-section records are considered.
#[repr(C)]
struct DnsRecord {
    next: *mut DnsRecord,
    name: *const u16,
    kind: u16,
    data_len: u16,
    flags: u32,
    ttl: u32,
    reserved: u32,
}
#[link(name = "dnsapi")]
unsafe extern "system" {
    fn DnsQuery_W(name: *const u16, kind: u16, options: u32, servers: *const (), result: *mut *mut DnsRecord, reserved: *mut ()) -> i32;
    fn DnsRecordListFree(records: *mut DnsRecord, free_type: i32);
}
const A: u16 = 1;
const CNAME: u16 = 5;
const AAAA: u16 = 28;
const BYPASS_CACHE: u32 = 0x0000_0008;

struct Records(*mut DnsRecord);
impl Drop for Records {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // DnsFreeRecordList (1) frees the list returned by DnsQuery_W.
            unsafe { DnsRecordListFree(self.0, 1) };
        }
    }
}

fn active(end: Instant, current: &dyn Fn() -> bool) -> bool {
    Instant::now() < end && current()
}

fn authorize_bound(end: Instant, current: &dyn Fn() -> bool, on_bound: &mut dyn FnMut(u16) -> bool, port: u16) -> bool {
    active(end, current) && on_bound(port) && active(end, current)
}

fn tls_failure(timed_out: bool, active: bool) -> Https {
    if timed_out || !active { Https::NoReply } else { Https::Tls }
}

fn safe(ip: IpAddr) -> bool {
    crate::client_hello::public(ip)
        && !crate::automatic::known_block_page(ip)
        && !matches!(ip, IpAddr::V4(v4) if crate::automatic::DOH_V4.contains(&v4))
        && !matches!(ip, IpAddr::V6(v6) if matches!(v6.segments(),
            [0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111 | 0x1001]))
}

#[derive(Debug)]
struct Answer {
    owner: String,
    value: Value,
}
#[derive(Debug)]
enum Value { Address(IpAddr), Alias(String) }

fn canonical(name: &str) -> String { name.trim_end_matches('.').to_ascii_lowercase() }

// All pointers are from a successful DnsQuery_W result. Limit both traversal
// and string length even though the Windows resolver owns their allocation.
unsafe fn record_name(p: *const u16) -> Option<String> {
    if p.is_null() { return None; }
    let mut len = 0;
    while len <= 253 {
        if unsafe { *p.add(len) } == 0 {
            return String::from_utf16(unsafe { std::slice::from_raw_parts(p, len) }).ok().map(|s| canonical(&s));
        }
        len += 1;
    }
    None
}

unsafe fn answers(head: *mut DnsRecord) -> Option<Vec<Answer>> {
    let mut records = Vec::new();
    let mut seen = Vec::new();
    let mut node = head;
    while !node.is_null() {
        if seen.len() == 256 || seen.contains(&node) { return None; }
        seen.push(node);
        let r = unsafe { &*node };
        // DNSREC_SECTION_ANSWER; ignore authority and additional records.
        if r.flags & 3 == 1 {
            let owner = unsafe { record_name(r.name) }?;
            let data = unsafe { node.add(1).cast::<u8>() };
            let value = match r.kind {
                A if r.data_len >= 4 => {
                    let bytes = unsafe { data.cast::<[u8; 4]>().read_unaligned() };
                    Some(Value::Address(Ipv4Addr::from(bytes).into()))
                }
                AAAA if r.data_len >= 16 => Some(Value::Address(Ipv6Addr::from(unsafe { data.cast::<[u8; 16]>().read_unaligned() }).into())),
                CNAME if usize::from(r.data_len) >= std::mem::size_of::<*const u16>() => {
                    let target = unsafe { data.cast::<*const u16>().read_unaligned() };
                    Some(Value::Alias(unsafe { record_name(target) }?))
                }
                _ => None,
            };
            if let Some(value) = value { records.push(Answer { owner, value }); }
        }
        node = r.next;
    }
    Some(records)
}

fn select(name: &str, v6: bool, records: &[Answer]) -> Result<SocketAddr, WindowsDns> {
    let mut owner = canonical(name);
    let mut visited = Vec::new();
    let mut unsafe_answer = false;
    loop {
        if visited.len() == 16 || visited.contains(&owner) { return Err(WindowsDns::Failed); }
        visited.push(owner.clone());
        let mut alias = None;
        for record in records.iter().filter(|r| r.owner == owner) {
            match &record.value {
                Value::Address(ip) if ip.is_ipv6() == v6 => {
                    if safe(*ip) { return Ok(SocketAddr::new(*ip, 443)); }
                    unsafe_answer = true;
                }
                Value::Alias(target) => {
                    if alias.is_some_and(|previous| previous != target) { return Err(WindowsDns::Failed); }
                    alias = Some(target);
                }
                _ => {}
            }
        }
        match alias {
            Some(target) => owner = target.clone(),
            None => {
                return Err(if unsafe_answer {
                    WindowsDns::Unsafe
                } else {
                    WindowsDns::Negative
                });
            }
        }
    }
}

fn dns_status(status: i32) -> WindowsDns {
    match status {
        5 | 9005 | 10013 => WindowsDns::Denied,
        9003 | 9501 | 11001 | 11004 => WindowsDns::Negative,
        1460 | 10060 => WindowsDns::NoReply,
        _ => WindowsDns::Failed,
    }
}

pub(crate) fn lookup(name: &'static str, v6: bool, end: Instant, current: &dyn Fn() -> bool) -> Result<SocketAddr, WindowsDns> {
    if !active(end, current) { return Err(WindowsDns::NoReply); }
    let name = name.trim_end_matches('.');
    if !crate::client_hello::valid_name(name.as_bytes()) { return Err(WindowsDns::Failed); }
    let fqdn: Vec<u16> = name.encode_utf16().chain([b'.' as u16, 0]).collect();
    let mut head = ptr::null_mut();
    // Null server list uses effective Windows resolver policy, including NRPT;
    // bypass only the local cache, never policy or the configured resolver.
    let status = unsafe { DnsQuery_W(fqdn.as_ptr(), if v6 { AAAA } else { A }, BYPASS_CACHE, ptr::null(), &mut head, ptr::null_mut()) };
    let records = Records(head);
    if !active(end, current) { return Err(WindowsDns::NoReply); }
    if status != 0 { return Err(dns_status(status)); }
    let records = unsafe { answers(records.0) }.ok_or(WindowsDns::Failed)?;
    select(name, v6, &records)
}

struct Socket<'a> {
    stream: TcpStream,
    end: Instant,
    current: &'a dyn Fn() -> bool,
    timed_out: &'a Cell<bool>,
}
impl Socket<'_> {
    fn remaining(&self) -> io::Result<Duration> {
        if !(self.current)() { return Err(io::ErrorKind::Interrupted.into()); }
        self.end.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()).ok_or(io::ErrorKind::TimedOut.into())
    }
}
impl Read for Socket<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        let result = self.stream.read(buf);
        if result.as_ref().is_err_and(|e| matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)) { self.timed_out.set(true); }
        result
    }
}
impl Write for Socket<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        let result = self.stream.write(buf);
        if result.as_ref().is_err_and(|e| matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)) { self.timed_out.set(true); }
        result
    }
    fn flush(&mut self) -> io::Result<()> {
        self.remaining()?;
        self.stream.flush()
    }
}

fn response(reader: &mut impl Read) -> Https {
    // Read only a bounded header, one byte at a time, never the response body.
    let mut head = Vec::with_capacity(512);
    while head.len() < 8192 {
        let mut byte = [0];
        if let Err(e) = reader.read_exact(&mut byte) {
            return if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) { Https::NoReply } else { Https::Invalid };
        }
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") { break; }
    }
    if !head.ends_with(b"\r\n\r\n") { return Https::Invalid; }
    let Ok(text) = std::str::from_utf8(&head) else { return Https::Invalid };
    let mut lines = text.split("\r\n");
    let Some(status) = lines.next() else { return Https::Invalid };
    let b = status.as_bytes();
    if b.len() < 13 || !matches!(&b[..9], b"HTTP/1.1 " | b"HTTP/1.0 ") || b[12] != b' ' || !b[9..12].iter().all(u8::is_ascii_digit) { return Https::Invalid; }
    let mut challenge = false;
    for line in lines {
        if line.is_empty() { break; }
        let Some((key, value)) = line.split_once(':') else { return Https::Invalid };
        if key.is_empty() || !key.bytes().all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c)) || value.bytes().any(|c| c < 32 && c != b'\t' || c == 127) { return Https::Invalid; }
        if (key.eq_ignore_ascii_case("www-authenticate") || key.eq_ignore_ascii_case("proxy-authenticate")) && !value.trim().is_empty() { challenge = true; }
    }
    match &b[9..12] {
        b"401" | b"407" if challenge => Https::Challenge,
        [b'2', ..] => Https::Verified,
        [b'3', ..] => Https::Redirect,
        b"403" | b"451" => Https::Denied,
        [b'4' | b'5', ..] => Https::HttpError,
        _ => Https::Invalid,
    }
}

pub(crate) fn https(name: &'static str, peer: SocketAddr, end: Instant, current: &dyn Fn() -> bool, on_bound: &mut dyn FnMut(u16) -> bool) -> Https {
    if !active(end, current) { return Https::NoReply; }
    if !crate::client_hello::valid_name(name.as_bytes()) || peer.port() != 443 || !safe(peer.ip()) { return Https::Invalid; }
    let runtime = match tokio::runtime::Builder::new_current_thread().enable_io().enable_time().build() {
        Ok(runtime) => runtime,
        Err(_) => return Https::Tcp,
    };
    let result = runtime.block_on(async {
        let socket = if peer.is_ipv6() { tokio::net::TcpSocket::new_v6() } else { tokio::net::TcpSocket::new_v4() }?;
        let local = if peer.is_ipv6() { SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0) } else { SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0) };
        socket.bind(local)?;
        let port = socket.local_addr()?.port();
        if !authorize_bound(end, current, on_bound, port) { return Err(io::ErrorKind::Interrupted.into()); }
        tokio::time::timeout_at(end.into(), socket.connect(peer)).await.map_err(|_| io::ErrorKind::TimedOut)?
    });
    let stream = match result {
        Ok(stream) => match stream.into_std() { Ok(s) => s, Err(_) => return Https::Tcp },
        Err(e) if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => return Https::NoReply,
        Err(_) => return Https::Tcp,
    };
    if stream.set_nonblocking(false).is_err() { return Https::Tcp; }
    if !active(end, current) { return Https::NoReply; }
    let connector = match native_tls::TlsConnector::new() { Ok(c) => c, Err(_) => return Https::Tls };
    if !active(end, current) { return Https::NoReply; }
    let timed_out = Cell::new(false);
    let socket = Socket { stream, end, current, timed_out: &timed_out };
    let mut tls = match connector.connect(name, socket) {
        Ok(tls) => tls,
        Err(_) => return tls_failure(timed_out.get(), active(end, current)),
    };
    if write!(tls, "GET / HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n").is_err() { return Https::NoReply; }
    response(&mut tls)
}
