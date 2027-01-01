// SPDX-License-Identifier: AGPL-3.0-only

use std::{
    collections::HashMap,
    io,
    net::{Ipv4Addr, Ipv6Addr, TcpListener, UdpSocket},
    sync::atomic::{AtomicBool, AtomicU16, Ordering},
    time::{Duration, Instant},
};

mod book;
mod diagnostic;
pub(crate) use diagnostic::Probe;
#[cfg(feature = "desktop")]
pub(crate) use diagnostic::{diagnostic_pair, dns_v6_seen, failures_since};
mod forward;
pub(crate) mod physical;
mod physical_tcp;
mod tcp;
pub(crate) use forward::{DnsCheck, DnsCheck6, DnsDecision, DirectFailure, Fallback, Renew, forward};

const MAX_PACKET: usize = 4096;
const MAX_TTL: u32 = 60;
const MAX_PHYSICAL_TTL: u32 = 86_400;
const WAIT: Duration = Duration::from_millis(100);
const UPSTREAM_WAIT: Duration = Duration::from_secs(2);

pub(crate) struct Listener {
    udp: UdpSocket,
    tcp: TcpListener,
}

pub(crate) fn bind() -> io::Result<Listener> {
    use std::os::windows::io::FromRawSocket;
    // Initialize Winsock through std before making the raw socket.
    let init = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    drop(init);
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, INVALID_SOCKET, IPPROTO_TCP, IPPROTO_UDP, SO_EXCLUSIVEADDRUSE, SOCK_DGRAM,
        SOCK_STREAM, SOCKADDR_IN, SOL_SOCKET, WSAGetLastError, bind as winsock_bind, listen,
        setsockopt, socket,
    };
    let mut address = SOCKADDR_IN {
        sin_family: AF_INET,
        sin_port: 53u16.to_be(),
        ..Default::default()
    };
    address.sin_addr.S_un.S_addr = u32::from_ne_bytes(Ipv4Addr::LOCALHOST.octets());
    let raw = unsafe { socket(AF_INET.into(), SOCK_DGRAM, IPPROTO_UDP) };
    if raw == INVALID_SOCKET {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    // Ownership is transferred immediately so every error closes the socket.
    let sock = unsafe { UdpSocket::from_raw_socket(raw as _) };
    let enabled: i32 = 1;
    if unsafe {
        setsockopt(
            raw,
            SOL_SOCKET,
            SO_EXCLUSIVEADDRUSE,
            (&enabled as *const i32).cast(),
            4,
        )
    } != 0
        || unsafe {
            winsock_bind(
                raw,
                (&raw const address).cast(),
                size_of::<SOCKADDR_IN>() as i32,
            )
        } != 0
    {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    let raw = unsafe { socket(AF_INET.into(), SOCK_STREAM, IPPROTO_TCP) };
    if raw == INVALID_SOCKET {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    let tcp = unsafe { TcpListener::from_raw_socket(raw as _) };
    if unsafe {
        setsockopt(
            raw,
            SOL_SOCKET,
            SO_EXCLUSIVEADDRUSE,
            (&enabled as *const i32).cast(),
            4,
        )
    } != 0
        || unsafe {
            winsock_bind(
                raw,
                (&raw const address).cast(),
                size_of::<SOCKADDR_IN>() as i32,
            )
        } != 0
        || unsafe { listen(raw, 16) } != 0
    {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(Listener { udp: sock, tcp })
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(data.get(at..at + 2)?.try_into().ok()?))
}
fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

// Decode compression with a strict hop and expanded-length limit.
fn name(data: &[u8], start: usize) -> Option<(Vec<u8>, usize)> {
    let mut pos = start;
    let mut end = None;
    let mut out = Vec::new();
    for _ in 0..128 {
        let len = *data.get(pos)?;
        if len & 0xc0 == 0xc0 {
            let next = *data.get(pos + 1)?;
            let target = (((len & 0x3f) as usize) << 8) | next as usize;
            if target >= pos {
                return None;
            }
            end.get_or_insert(pos + 2);
            pos = target;
        } else if len & 0xc0 != 0 {
            return None;
        } else if len == 0 {
            out.push(0);
            return Some((out, end.unwrap_or(pos + 1)));
        } else {
            let part = data.get(pos + 1..pos + 1 + len as usize)?;
            if out.len() + 1 + part.len() >= 255 {
                return None;
            }
            out.push(len);
            out.extend(part.iter().map(u8::to_ascii_lowercase));
            pos += 1 + len as usize;
        }
    }
    None
}

fn allowed(wire: &[u8]) -> bool {
    let mut labels = Vec::new();
    let mut p = 0;
    while p < wire.len() && wire[p] != 0 {
        let n = wire[p] as usize;
        p += 1;
        let Some(label) = wire.get(p..p + n) else {
            return false;
        };
        labels.push(label);
        p += n;
    }
    matches!(labels.as_slice(),
        [b"pastebin", b"com"]
        | [.., b"discord", b"com"]
        | [_, .., b"discord", b"gg"]
        | [_, .., b"discordapp", b"com"]
        | [_, .., b"discordapp", b"net"]
        | [_, .., b"discord", b"media"]
    )
}

struct Record {
    owner: Vec<u8>,
    kind: u16,
    ttl: u32,
    value: Vec<u8>,
}

fn records(packet: &[u8], mut pos: usize, count: usize) -> Option<(Vec<Record>, usize)> {
    let mut result = Vec::new();
    for _ in 0..count {
        let (owner, next) = name(packet, pos)?;
        let kind = u16_at(packet, next)?;
        let class = u16_at(packet, next + 2)?;
        let ttl = u32_at(packet, next + 4)?;
        let len = u16_at(packet, next + 8)? as usize;
        pos = next.checked_add(10)?;
        let end = pos.checked_add(len)?;
        let raw = packet.get(pos..end)?;
        // The non-recursive readiness query asks for NS. A matching header
        // alone must not legitimize a truncated or overlong nameserver name.
        if class == 1 && kind == 2 {
            let (host, consumed) = name(packet, pos)?;
            if consumed != end || host == [0] {
                return None;
            }
        }
        if class == 1 && (kind == 1 || kind == 5 || kind == 28) {
            let value = if kind == 5 {
                let (target, consumed) = name(packet, pos)?;
                if consumed != end {
                    return None;
                }
                target
            } else {
                if len != if kind == 28 { 16 } else { 4 } {
                    return None;
                }
                raw.to_vec()
            };
            result.push(Record {
                owner,
                kind,
                ttl,
                value,
            });
        }
        pos = end;
    }
    Some((result, pos))
}

// Validate the additional section before honoring an EDNS receive size.
// Client options are never forwarded by the selective resolver.
fn udp_limit(packet: &[u8], mut pos: usize) -> Option<usize> {
    if u16_at(packet, 6)? != 0 || u16_at(packet, 8)? != 0 {
        return None;
    }
    let count = u16_at(packet, 10)? as usize;
    if count > 16 {
        return None;
    }
    let mut limit = 512;
    let mut seen_opt = false;
    for _ in 0..count {
        let (owner, next) = name(packet, pos)?;
        let kind = u16_at(packet, next)?;
        let class = u16_at(packet, next + 2)?;
        let ttl = u32_at(packet, next + 4)?;
        let len = u16_at(packet, next + 8)? as usize;
        pos = next.checked_add(10)?;
        let end = pos.checked_add(len)?;
        packet.get(pos..end)?;
        if kind == 41 {
            if seen_opt || owner != [0] || ttl & 0x00ff_0000 != 0 {
                return None;
            }
            seen_opt = true;
            limit = (class as usize).clamp(512, MAX_PACKET);
            while pos < end {
                let size = u16_at(packet, pos + 2)? as usize;
                pos = pos.checked_add(4)?.checked_add(size)?;
                if pos > end {
                    return None;
                }
            }
        }
        pos = end;
    }
    (pos == packet.len()).then_some(limit)
}

fn question(packet: &[u8]) -> Option<(Vec<u8>, u16, usize)> {
    if packet.len() < 12 || u16_at(packet, 4)? != 1 {
        return None;
    }
    let (qname, end) = name(packet, 12)?;
    let kind = u16_at(packet, end)?;
    if u16_at(packet, end + 2)? != 1 {
        return None;
    }
    Some((qname, kind, end + 4))
}

fn response(query: &[u8], qname: &[u8], kind: u16, code: u16, ips: &[(Ipv4Addr, u32)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(&query[..2]);
    let flags = 0x8080 | (u16_at(query, 2).unwrap_or(0) & 0x0100) | code;
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(ips.len() as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(qname);
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    for (ip, ttl) in ips {
        out.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&ip.octets());
    }
    out
}

fn response6(query: &[u8], qname: &[u8], code: u16, ips: &[(Ipv6Addr, u32)]) -> Vec<u8> {
    let mut out = response(query, qname, 28, code, &[]);
    out[6..8].copy_from_slice(&(ips.len() as u16).to_be_bytes());
    for (ip, ttl) in ips {
        out.extend_from_slice(&[0xc0, 0x0c, 0, 28, 0, 1]);
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&16u16.to_be_bytes());
        out.extend_from_slice(&ip.octets());
    }
    out
}

fn parse_answers6(packet: &[u8], query: &[u8], qname: &[u8], physical: bool) -> Option<(u16, Vec<(Ipv6Addr, u32)>)> {
    let flags = u16_at(packet, 2)?;
    if packet.get(..2)? != query.get(..2)? || flags & 0x8000 == 0
        || flags & 0x7a00 != 0 {
        return None;
    }
    let (received, kind, pos) = question(packet)?;
    if received != qname || kind != 28 {
        return None;
    }
    let an = u16_at(packet, 6)? as usize;
    let ns = u16_at(packet, 8)? as usize;
    let ar = u16_at(packet, 10)? as usize;
    if an + ns + ar > 256 { return None; }
    let (answers, pos) = records(packet, pos, an)?;
    let (_, pos) = records(packet, pos, ns + ar)?;
    if pos != packet.len() { return None; }
    let code = flags & 15;
    if code != 0 { return Some((code, Vec::new())); }
    let mut owner = qname.to_vec();
    let mut seen = Vec::new();
    // Windows receives the original physical answer. Only tunnel leases
    // use the shorter verification lifetime.
    let mut ttl = if physical { MAX_PHYSICAL_TTL } else { MAX_TTL };
    for _ in 0..32 {
        if seen.contains(&owner) { return None; }
        seen.push(owner.clone());
        let aliases: Vec<_> = answers.iter().filter(|r| r.owner == owner && r.kind == 5).collect();
        let addresses: Vec<_> = answers.iter().filter(|r| r.owner == owner && r.kind == 28).collect();
        if !aliases.is_empty() {
            if aliases.len() != 1 || !addresses.is_empty() { return None; }
            ttl = ttl.min(aliases[0].ttl);
            owner = aliases[0].value.clone();
            continue;
        }
        let mut ips: Vec<(Ipv6Addr, u32)> = Vec::new();
        for record in addresses {
            let ip = Ipv6Addr::from(<[u8; 16]>::try_from(record.value.as_slice()).ok()?);
            if !crate::client_hello::public(ip.into()) { continue; }
            let value = ttl.min(record.ttl);
            if let Some((_, old)) = ips.iter_mut().find(|(old, _)| *old == ip) {
                *old = (*old).min(value);
            } else {
                ips.push((ip, value));
            }
        }
        return Some((0, ips));
    }
    None
}

pub(crate) fn parse_upstream(
    packet: &[u8],
    query: &[u8],
    qname: &[u8],
    qtype: u16,
) -> Option<(u16, Vec<(Ipv4Addr, u32)>)> {
    parse_answers(packet, query, qname, qtype, false)
}

#[cfg(feature = "desktop")]
pub(crate) fn control_answer(packet: &[u8], query: &[u8], v6: bool) -> Option<std::net::IpAddr> {
    if !v6 {
        return physical_answer(packet, query).map(Into::into);
    }
    let (code, ips) = parse_answers6(packet, query, &query[12..query.len() - 4], true)?;
    (code == 0).then(|| ips.first().map(|(ip, _)| (*ip).into()))?
}

// Physical observations may include a block-page fingerprint. Do not allow
// those answers into the loopback resolver or the bridge's address map.
pub(crate) fn physical_answer(packet: &[u8], query: &[u8]) -> Option<Ipv4Addr> {
    let (code, ips) = parse_answers(packet, query, &query[12..query.len() - 4], 1, true)?;
    let ip = ips.first()?.0;
    let blocked = crate::automatic::known_block_page(ip.into());
    (code == 0
        && ips
            .iter()
            .all(|(addr, _)| crate::automatic::known_block_page((*addr).into()) == blocked))
    .then_some(ip)
}

fn parse_answers(
    packet: &[u8],
    query: &[u8],
    qname: &[u8],
    qtype: u16,
    physical: bool,
) -> Option<(u16, Vec<(Ipv4Addr, u32)>)> {
    let flags = u16_at(packet, 2)?;
    if packet.get(..2)? != query.get(..2)?
        || flags & 0x8000 == 0
        || flags & 0x7800 != 0
        || flags & 0x0200 != 0
    {
        return None;
    }
    let (received, kind, pos) = question(packet)?;
    if received != qname || kind != qtype {
        return None;
    }
    let an = u16_at(packet, 6)? as usize;
    let ns = u16_at(packet, 8)? as usize;
    let ar = u16_at(packet, 10)? as usize;
    if an + ns + ar > 256 {
        return None;
    }
    let (answers, pos) = records(packet, pos, an)?;
    let (_, pos) = records(packet, pos, ns + ar)?;
    if pos != packet.len() {
        return None;
    }
    let code = flags & 15;
    if code != 0 || qtype != 1 {
        return Some((code, Vec::new()));
    }
    let mut owner = qname.to_vec();
    let mut seen = Vec::new();
    let mut chain_ttl = if physical { MAX_PHYSICAL_TTL } else { MAX_TTL };
    for _ in 0..32 {
        if seen.contains(&owner) {
            return None;
        }
        seen.push(owner.clone());
        let aliases: Vec<_> = answers
            .iter()
            .filter(|r| r.owner == owner && r.kind == 5)
            .collect();
        let addresses: Vec<_> = answers
            .iter()
            .filter(|r| r.owner == owner && r.kind == 1)
            .collect();
        if !aliases.is_empty() {
            if aliases.len() != 1 || !addresses.is_empty() {
                return None;
            }
            chain_ttl = chain_ttl.min(aliases[0].ttl);
            owner = aliases[0].value.clone();
            continue;
        }
        let mut ips: Vec<(Ipv4Addr, u32)> = Vec::new();
        for record in addresses {
            let ip = Ipv4Addr::new(
                record.value[0],
                record.value[1],
                record.value[2],
                record.value[3],
            );
            let ttl = chain_ttl.min(record.ttl);
            if crate::client_hello::public(ip.into())
                && (physical || !crate::automatic::known_block_page(ip.into()))
            {
                if let Some((_, existing_ttl)) =
                    ips.iter_mut().find(|(existing, _)| *existing == ip)
                {
                    *existing_ttl = (*existing_ttl).min(ttl);
                } else {
                    ips.push((ip, ttl));
                }
            }
        }
        return Some((0, ips));
    }
    None
}

// The SOA TTL and MINIMUM describe the negative target. A cached negative
// for the original question must also expire with its shortest alias.
fn negative_ttl(packet: &[u8], qname: &[u8]) -> Option<u32> {
    let (_, _, mut pos) = question(packet)?;
    let an = u16_at(packet, 6)? as usize;
    let ns = u16_at(packet, 8)? as usize;
    let mut limit = MAX_TTL;
    for index in 0..an.checked_add(ns)? {
        let (owner, next) = name(packet, pos)?;
        let kind = u16_at(packet, next)?;
        let class = u16_at(packet, next + 2)?;
        let ttl = u32_at(packet, next + 4)?;
        let len = u16_at(packet, next + 8)? as usize;
        let start = next.checked_add(10)?;
        let end = start.checked_add(len)?;
        packet.get(start..end)?;
        if index < an && kind == 5 && class == 1 {
            limit = limit.min(ttl);
        } else if index >= an && kind == 6 && class == 1 {
            let mut suffix = qname;
            let mut matches = false;
            while !suffix.is_empty() {
                if suffix == owner { matches = true; break; }
                if suffix[0] == 0 { break; }
                suffix = suffix.get(1 + suffix[0] as usize..)?;
            }
            if matches {
                let (_, after_mname) = name(packet, start)?;
                let (_, after_rname) = name(packet, after_mname)?;
                if after_rname.checked_add(20)? != end { return None; }
                return Some(ttl.min(u32_at(packet, after_rname + 16)?).min(limit));
            }
        }
        pos = end;
    }
    None
}

fn reply_limit(peer: std::net::SocketAddr, advertised: usize, ports: &[AtomicU16]) -> usize {
    if peer.ip() == Ipv4Addr::LOCALHOST && peer.port() != 0
        && ports.iter().any(|p| p.load(std::sync::atomic::Ordering::Acquire) == peer.port())
    {
        MAX_PACKET
    } else {
        advertised
    }
}

struct Cached {
    ips: Vec<(Ipv4Addr, u32)>,
    code: u16,
    at: Instant,
    ttl: u32,
}

pub(crate) fn run(
    local: Listener,
    upstream: UdpSocket,
    stop: &AtomicBool,
    announce: impl FnMut(Ipv4Addr, u32) -> io::Result<()>,
) -> io::Result<()> {
    tcp::with_listener(local, stop, |local, tcp_ports| {
        run_udp(local, upstream, stop, tcp_ports, announce)
    })
}

fn run_udp(
    local: UdpSocket,
    upstream: UdpSocket,
    stop: &AtomicBool,
    tcp_ports: &[AtomicU16],
    mut announce: impl FnMut(Ipv4Addr, u32) -> io::Result<()>,
) -> io::Result<()> {
    local.set_read_timeout(Some(WAIT))?;
    upstream.set_read_timeout(Some(WAIT))?;
    let mut cache: HashMap<Vec<u8>, Cached> = HashMap::new();
    let mut buf = [0u8; MAX_PACKET];
    let mut incoming = [0u8; MAX_PACKET];
    'queries: while !stop.load(Ordering::Relaxed) {
        let (size, peer) = match local.recv_from(&mut buf) {
            Ok(value) => value,
            Err(e) if matches!(e.raw_os_error(), Some(10040 | 10054)) => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e),
        };
        if !peer.ip().is_loopback() || peer.port() == 53 || stop.load(Ordering::Acquire) {
            continue;
        }
        let query = &buf[..size];
        let Some((qname, kind, end)) = question(query) else {
            continue;
        };
        let flags = u16_at(query, 2).unwrap_or(0);
        if flags & 0xf800 != 0 || u16_at(query, 6) != Some(0) || u16_at(query, 8) != Some(0) {
            continue;
        }
        let Some(advertised) = udp_limit(query, end) else {
            continue;
        };
        if diagnostic::handle(&local, peer, query, &qname, kind, 1) {
            continue;
        }
        let limit = reply_limit(peer, advertised, tcp_ports);
        let mut code = 0;
        let mut ips = Vec::new();
        if !allowed(&qname) {
            code = 5; // Refuse names outside the selected scope.
        } else if !matches!(kind, 28 | 64 | 65) {
            let now = Instant::now();
            cache.retain(|_, entry| now.duration_since(entry.at).as_secs() < entry.ttl as u64);
            if kind == 1
                && let Some(entry) = cache.get(&qname)
            {
                let elapsed = now.duration_since(entry.at).as_secs() as u32;
                code = entry.code;
                ips.extend(
                    entry
                        .ips
                        .iter()
                        .map(|(ip, ttl)| (*ip, ttl.saturating_sub(elapsed))),
                );
            } else {
                // Send only the selected question, never client-supplied additional records.
                let mut forwarded = Vec::with_capacity(12 + qname.len() + 4);
                forwarded.extend_from_slice(&query[..2]);
                forwarded.extend_from_slice(&(flags & 0x0100).to_be_bytes());
                forwarded.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
                forwarded.extend_from_slice(&qname);
                forwarded.extend_from_slice(&kind.to_be_bytes());
                forwarded.extend_from_slice(&1u16.to_be_bytes());
                code = 2;
                let mut negative = None;
                if upstream.send(&forwarded).is_err() {
                    let reply = response(query, &qname, kind, code, &[]);
                    local.send_to(&reply, peer)?;
                    continue 'queries;
                }
                let deadline = Instant::now() + UPSTREAM_WAIT;
                while Instant::now() < deadline && !stop.load(Ordering::Relaxed) {
                    match upstream.recv(&mut incoming) {
                        Ok(n) => {
                            if let Some((rcode, resolved)) =
                                parse_upstream(&incoming[..n], &forwarded, &qname, kind)
                            {
                                if kind != 1 {
                                    if n <= limit {
                                        local.send_to(&incoming[..n], peer)?;
                                    } else {
                                        let mut truncated = response(
                                            query,
                                            &qname,
                                            kind,
                                            u16_at(&incoming[..n], 2).unwrap_or(0) & 15,
                                            &[],
                                        );
                                        truncated[2] |= 0x02;
                                        local.send_to(&truncated, peer)?;
                                    }
                                    continue 'queries;
                                }
                                code = rcode;
                                if (rcode == 0 && resolved.is_empty()) || rcode == 3 {
                                    negative = negative_ttl(&incoming[..n], &qname);
                                }
                                ips = resolved;
                                break;
                            }
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                            ) => {}
                        Err(_) => break,
                    }
                }
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                if code == 0 || code == 3 {
                    let ttl = if ips.is_empty() { negative.unwrap_or(0) }
                        else { ips.iter().map(|(_, ttl)| *ttl).min().unwrap_or(0) };
                    if ttl > 0 {
                        if cache.len() >= 256
                            && let Some(oldest) = cache
                                .iter()
                                .min_by_key(|(_, entry)| entry.at)
                                .map(|(key, _)| key.clone())
                        {
                            cache.remove(&oldest);
                        }
                        cache.insert(
                            qname.clone(),
                            Cached {
                                ips: ips.clone(),
                                code,
                                at: Instant::now(),
                                ttl,
                            },
                        );
                    }
                }
            }
            for &(ip, ttl) in &ips {
                if let Err(error) = announce(ip, ttl) {
                    let reply = response(query, &qname, kind, 2, &[]);
                    let _ = local.send_to(&reply, peer);
                    if error.kind() == io::ErrorKind::NotFound {
                        cache.remove(&qname);
                        continue 'queries;
                    }
                    return Err(error);
                }
            }
        }
        // In particular, AAAA, HTTPS and SVCB return NODATA: no IPv6 or address hints.
        let mut reply = response(query, &qname, kind, code, &ips);
        if reply.len() > limit {
            reply = response(query, &qname, kind, code, &[]);
            reply[2] |= 0x02;
        }
        local.send_to(&reply, peer)?;
    }
    Ok(())
}
