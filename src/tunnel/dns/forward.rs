// SPDX-License-Identifier: AGPL-3.0-only
use std::{
    io,
    net::{Ipv4Addr, SocketAddr, UdpSocket},
    os::windows::io::AsRawSocket,
    sync::{
        atomic::{AtomicBool, AtomicU16, Ordering},
        mpsc::{self, Receiver, SyncSender, TryRecvError},
    },
    time::{Duration, Instant},
};
use windows_sys::Win32::Networking::WinSock::{
    IP_UNICAST_IF, IPPROTO_IP, POLLRDNORM, WSAGetLastError, WSAPOLLFD, WSAPoll, setsockopt,
};

use super::{MAX_PACKET, name, parse_answers, response, u16_at};

const LIMIT: usize = 256;
const CLIENT_LIMIT: usize = 64;
const DEADLINE: Duration = Duration::from_secs(2);
// Only for speculative TLS classification of an otherwise normal A reply.
// Known block-page and already-routed answers keep the full verification budget.
const DIRECT_HOLD: Duration = Duration::from_millis(135);

/// A decision must be queued without blocking the resolver. Return false if it
/// cannot be queued; otherwise send the decision on `reply` before `deadline`.
/// A dropped sender, late decision, or false decision preserves the original.
pub(crate) struct DnsCheck {
    pub direct: bool,
    pub name: String,
    pub original: Ipv4Addr,
    pub clean: Vec<(Ipv4Addr, u32)>,
    pub deadline: Instant,
    pub observed: Instant,
    pub revisions: (u64, u64),
    pub reply: SyncSender<bool>,
}

struct Client {
    addr: SocketAddr,
    id: [u8; 2],
    limit: usize,
}
enum Stage {
    Physical(UdpSocket),
    Direct {
        original: Vec<u8>,
        release: Instant,
        revisions: (u64, u64),
        reply: Receiver<bool>,
    },
    PhysicalTcp {
        original: Vec<u8>,
        reply: Receiver<io::Result<Vec<u8>>>,
    },
    Tunnel {
        id: u16,
        original: Vec<u8>,
        ip: Ipv4Addr,
    },
    Decision {
        original: Vec<u8>,
        clean: Vec<(Ipv4Addr, u32)>,
        revisions: (u64, u64),
        reply: Receiver<bool>,
    },
}
struct Pending {
    query: Vec<u8>,
    wire: Vec<u8>,
    kind: u16,
    domain: Option<String>,
    clients: Vec<Client>,
    deadline: Instant,
    revisions: (u64, u64),
    retry_at: Instant,
    next_server: usize,
    // Index in this iteration's WSAPoll result; moves with swap_remove.
    poll_slot: usize,
    stage: Stage,
}

fn domain(wire: &[u8]) -> Option<String> {
    let mut labels = Vec::new();
    let mut pos = 0;
    while *wire.get(pos)? != 0 {
        let len = wire[pos] as usize;
        pos += 1;
        let label = std::str::from_utf8(wire.get(pos..pos + len)?).ok()?;
        if label.is_empty()
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
        labels.push(label);
        pos += len;
    }
    if labels.len() < 2
        || labels.last().is_some_and(|s| {
            matches!(
                *s,
                "local"
                    | "localhost"
                    | "localdomain"
                    | "home"
                    | "internal"
                    | "intranet"
                    | "corp"
                    | "lan"
                    | "arpa"
                    | "test"
                    | "invalid"
                    | "example"
            )
        })
    {
        return None;
    }
    let name = labels.join(".");
    (crate::automatic::bridge::exact(&name) && crate::client_hello::valid_name(name.as_bytes()))
        .then_some(name)
}

fn physical(servers: &[(u32, Ipv4Addr)], query: &[u8]) -> io::Result<(UdpSocket, usize)> {
    let mut last = None;
    for (position, &(index, ip)) in servers.iter().enumerate() {
        let result = (|| {
            let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
            if index != 0 {
                let index = index.to_be();
                if unsafe {
                    setsockopt(
                        socket.as_raw_socket() as _,
                        IPPROTO_IP,
                        IP_UNICAST_IF,
                        (&index as *const u32).cast(),
                        4,
                    )
                } != 0
                {
                    return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
                }
            }
            socket.connect((ip, 53))?;
            socket.set_nonblocking(true)?;
            socket.send(query)?;
            Ok(socket)
        })();
        match result {
            Ok(socket) => return Ok((socket, position + 1)),
            Err(error) => last = Some(error),
        }
    }
    Err(last.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no physical DNS server")))
}

fn any_question(packet: &[u8]) -> Option<(Vec<u8>, u16, u16)> {
    if packet.len() < 12 || u16_at(packet, 4)? != 1 {
        return None;
    }
    let (wire, end) = name(packet, 12)?;
    Some((wire, u16_at(packet, end)?, u16_at(packet, end + 2)?))
}

fn valid_reply(packet: &[u8], query: &[u8], wire: &[u8], kind: u16) -> bool {
    packet.len() >= 12
        && packet.get(..2) == query.get(..2)
        && u16_at(packet, 2).is_some_and(|flags| flags & 0x8000 != 0 && flags & 0x7800 == 0)
        && any_question(packet).is_some_and(|(q, k, class)| {
            q == wire
                && k == kind
                && any_question(query).is_some_and(|(_, _, expected)| class == expected)
        })
}

fn deliver(local: &UdpSocket, clients: &[Client], packet: &[u8]) {
    let truncated = if packet.len() > 512 {
        let Some((wire, kind, class)) = any_question(packet) else {
            return;
        };
        let mut truncated = packet[..12].to_vec();
        truncated[2] |= 0x02;
        truncated[6..12].fill(0);
        truncated.extend_from_slice(&wire);
        truncated.extend_from_slice(&kind.to_be_bytes());
        truncated.extend_from_slice(&class.to_be_bytes());
        Some(truncated)
    } else {
        None
    };
    let mut full = packet.to_vec();
    let mut truncated = truncated;
    for client in clients {
        let packet = if full.len() > client.limit {
            let Some(packet) = truncated.as_mut() else {
                continue;
            };
            packet
        } else {
            &mut full
        };
        packet[..2].copy_from_slice(&client.id);
        let _ = local.send_to(packet, client.addr);
    }
}

// Complete the observation before giving Windows an address that may also
// belong to a routed name. Other sockets continue while the worker replies.
fn direct_stage(p: &Pending, packet: &[u8], decide: &impl Fn(DnsCheck) -> bool) -> Option<Receiver<bool>> {
    if p.kind != 1 {
        return None;
    }
    let (0, mut ips) = parse_answers(packet, &p.query, &p.wire, 1, true)? else {
        return None;
    };
    ips.retain(|(ip, _)| !crate::automatic::known_block_page((*ip).into()));
    if ips.is_empty() {
        return None;
    }
    let (reply, rx) = mpsc::sync_channel(1);
    decide(DnsCheck {
        direct: true,
        name: p.domain.clone().unwrap_or_default(),
        original: Ipv4Addr::UNSPECIFIED,
        clean: ips,
        deadline: p.deadline,
        observed: Instant::now(),
        revisions: p.revisions,
        reply,
    }).then_some(rx)
}

// A failed direct preflight is only evidence. It may ask the authenticated
// resolver for a second opinion, never authorize an arbitrary physical A record.
fn tunnel_question(p: &mut Pending, original: Vec<u8>, ip: Ipv4Addr,
                   used: &mut Vec<u16>, next: &mut u16, upstream: &UdpSocket) -> Result<(),Vec<u8>> {
    let mut id=*next;
    while used.contains(&id) { id=id.wrapping_add(1); }
    *next=id.wrapping_add(1);
    let mut query=p.query.clone();
    query[..2].copy_from_slice(&id.to_be_bytes());
    if upstream.send(&query).is_err() { return Err(original); }
    used.push(id);
    p.stage=Stage::Tunnel{id,original,ip};
    Ok(())
}

/// Runs on one resolver thread. `routed` is a fast lookup; `decide` must only
/// enqueue the check and return immediately, never wait for the decision.
pub(crate) fn forward(
    local: super::Listener,
    upstream: UdpSocket,
    stop: &AtomicBool,
    servers: &[(u32, Ipv4Addr)],
    filters: &crate::tunnel::filters::Rules,
    routed: impl Fn(&str, Ipv4Addr) -> bool,
    decide: impl Fn(DnsCheck) -> bool,
) -> io::Result<()> {
    super::physical_tcp::with_worker(stop, |physical_tcp| {
        super::tcp::with_listener(local, stop, |local, tcp_port| {
            forward_udp(
                local,
                upstream,
                Workers { stop, tcp_port, physical_tcp },
                servers,
                filters,
                routed,
                decide,
            )
        })
    })
}

struct Workers<'a> {
    stop: &'a AtomicBool,
    tcp_port: &'a AtomicU16,
    physical_tcp: &'a SyncSender<super::physical_tcp::Job>,
}

fn forward_udp(
    local: UdpSocket,
    upstream: UdpSocket,
    Workers { stop, tcp_port, physical_tcp }: Workers<'_>,
    servers: &[(u32, Ipv4Addr)],
    filters: &crate::tunnel::filters::Rules,
    routed: impl Fn(&str, Ipv4Addr) -> bool,
    decide: impl Fn(DnsCheck) -> bool,
) -> io::Result<()> {
    local.set_nonblocking(true)?;
    upstream.set_nonblocking(true)?;
    let mut pending: Vec<Pending> = Vec::new();
    let mut next_id = 0u16;
    let mut buf = [0u8; MAX_PACKET];
    let mut sockets = Vec::with_capacity(LIMIT + 2);
    let mut used_ids = Vec::new();
    while !stop.load(Ordering::Relaxed) {
        let now = Instant::now();
        let mut wake = now + super::WAIT;
        sockets.clear();
        let mut watch = |s: &UdpSocket| {
            let index = sockets.len();
            sockets.push(WSAPOLLFD {
                fd: s.as_raw_socket() as _,
                events: POLLRDNORM,
                revents: 0,
            });
            index
        };
        let local_slot = watch(&local);
        let tunnel_slot = watch(&upstream);
        for p in &mut pending {
            wake = wake.min(p.deadline);
            match &p.stage {
                Stage::Physical(socket) => {
                    p.poll_slot = watch(socket);
                    if p.next_server < servers.len() {
                        wake = wake.min(p.retry_at);
                    }
                }
                Stage::Direct { .. } => wake = wake.min(now + Duration::from_millis(1)),
                Stage::Decision { .. } | Stage::PhysicalTcp { .. } => {
                    wake = wake.min(now + Duration::from_millis(5));
                }
                Stage::Tunnel { .. } => (),
            }
        }
        let timeout = wake
            .saturating_duration_since(Instant::now())
            .as_nanos()
            .div_ceil(1_000_000);
        if unsafe { WSAPoll(sockets.as_mut_ptr(), sockets.len() as u32, timeout as i32) } < 0 {
            return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
        }
        if stop.load(Ordering::Relaxed) {
            break;
        }
        // An IPC timer or unrelated response must not trigger recv on every socket.
        let ready = |slot: usize| sockets.get(slot).is_some_and(|s| s.revents != 0);
        let batch = |slot| if ready(slot) { LIMIT } else { 0 };
        for _ in 0..batch(local_slot) {
            let (len, addr) = match local.recv_from(&mut buf) {
                Ok(value) => value,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if matches!(e.raw_os_error(), Some(10040 | 10054)) => continue,
                Err(e) => return Err(e),
            };
            let query = &buf[..len];
            let Some((wire, kind, class)) = any_question(query) else {
                continue;
            };
            if u16_at(query, 2).is_none_or(|flags| flags & 0xf800 != 0) {
                continue;
            }
            let Some((_, end)) = name(query, 12) else {
                continue;
            };
            let Some(advertised) = super::udp_limit(query, end + 4) else {
                continue;
            };
            let limit = if addr.port() == tcp_port.load(Ordering::Acquire) {
                MAX_PACKET
            } else {
                advertised
            };
            let id = [query[0], query[1]];
            let domain = (class == 1).then(|| domain(&wire)).flatten();
            let direct = domain.as_deref().is_some_and(crate::routing::direct);
            let blocked = !direct && domain.as_deref().is_some_and(|name| filters.blocks(name));
            if blocked || (!direct && domain.is_some() && matches!(kind, 28 | 64 | 65)) {
                let packet = response(query, &wire, kind, if blocked { 3 } else { 0 }, &[]);
                deliver(&local, &[Client { addr, id, limit }], &packet);
                continue;
            }
            let revisions = crate::routing::revisions();
            if let Some(existing) = pending.iter_mut().find(|p| p.revisions == revisions && p.query[2..] == query[2..]) {
                if !existing.clients.iter().any(|client| client.addr == addr && client.id == id) {
                    if existing.clients.len() < CLIENT_LIMIT {
                        existing.clients.push(Client { addr, id, limit });
                    } else {
                        let packet = response(query, &wire, kind, 2, &[]);
                        deliver(&local, &[Client { addr, id, limit }], &packet);
                    }
                }
                continue;
            }
            if pending.len() >= LIMIT {
                let packet = response(query, &wire, kind, 2, &[]);
                deliver(&local, &[Client { addr, id, limit }], &packet);
                continue;
            }
            let (socket, next_server) = match physical(servers, query) {
                Ok(socket) => socket,
                Err(_) => continue,
            };
            pending.push(Pending {
                query: query.to_vec(),
                wire,
                kind,
                domain,
                clients: vec![Client { addr, id, limit }],
                deadline: Instant::now() + DEADLINE,
                revisions,
                retry_at: Instant::now() + DEADLINE / 2,
                next_server,
                poll_slot: usize::MAX,
                stage: Stage::Physical(socket),
            });
        }
        for _ in 0..batch(tunnel_slot) {
            let len = match upstream.recv(&mut buf) {
                Ok(len) => len,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            };
            let Some(id) = u16_at(&buf[..len], 0) else {
                continue;
            };
            let Some(p) = pending
                .iter_mut()
                .find(|p| matches!(&p.stage, Stage::Tunnel { id: current, .. } if *current == id))
            else {
                continue;
            };
            if Instant::now() >= p.deadline {
                continue;
            }
            let mut tunnel_query = p.query.clone();
            tunnel_query[..2].copy_from_slice(&id.to_be_bytes());
            let Some((0, clean)) =
                parse_answers(&buf[..len], &tunnel_query, &p.wire, p.kind, false)
            else {
                continue;
            };
            if clean.is_empty() {
                continue;
            }
            let Stage::Tunnel { ip, .. } = &p.stage else {
                unreachable!()
            };
            let (tx, rx) = mpsc::sync_channel(1);
            let check = DnsCheck {
                direct: false,
                name: p.domain.clone().unwrap(),
                original: *ip,
                clean: clean.clone(),
                deadline: p.deadline,
                observed: Instant::now(),
                revisions: p.revisions,
                reply: tx,
            };
            let revisions = check.revisions;
            let original = std::mem::take(match &mut p.stage {
                Stage::Tunnel { original, .. } => original,
                _ => unreachable!(),
            });
            let _ = decide(check); // A refused item drops its sender (fail open).
            p.stage = Stage::Decision {
                original,
                clean,
                revisions,
                reply: rx,
            };
        }
        used_ids.clear();
        used_ids.extend(pending.iter().filter_map(|p| match &p.stage {
            Stage::Tunnel { id, .. } => Some(*id),
            _ => None,
        }));
        let mut i = 0;
        while i < pending.len() {
            let p = &mut pending[i];
            let mut remove = false;
            if Instant::now() >= p.deadline {
                match &p.stage {
                    Stage::Tunnel { original, .. }
                    | Stage::Decision { original, .. }
                    | Stage::Direct { original, .. }
                    | Stage::PhysicalTcp { original, .. } => deliver(&local, &p.clients, original),
                    Stage::Physical(_) => {
                        let packet = response(&p.query, &p.wire, p.kind, 2, &[]);
                        deliver(&local, &p.clients, &packet);
                    }
                }
                remove = true;
            } else {
                if matches!(&p.stage, Stage::Physical(_))
                    && Instant::now() >= p.retry_at
                    && p.next_server < servers.len()
                {
                    if let Ok((socket, used)) = physical(&servers[p.next_server..], &p.query) {
                        p.next_server += used;
                        p.poll_slot = usize::MAX;
                        p.stage = Stage::Physical(socket);
                    } else {
                        p.next_server = servers.len();
                    }
                    p.retry_at = p.deadline;
                }
                let physical_reply = match &p.stage {
                    Stage::Physical(socket) if ready(p.poll_slot) => match socket.recv(&mut buf) {
                        Ok(len) if valid_reply(&buf[..len], &p.query, &p.wire, p.kind) => {
                            Some(buf[..len].to_vec())
                        }
                        _ => None,
                    },
                    Stage::PhysicalTcp { original, reply } => match reply.try_recv() {
                        Ok(Ok(packet))
                            if valid_reply(&packet, &p.query, &p.wire, p.kind)
                                && u16_at(&packet, 2).is_some_and(|flags| flags & 0x0200 == 0) =>
                        {
                            Some(packet)
                        }
                        Ok(_) | Err(TryRecvError::Disconnected) => Some(original.clone()),
                        Err(TryRecvError::Empty) => None,
                    },
                    _ => None,
                };
                if let Some(original) = physical_reply {
                    let truncated = u16_at(&original, 2).is_some_and(|flags| flags & 0x0200 != 0);
                    if truncated && matches!(&p.stage, Stage::Physical(_)) {
                        let (tx, rx) = mpsc::sync_channel(1);
                        let server = servers[p.next_server - 1];
                        let job = super::physical_tcp::Job {
                            server,
                            query: p.query.clone(),
                            deadline: p.deadline,
                            reply: tx,
                        };
                        if server.0 != 0 && physical_tcp.try_send(job).is_ok() {
                            p.stage = Stage::PhysicalTcp {
                                original,
                                reply: rx,
                            };
                        } else {
                            deliver(&local, &p.clients, &original);
                            remove = true;
                        }
                    } else {
                        let candidate = if !truncated && p.kind == 1
                            && p.domain.as_deref().is_some_and(|name| !crate::routing::direct(name)) {
                            parse_answers(&original, &p.query, &p.wire, 1, true).and_then(
                                |(code, ips)| {
                                    (code == 0)
                                        .then(|| {
                                            ips.into_iter().find(|(ip, _)| {
                                                crate::automatic::known_block_page((*ip).into())
                                                    || routed(p.domain.as_ref().unwrap(), *ip)
                                            })
                                        })
                                        .flatten()
                                },
                            )
                        } else {
                            None
                        };
                        if let Some((ip, _)) = candidate.filter(|_| p.revisions == crate::routing::revisions()) {
                            if let Err(original)=tunnel_question(p,original,ip,&mut used_ids,&mut next_id,&upstream) {
                                deliver(&local, &p.clients, &original);
                                remove = true;
                            }
                        } else if p.revisions == crate::routing::revisions()
                            && let Some(reply) = direct_stage(p, &original, &decide) {
                            p.stage = Stage::Direct { original, release: Instant::now() + DIRECT_HOLD, revisions: p.revisions, reply };
                        } else {
                            deliver(&local, &p.clients, &original);
                            remove = true;
                        }
                    }
                }
                match &p.stage {
                    Stage::Direct { original, release, revisions, reply } => match reply.try_recv() {
                        Ok(true) if *revisions == crate::routing::revisions() && crate::routing::learning() && p.domain.as_deref().is_some_and(|n| !crate::routing::direct(n)) => {
                            if let Some(ip)=parse_answers(original,&p.query,&p.wire,1,true)
                                .and_then(|(_,ips)|ips.first().map(|r|r.0)) {
                                let bytes=original.clone();
                                if let Err(bytes)=tunnel_question(p,bytes,ip,&mut used_ids,&mut next_id,&upstream) {
                                    deliver(&local,&p.clients,&bytes);
                                    remove=true;
                                }
                            } else {
                                deliver(&local,&p.clients,original);
                                remove=true;
                            }
                        }
                        Err(TryRecvError::Empty) if Instant::now() < *release && *revisions == crate::routing::revisions() => (),
                        _=>{
                            deliver(&local, &p.clients, original);
                            remove = true;
                        }
                    },
                    Stage::Physical(_) | Stage::PhysicalTcp { .. } => {}
                    Stage::Decision {
                        original,
                        clean,
                        revisions,
                        reply,
                    } => match reply.try_recv() {
                        Ok(true) if *revisions == crate::routing::revisions()
                            && p.domain.as_deref().is_some_and(|n| !crate::routing::direct(n)) => {
                            let packet = response(&p.query, &p.wire, 1, 0, clean);
                            deliver(&local, &p.clients, &packet);
                            remove = true;
                        }
                        Ok(_) | Err(TryRecvError::Disconnected) => {
                            deliver(&local, &p.clients, original);
                            remove = true;
                        }
                        Err(TryRecvError::Empty) => {}
                    },
                    Stage::Tunnel { .. } => {}
                }
            }
            if remove {
                pending.swap_remove(i);
            } else {
                i += 1;
            }
        }
    }
    Ok(())
}
