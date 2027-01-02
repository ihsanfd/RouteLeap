// SPDX-License-Identifier: AGPL-3.0-only
//! A resolver belongs to a link. Its address family is independent of QTYPE.
use super::{MAX_PACKET, forward::valid_reply, physical_tcp};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket},
    os::windows::io::AsRawSocket,
    sync::Arc,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::ERROR_BUFFER_OVERFLOW,
    NetworkManagement::{
        IpHelper::{GetAdaptersAddresses, GetIfEntry2, IP_ADAPTER_ADDRESSES_LH, MIB_IF_ROW2},
        Ndis::IfOperStatusUp,
    },
    Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF,
        SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ADDRESS, WSAGetLastError, setsockopt,
    },
};

const LIMIT: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Server {
    interface: u32,
    pub(super) endpoint: SocketAddr,
}

impl Server {
    #[cfg(feature = "desktop")]
    pub(crate) fn is_v6(self) -> bool {
        self.endpoint.is_ipv6()
    }

    fn new(interface: u32, ip: IpAddr, zone: u32) -> Option<Self> {
        if interface == 0
            || ip.is_unspecified()
            || ip.is_loopback()
            || ip.is_multicast()
            || crate::automatic::known_block_page(ip)
        {
            return None;
        }
        let endpoint = match ip {
            IpAddr::V4(addr) if !addr.is_broadcast() && addr.octets()[0] != 0 => (addr, 53).into(),
            IpAddr::V6(addr) if addr.to_ipv4_mapped().is_none() => {
                if zone != 0 && zone != interface {
                    return None;
                }
                let scope = if addr.is_unicast_link_local() {
                    interface
                } else {
                    0
                };
                SocketAddr::V6(SocketAddrV6::new(addr, 53, 0, scope))
            }
            _ => return None,
        };
        Some(Self {
            interface,
            endpoint,
        })
    }

    // Winsock documents network byte order for IP_UNICAST_IF but host byte
    // order for IPV6_UNICAST_IF. Never retry an unpinned socket on error.
    pub(super) fn pin(self, socket: &impl AsRawSocket) -> io::Result<()> {
        let (level, option, value) = if self.endpoint.is_ipv6() {
            (IPPROTO_IPV6, IPV6_UNICAST_IF, self.interface)
        } else {
            (IPPROTO_IP, IP_UNICAST_IF, self.interface.to_be())
        };
        if self.interface == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        // SAFETY: value is a live four-byte interface index, socket is borrowed.
        if unsafe {
            setsockopt(
                socket.as_raw_socket() as _,
                level,
                option,
                (&raw const value).cast(),
                4,
            )
        } != 0
        {
            return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
        }
        Ok(())
    }

    pub(super) fn bind_addr(self) -> SocketAddr {
        if self.endpoint.is_ipv6() {
            (Ipv6Addr::UNSPECIFIED, 0).into()
        } else {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        }
    }

    pub(super) fn udp(self) -> io::Result<UdpSocket> {
        let socket = UdpSocket::bind(self.bind_addr())?;
        self.pin(&socket)?;
        socket.connect(self.endpoint)?;
        Ok(socket)
    }

    // Only for admission and independent, bounded adapter checks, never on
    // the serving thread. Follow TC on this same address, interface and zone.
    pub(crate) fn exchange(
        self,
        query: &[u8],
        deadline: Instant,
        current: impl Fn() -> bool,
    ) -> io::Result<Vec<u8>> {
        let (wire, kind, _) = super::question(query).ok_or(io::ErrorKind::InvalidInput)?;
        let remaining = || {
            deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or(io::ErrorKind::TimedOut)
        };
        let socket = self.udp()?;
        socket.set_write_timeout(Some(remaining()?))?;
        if !current() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        socket.send(query)?;
        let mut packet = [0; MAX_PACKET];
        loop {
            socket.set_read_timeout(Some(remaining()?))?;
            let n = socket.recv(&mut packet)?;
            if !valid_reply(&packet[..n], query, &wire, kind) {
                continue;
            }
            if packet[2] & 2 == 0 {
                return Ok(packet[..n].to_vec());
            }
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let reply = runtime
                .block_on(async {
                    tokio::time::timeout_at(
                        deadline.into(),
                        physical_tcp::exchange(self, query, &current),
                    )
                    .await
                })
                .map_err(|_| io::ErrorKind::TimedOut)??;
            return if valid_reply(&reply, query, &wire, kind) && reply[2] & 2 == 0 {
                Ok(reply)
            } else {
                Err(io::ErrorKind::InvalidData.into())
            };
        }
    }
}

#[derive(Default, PartialEq, Eq, Hash)]
pub(crate) struct Servers {
    pub(crate) primary: Arc<[Server]>,
    zones: Vec<(Vec<u8>, Arc<[Server]>)>,
    pub(crate) ipv6_enabled: Option<bool>,
}

fn suffix_wire(suffix: &str) -> Option<Vec<u8>> {
    let mut wire = Vec::with_capacity(suffix.len() + 2);
    for label in suffix.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            return None;
        }
        wire.push(label.len() as u8);
        wire.extend(label.bytes().map(|b| b.to_ascii_lowercase()));
    }
    wire.push(0);
    (wire.len() <= 255).then_some(wire)
}

impl Servers {
    pub(crate) fn same_resolvers(&self, other: &Self) -> bool {
        self.primary == other.primary && self.zones == other.zones
    }

    #[cfg(feature = "desktop")]
    pub(crate) fn resolver_key(&self) -> u64 {
        use std::hash::{BuildHasher, RandomState};
        static SALT: std::sync::LazyLock<RandomState> = std::sync::LazyLock::new(RandomState::new);
        if self.primary.is_empty() {
            return 0;
        }
        // Match same_resolvers: an IPv6 checkbox alone is not a DNS change.
        SALT.hash_one((&self.primary, &self.zones)).max(1)
    }

    // The primary list is never extended by another adapter. Even a scoped
    // adapter we cannot use reserves its namespace (empty = fail closed).
    fn add(&mut self, primary: bool, suffix: &str, list: Vec<Server>) {
        if !primary && suffix.is_empty() {
            return;
        }
        let list: Arc<[Server]> = list.into();
        if primary {
            self.primary = list.clone();
        }
        if let Some(wire) = suffix_wire(suffix) {
            if let Some((_, current)) = self.zones.iter_mut().find(|(key, _)| key == &wire) {
                if primary {
                    *current = list;
                } else if !Arc::ptr_eq(current, &self.primary) && *current != list {
                    // Neither adapter owns the default route. Enumeration order
                    // does not authorize a private lookup on one of them.
                    *current = Arc::default();
                }
            } else {
                self.zones.push((wire, list));
            }
        }
    }

    pub(super) fn candidates(&self, wire: &[u8]) -> &[Server] {
        if self.zones.is_empty() {
            return &self.primary;
        }
        // Match whole DNS labels, longest suffix first, including underscore
        // service names which are deliberately not eligible for learning.
        let mut rest = wire;
        while let Some(&len) = rest.first() {
            if len == 0 {
                break;
            }
            if let Some((_, list)) = self.zones.iter().find(|(key, _)| key == rest) {
                return list;
            }
            let Some(next) = rest.get(1 + usize::from(len)..) else {
                return &[];
            };
            rest = next;
        }
        &self.primary
    }

    // RD=0: ask only the configured resolver about the DNS root. No site,
    // account, browsing name, public fallback or recursive lookup is used.
    pub(crate) fn ready(&self, cancelled: impl Fn() -> bool) -> io::Result<Server> {
        let mut query = [0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1];
        let end = Instant::now() + super::UPSTREAM_WAIT;
        for (i, server) in self.primary.iter().enumerate() {
            if cancelled() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            query[..2].copy_from_slice(&crate::tunnel::session::random::<2>()?);
            let now = Instant::now();
            if now >= end {
                break;
            }
            let slice =
                ((end - now) / (self.primary.len() - i) as u32).min(Duration::from_millis(400));
            if let Ok(packet) = server.exchange(&query, now + slice, || !cancelled())
                // A matching authoritative-only reply cannot serve Windows
                // recursive lookups. Require RA and NOERROR, without setting RD.
                && packet[3] & 0x8f == 0x80
                && Instant::now() < end
                && !cancelled()
            {
                return Ok(*server);
            }
        }
        if cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        Err(io::ErrorKind::NetworkUnreachable.into())
    }
}

// Keep Windows' first choice and the order within each transport family.
// The first alternative on this adapter gets a turn even if the preferred
// family fills the entire list. Never borrow a resolver from another scope.
fn mixed(list: &[Server]) -> bool {
    matches!(list, [a, b, ..] if a.endpoint.is_ipv6() != b.endpoint.is_ipv6())
}

fn push(list: &mut Vec<Server>, server: Option<Server>) {
    let Some(server) = server else { return };
    if !mixed(list)
        && list.first().is_some_and(|s| s.endpoint.is_ipv6() != server.endpoint.is_ipv6())
    {
        if list.len() == LIMIT {
            list.pop();
        }
        list.insert(1, server);
    } else if list.len() < LIMIT && !list.contains(&server) {
        list.push(server);
    }
}

// SAFETY: the sockaddr belongs to a live GetAdaptersAddresses buffer.
unsafe fn decode(address: &SOCKET_ADDRESS, v4: u32, v6: u32) -> Option<Server> {
    let len = usize::try_from(address.iSockaddrLength).ok()?;
    if address.lpSockaddr.is_null() || len < size_of::<u16>() {
        return None;
    }
    unsafe {
        match (*address.lpSockaddr).sa_family {
            AF_INET if len >= size_of::<SOCKADDR_IN>() => {
                let addr = &*address.lpSockaddr.cast::<SOCKADDR_IN>();
                Server::new(
                    v4,
                    Ipv4Addr::from(addr.sin_addr.S_un.S_addr.to_ne_bytes()).into(),
                    0,
                )
            }
            AF_INET6 if len >= size_of::<SOCKADDR_IN6>() => {
                let addr = &*address.lpSockaddr.cast::<SOCKADDR_IN6>();
                Server::new(
                    v6,
                    Ipv6Addr::from(addr.sin6_addr.u.Byte).into(),
                    addr.Anonymous.sin6_scope_id,
                )
            }
            _ => None,
        }
    }
}

pub(crate) fn discover(primary4: Option<u32>, primary6: Option<u32>) -> Servers {
    let mut size = 16_384u32;
    for _ in 0..3 {
        if size > 1_048_576 {
            break;
        }
        let mut storage = vec![0u64; (size as usize).div_ceil(8)];
        let mut ptr = storage.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let status =
            unsafe { GetAdaptersAddresses(AF_UNSPEC as u32, 0, std::ptr::null(), ptr, &mut size) };
        if status == ERROR_BUFFER_OVERFLOW {
            continue;
        }
        if status != 0 {
            break;
        }
        let mut servers = Servers::default();
        // SAFETY: all lists and UTF-16 suffixes are in storage until this loop ends.
        while let Some(a) = unsafe { ptr.as_ref() } {
            ptr = a.Next;
            if a.OperStatus != IfOperStatusUp {
                continue;
            }
            let v4 = unsafe { a.Anonymous1.Anonymous.IfIndex };
            let v6 = a.Ipv6IfIndex;
            let primary = primary4.map_or_else(|| primary6 == Some(v6), |index| index == v4);
            if primary {
                use windows_sys::Win32::NetworkManagement::IpHelper::IP_ADAPTER_IPV6_ENABLED;
                servers.ipv6_enabled =
                    Some(unsafe { a.Anonymous2.Flags } & IP_ADAPTER_IPV6_ENABLED != 0);
            }
            let suffix = if a.DnsSuffix.is_null() {
                String::new()
            } else {
                let mut n = 0;
                while n < 255 && unsafe { *a.DnsSuffix.add(n) } != 0 {
                    n += 1;
                }
                String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(a.DnsSuffix, n) })
            };
            if !primary && suffix.is_empty() {
                continue;
            }
            let mut row = MIB_IF_ROW2 {
                InterfaceLuid: a.Luid,
                ..Default::default()
            };
            let mut list = Vec::new();
            if unsafe { GetIfEntry2(&mut row) } == 0
                && row.InterfaceAndOperStatusFlags._bitfield & 1 != 0
            {
                let mut dns = a.FirstDnsServerAddress;
                while let Some(entry) = unsafe { dns.as_ref() } {
                    push(&mut list, unsafe { decode(&entry.Address, v4, v6) });
                    if list.len() == LIMIT && mixed(&list) {
                        break;
                    }
                    dns = entry.Next;
                }
            }
            servers.add(primary, &suffix, list);
        }
        servers.zones.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        return servers;
    }
    Servers::default()
}
