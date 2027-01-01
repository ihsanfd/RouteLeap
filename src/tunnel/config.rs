// SPDX-License-Identifier: AGPL-3.0-only
use super::secrets::{KeyBytes, ProtectedKey, Sensitive};
use std::{
    fs::File,
    io::{self, Read},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
};

pub(super) const MAX_PROFILE: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unapplied {
    Dns,
    AllowedApps,
    DisallowedApps,
    WireSockDirective,
}

pub struct TunnelConfig {
    pub(super) private: ProtectedKey,
    pub(super) peer: KeyBytes,
    pub(super) psk: Option<ProtectedKey>,
    pub(super) endpoint: SocketAddr,
    pub(super) alternatives: Vec<SocketAddr>,
    port_override: bool,
    pub(super) keepalive: Option<u16>,
    addresses: Vec<(IpAddr, u8)>,
    allowed: Vec<(IpAddr, u8)>,
    mtu: u16,
    unapplied: Vec<Unapplied>,
}

impl std::fmt::Debug for TunnelConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunnelConfig")
            .field("ipv4", &self.addresses.iter().any(|(ip, _)| ip.is_ipv4()))
            .field("ipv6", &self.addresses.iter().any(|(ip, _)| ip.is_ipv6()))
            .field("endpoint_port", &self.endpoint.port())
            .field("mtu", &self.mtu())
            .field("keepalive_secs", &self.keepalive_secs())
            .field("has_psk", &self.psk.is_some())
            .field("unapplied", &self.unapplied())
            .finish_non_exhaustive()
    }
}

fn warp_candidate(endpoint: SocketAddr, index: usize) -> Option<SocketAddr> {
    const PORTS: [u16; 4] = [2408, 500, 1701, 4500];
    let compatible = matches!(endpoint.ip(), IpAddr::V4(ip)
        if ip.octets()[0..3] == [162, 159, 192]
            || ip.octets()[0..3] == [162, 159, 193]);
    if !compatible || endpoint.port() != 2408 {
        return None;
    }
    PORTS.get(index).map(|&port| SocketAddr::new(endpoint.ip(), port))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn networks(text: &str, interface: bool) -> io::Result<Vec<(IpAddr, u8)>> {
    text.split(',')
        .map(|item| {
            let item = item.trim();
            let (addr, prefix) = match item.split_once('/') {
                Some((ip, prefix)) => (
                    ip,
                    Some(
                        prefix
                            .parse::<u8>()
                            .map_err(|_| invalid("invalid prefix"))?,
                    ),
                ),
                None if interface => (item, None),
                None => return Err(invalid("AllowedIPs requires CIDR")),
            };
            let ip: IpAddr = addr.parse().map_err(|_| invalid("invalid profile IP"))?;
            let bits = if ip.is_ipv4() { 32 } else { 128 };
            let prefix = prefix.unwrap_or(bits);
            if prefix > bits
                || (interface && (ip.is_unspecified() || ip.is_multicast() || ip.is_loopback()))
            {
                return Err(invalid("invalid profile network"));
            }
            Ok((ip, prefix))
        })
        .collect()
}

fn ipv6_source(addresses: &[(IpAddr, u8)], allowed: &[(IpAddr, u8)], mtu: u16) -> Option<Ipv6Addr> {
    if mtu < 1280 || !allowed.iter().any(|&(ip, prefix)|
        matches!(ip, IpAddr::V6(net) if prefix == 0 && net.is_unspecified()))
    {
        return None;
    }
    addresses.iter().find_map(|&(ip, _)| match ip {
        IpAddr::V6(addr)
            if !addr.is_unspecified()
                && !addr.is_loopback()
                && !addr.is_multicast()
                && !addr.is_unicast_link_local()
                && addr.to_ipv4().is_none() =>
        {
            Some(addr)
        }
        _ => None,
    })
}

fn endpoint(
    text: &str,
    resolve: impl FnOnce(&str) -> io::Result<IpAddr>,
) -> io::Result<SocketAddr> {
    let addr = if let Ok(addr) = text.parse::<SocketAddr>() {
        addr
    } else {
        let (host, port) = text
            .rsplit_once(':')
            .ok_or_else(|| invalid("missing endpoint port"))?;
        if !crate::client_hello::valid_name(host.as_bytes()) {
            return Err(invalid("invalid endpoint hostname"));
        }
        let port = port.parse().map_err(|_| invalid("invalid endpoint port"))?;
        SocketAddr::new(resolve(&host.to_ascii_lowercase())?, port)
    };
    if addr.port() == 0
        || addr.ip().is_unspecified()
        || addr.ip().is_multicast()
        || crate::automatic::known_block_page(addr.ip())
    {
        return Err(invalid("invalid tunnel endpoint"));
    }
    Ok(addr)
}

impl TunnelConfig {
    /// Read once into a bounded buffer. Never write a second plaintext profile.
    pub fn load(path: &Path, resolve: impl FnOnce(&str) -> io::Result<IpAddr>) -> io::Result<Self> {
        let mut bytes = Sensitive(Vec::with_capacity(MAX_PROFILE + 1));
        File::open(path)?
            .take((MAX_PROFILE + 1) as u64)
            .read_to_end(&mut bytes.0)?;
        let text =
            std::str::from_utf8(&bytes.0).map_err(|_| invalid("invalid profile encoding"))?;
        Self::parse(text, resolve)
    }

    /// The caller owns the plaintext and supplies the trusted endpoint resolver.
    /// No system resolver, adapter change or profile command is invoked here.
    pub fn parse(text: &str, resolve: impl FnOnce(&str) -> io::Result<IpAddr>) -> io::Result<Self> {
        if text.len() > MAX_PROFILE {
            return Err(invalid("profile too large"));
        }
        let mut section = "";
        let (mut private, mut peer, mut psk) = (None, None, None);
        let (mut addresses, mut allowed, mut host, mut mtu, mut keepalive) =
            (None, None, None, None, None);
        let mut unapplied = Vec::new();
        for (n, raw) in text.trim_start_matches('\u{feff}').lines().enumerate() {
            let line = raw.trim();
            if line.starts_with("#@ws:") {
                unapplied.push(Unapplied::WireSockDirective);
                continue;
            }
            let line = line.split(['#', ';']).next().unwrap().trim();
            if line.is_empty() {
                continue;
            }
            if (section.is_empty() && line == "[Interface]")
                || (section == "[Interface]" && line == "[Peer]")
            {
                section = line;
                continue;
            }
            let bad_field = || {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "unsupported, duplicate or misplaced profile field at line {}",
                        n + 1
                    ),
                )
            };
            let (key, value) = line.split_once('=').ok_or_else(bad_field)?;
            let value = value.trim();
            if value.is_empty() {
                return Err(bad_field());
            }
            match (section, key.trim()) {
                ("[Interface]", "PrivateKey") if private.is_none() => {
                    private = Some(ProtectedKey::import(value)?)
                }
                ("[Interface]", "Address") if addresses.is_none() => {
                    addresses = Some(networks(value, true)?)
                }
                ("[Interface]", "DNS") => unapplied.push(Unapplied::Dns),
                ("[Interface]", "MTU") if mtu.is_none() => {
                    mtu = Some(
                        value
                            .parse::<u16>()
                            .ok()
                            .filter(|v| (1280..=1420).contains(v))
                            .ok_or_else(|| invalid("MTU outside 1280..1420"))?,
                    );
                }
                ("[Peer]", "PublicKey") if peer.is_none() => peer = Some(KeyBytes::decode(value)?),
                ("[Peer]", "PresharedKey") if psk.is_none() => {
                    psk = Some(ProtectedKey::import(value)?)
                }
                ("[Peer]", "Endpoint") if host.is_none() => host = Some(value),
                ("[Peer]", "AllowedIPs") if allowed.is_none() => {
                    allowed = Some(networks(value, false)?)
                }
                ("[Peer]", "PersistentKeepalive") if keepalive.is_none() => {
                    keepalive = Some(if value.eq_ignore_ascii_case("off") {
                        0
                    } else {
                        value
                            .parse::<u16>()
                            .map_err(|_| invalid("invalid keepalive"))?
                    });
                }
                ("[Peer]", "AllowedApps") => unapplied.push(Unapplied::AllowedApps),
                ("[Peer]", "DisallowedApps") => unapplied.push(Unapplied::DisallowedApps),
                _ => return Err(bad_field()),
            }
        }
        Ok(Self {
            private: private.ok_or_else(|| invalid("missing PrivateKey"))?,
            peer: peer.ok_or_else(|| invalid("missing PublicKey"))?,
            psk,
            addresses: addresses.ok_or_else(|| invalid("missing Address"))?,
            allowed: allowed.ok_or_else(|| invalid("missing AllowedIPs"))?,
            mtu: mtu.unwrap_or(1280),
            keepalive: keepalive.filter(|n| *n != 0),
            unapplied,
            endpoint: endpoint(host.ok_or_else(|| invalid("missing Endpoint"))?, resolve)?,
            alternatives: Vec::new(),
            port_override: false,
        })
    }

    pub fn unapplied(&self) -> &[Unapplied] {
        &self.unapplied
    }
    pub fn mtu(&self) -> u16 {
        self.mtu
    }
    /// Profile capability only. A usable source and default peer route do not prove delivery.
    pub fn tunnel_v6(&self) -> Option<Ipv6Addr> {
        ipv6_source(&self.addresses, &self.allowed, self.mtu)
    }
    pub fn endpoint(&self) -> SocketAddr {
        self.endpoint
    }

    // Only the published WARP IPv4 endpoint ranges are eligible. A hostname
    // or UDP port alone does not establish that an arbitrary peer is WARP.
    pub(crate) fn warp_port(&mut self, index: usize) -> bool {
        let Some(candidate) = warp_candidate(self.endpoint, index) else {
            return false;
        };
        if index != 0 {
            self.endpoint = candidate;
            self.port_override = true;
            self.alternatives.clear();
        }
        true
    }
    pub fn keepalive_secs(&self) -> Option<u16> {
        self.keepalive
    }

    #[cfg(any(not(test), feature = "dev-live"))]
    pub(super) fn supported_peer(&self) -> bool {
        self.endpoint.is_ipv4()
            && (matches!(self.endpoint.port(), 2408 | 51820)
                || (self.port_override && matches!(self.endpoint.port(), 500 | 1701 | 4500)
                    && matches!(self.endpoint.ip(), IpAddr::V4(ip)
                        if ip.octets()[0..3] == [162, 159, 192]
                            || ip.octets()[0..3] == [162, 159, 193])))
    }

    pub(super) fn probe_source(&self, target: Ipv4Addr) -> io::Result<Ipv4Addr> {
        if !self.allowed.iter().any(|&(ip, prefix)| {
            matches!(ip, IpAddr::V4(net)
            if (net.to_bits() ^ target.to_bits()).leading_zeros() >= u32::from(prefix))
        }) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        self.addresses
            .iter()
            .find_map(|&(ip, _)| match ip {
                IpAddr::V4(addr) => Some(addr),
                _ => None,
            })
            .ok_or(io::ErrorKind::AddrNotAvailable.into())
    }
}
