// SPDX-License-Identifier: AGPL-3.0-only
//! A ticket opens a short-lived packet lane, never a global diversion rule.
use super::packet::{Engine, Tuple};
#[cfg(windows)]
use std::ffi::CString;
use std::net::{IpAddr, SocketAddr};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Target {
    interface: u64,
    remote: SocketAddr,
    local: SocketAddr,
    tcp: bool,
}

fn ip(family: u16, bytes: [u8; 16]) -> IpAddr {
    if family == 4 {
        IpAddr::from([bytes[0], bytes[1], bytes[2], bytes[3]])
    } else {
        IpAddr::from(bytes)
    }
}

fn windows(engine: &Engine, now: u64) -> impl Iterator<Item = (Target, u64)> + '_ {
    let policy = &engine.policy;
    engine
        .lanes(now)
        .map(|(tuple, interface, end)| {
            (
                Target {
                    interface,
                    local: tuple.local,
                    remote: tuple.remote,
                    tcp: true,
                },
                end,
            )
        })
        .chain(policy.quic.rejected(now).map(|(p, end)| {
            (
                Target {
                    interface: p.interface,
                    remote: SocketAddr::new(ip(p.family, p.remote), 443),
                    local: SocketAddr::new(ip(p.family, p.local), p.local_port),
                    tcp: false,
                },
                end,
            )
        }))
        .chain(engine.voice.armed(now).map(|(tuple, interface, end)| {
            (
                Target {
                    interface,
                    local: tuple.local,
                    tcp: false,
                    remote: tuple.remote,
                },
                end,
            )
        }))
        .filter(move |_| policy.active(now))
}

pub(super) fn targets(engine: &Engine, now: u64) -> impl Iterator<Item = Target> + '_ {
    windows(engine, now).map(|(t, _)| t)
}

#[cfg(windows)]
mod filters {
    use super::CString;
    // Match only the beginning of a handshake. The packet adapter independently
    // validates the entire message, identity, opening sequence and time window.
    pub(super) const HELLO: &str = "tcp and !tcp.Syn and !tcp.Rst and !tcp.Fin and tcp.Payload[0] == 22 and tcp.Payload[1] == 3 and tcp.Payload[5] == 1 and tcp.PayloadLength <= 16389";
    pub(super) const INITIAL: &str = "udp.DstPort == 443 and udp.PayloadLength >= 1200 and udp.PayloadLength <= 1472 and udp.Payload[0] >= 192 and (udp.Payload32[1b] == 1 or udp.Payload32[1b] == 0x6b3343cf)";
    pub(super) const DISCOVERY: &str =
        "udp.DstPort >= 1024 and udp.PayloadLength == 74 and udp.Payload32[0] == 0x00010046";
    const RESPONSE: &str =
        "udp.SrcPort >= 1024 and udp.PayloadLength == 74 and udp.Payload32[0] == 0x00020046";
    const BASE: &str = "!loopback and !impostor and !fragment";
    const DNS: &str = "udp and remotePort == 53 and udp.PayloadLength >= 17 and udp.PayloadLength <= 1232 and udp.Payload16[4b] == 1";
    pub(super) fn exclude() -> &'static str {
        static EXCLUDE: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
            let [primary, secondary] = crate::automatic::DOH_V4;
            format!("{BASE} and remoteAddr != {primary} and remoteAddr != {secondary}")
        });
        &EXCLUDE
    }

    pub(in crate::automatic) fn observe(tcp_only: bool) -> CString {
        let tcp = format!(
            "tcp and remotePort == 443 and (tcp.Syn or tcp.Rst or tcp.Fin \
            or (outbound and ({HELLO})) \
            or (inbound and tcp.Payload[0] >= 20 and tcp.Payload[0] <= 22 and tcp.Payload[1] == 3))"
        );
        if tcp_only {
            return CString::new(format!("{} and ({tcp})", exclude())).unwrap();
        }
        // A resolver IP may serve plain DNS too. Only the passive observer
        // admits that traffic; active lanes retain the full exclusion.
        CString::new(format!(
            "({BASE} and {DNS}) or ({} and (({tcp}) \
        or (outbound and (({INITIAL}) or ({DISCOVERY}))) \
        or (inbound and (udp.SrcPort == 443 or ({RESPONSE}) or (icmp.Type == 3 and icmp.Code == 3) \
        or (icmpv6.Type == 1 and icmpv6.Code == 4)))))",
            exclude()
        ))
        .unwrap()
    }
}
#[cfg(windows)]
pub(super) use filters::observe;
impl Target {
    // Multiple processes can share a remote endpoint. A slow lookup may
    // not extend the earliest grant while a later one is still current.
    pub(super) fn deadline(self, engine: &Engine, now: u64) -> Option<u64> {
        windows(engine, now)
            .filter_map(|(t, end)| (self == t).then_some(end))
            .min()
    }

    pub(super) fn discovery(self) -> bool {
        !self.tcp && self.remote.port() >= 1024
    }

    pub(super) fn accepts(self, interface: u64, tuple: Tuple) -> bool {
        self.interface == interface
            && self.remote == tuple.remote
            && self.local == tuple.local
            && tuple.protocol == if self.tcp { 6 } else { 17 }
    }

    #[cfg(windows)]
    pub(super) fn filter(self) -> CString {
        use filters::{DISCOVERY, HELLO, INITIAL};
        let exclude = filters::exclude();
        let remote = self.remote.ip();
        let port = self.remote.port();
        let interface = self.interface;
        let candidate = if self.tcp {
            HELLO
        } else if self.discovery() {
            DISCOVERY
        } else {
            INITIAL
        };
        CString::new(format!("{exclude} and outbound and ifIdx == {interface} and remoteAddr == {remote} and remotePort == {port} and localAddr == {} and localPort == {} and {candidate}", self.local.ip(), self.local.port())).unwrap()
    }
}
