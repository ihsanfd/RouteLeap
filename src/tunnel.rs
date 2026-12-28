// SPDX-License-Identifier: AGPL-3.0-only
//! Single-peer user-mode WireGuard probe. No packet driver or system routing.
mod config;
#[cfg(any(not(test), feature = "dev-live"))]
pub mod profiles;
#[cfg(all(windows, feature = "desktop"))]
pub mod events;
#[cfg(all(windows, feature = "desktop"))]
pub mod enroll;
#[cfg(all(windows, feature = "dev-live"))]
pub(crate) mod dns;
#[cfg(all(windows, feature = "dev-live"))]
pub mod filters;
#[cfg(all(windows, feature = "dev-live"))]
#[path = "routing.rs"]
pub mod routing;

#[cfg(all(windows, feature = "dev-live"))]
pub fn doh_ipv4(packet: &[u8], query: &[u8]) -> Option<(Vec<std::net::IpAddr>, u32)> {
    let qname = query.get(12..query.len().checked_sub(4)?)?;
    let (code, records) = dns::parse_upstream(packet, query, qname, 1)?;
    let ttl = records.iter().map(|&(_, ttl)| ttl).min()?;
    (code == 0).then(|| (records.into_iter().map(|(ip, _)| ip.into()).collect(), ttl))
}
mod secrets;
mod session;

#[cfg(all(windows, feature = "dev-live"))]
pub(crate) use session::bridge;

pub use config::TunnelConfig;
#[cfg(not(test))]
pub use config::Unapplied;
pub use session::{ProbeResult, Session};
