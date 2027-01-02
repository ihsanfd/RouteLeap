// SPDX-License-Identifier: AGPL-3.0-only
//! Windows engine shared by the desktop controller and the packet worker.
#![cfg(windows)]

pub mod automatic;
pub mod client_hello;
pub mod paths;
#[cfg(feature = "desktop")]
pub mod support;
mod policy;
pub mod tunnel;
#[cfg(feature = "dev-live")]
pub use tunnel::routing;
#[cfg(feature = "dev-live")]
pub mod doctor;
