// SPDX-License-Identifier: AGPL-3.0-only
//! Restricted worker entry point; no UI or general command dispatcher.
#[cfg(windows)]
fn main() -> std::io::Result<()> {
    routeleap::automatic::packet_entry()
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    std::process::ExitCode::FAILURE
}
