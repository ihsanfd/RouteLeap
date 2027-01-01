// SPDX-License-Identifier: AGPL-3.0-only
//! Both processes apply the same deadlines from the original panel timestamps.
use std::sync::atomic::{AtomicU64, Ordering};

// Lease expiry starts shutdown. Reserve the last five seconds of the
// 120-second budget for job termination and kernel filter destruction.
const MAX_RUN: u64 = 115_000;
#[cfg(windows)]
pub(super) const ENDURANCE_MS: u64 = 600_000;
pub(super) const LEASE: u64 = 4_000;
#[cfg(all(windows, feature = "dev-live"))]
pub(super) const RELEASE_LIMIT: std::time::Duration = std::time::Duration::from_secs(32);
const MAX_DELAY: u64 = 1_000;

pub(super) struct Lease {
    cutoff: u64,
    last: u64,
    pub(super) expires: u64,
}

impl Lease {
    pub(super) fn start(sent: u64, now: u64) -> Option<Self> {
        if now.checked_sub(sent)? >= MAX_DELAY {
            return None;
        }
        Some(Self {
            cutoff: sent.checked_add(MAX_RUN)?,
            last: sent,
            expires: sent.checked_add(LEASE)?,
        })
    }

    #[cfg(windows)]
    pub(super) fn cutoff(&self) -> u64 {
        self.cutoff
    }

    #[cfg(windows)]
    pub(super) fn for_mode(
        sent: u64,
        now: u64,
        cutoff: u64,
        selective: bool,
        automatic: bool,
    ) -> Option<Self> {
        let mut lease = Self::start(sent, now)?;
        // The installed app has no session timeout. Its heartbeat, channel
        // ownership and independent guardian expiry remain mandatory.
        if cfg!(feature = "desktop") && selective && automatic && cutoff == u64::MAX {
            lease.cutoff = cutoff;
        } else if selective && cfg!(feature = "dev-live") {
            lease.cutoff = sent.checked_add(ENDURANCE_MS)?;
        }
        if cutoff <= now || cutoff > lease.cutoff {
            return None;
        }
        lease.cutoff = cutoff;
        lease.expires = lease.expires.min(cutoff);
        Some(lease)
    }

    // ARM is not a pulse. It may share a GetTickCount64 tick with the most
    // recent renewal but must never predate it.
    #[cfg(all(windows, feature = "dev-live"))]
    pub(super) fn current(&self, sent: u64) -> bool {
        sent >= self.last && sent < self.expires
    }

    // A stale, reordered or malformed pulse permanently ends this session.
    pub(super) fn pulse(&mut self, sent: u64, now: u64) -> Option<u64> {
        if sent <= self.last
            || now >= self.expires
            || now.checked_sub(sent).is_none_or(|age| age >= MAX_DELAY)
        {
            self.expires = 0;
            return None;
        }
        self.last = sent;
        self.expires = sent.saturating_add(LEASE).min(self.cutoff);
        Some(self.expires)
    }
}

// The command loop and guardian acknowledge independently. Only the command
// loop can extend `control`, and it must not race past a terminal revocation.
pub(super) struct Deadlines {
    control: AtomicU64,
    guardian: AtomicU64,
}

impl Deadlines {
    pub(super) const fn new() -> Self {
        Self {
            control: AtomicU64::new(0),
            guardian: AtomicU64::new(0),
        }
    }

    pub(super) fn advance(&self, old: u64, end: u64) -> bool {
        self.control
            .compare_exchange(old, end, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    pub(super) fn acknowledge(&self, end: u64) {
        self.guardian.store(end, Ordering::Release);
    }

    pub(super) fn revoke(&self) {
        self.control.store(0, Ordering::Release);
    }

    pub(super) fn expires(&self) -> u64 {
        self.control
            .load(Ordering::Acquire)
            .min(self.guardian.load(Ordering::Acquire))
    }
}

// Specified NL_NETWORK_CONNECTIVITY_LEVEL_HINT values. An isolated test
// network must report local access; do not mistake this for Internet access.
pub(super) fn lab_connectivity(level: i32) -> bool {
    level == 2
}

#[cfg(windows)]
// ConstrainedInternetAccess can indicate a captive portal; it is not usable
// Internet. Unknown, local-only and no-access hints fail closed too.
pub(super) fn connectivity(live: bool, level: i32) -> bool {
    if live {
        cfg!(feature = "dev-live")
            && level == windows_sys::Win32::Networking::WinSock::NetworkConnectivityLevelHintInternetAccess
    } else {
        lab_connectivity(level)
    }
}
