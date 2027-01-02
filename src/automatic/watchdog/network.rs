// SPDX-License-Identifier: AGPL-3.0-only
//! Track effective routes without treating every DHCP or DNS notification as a
//! network change. The notification callbacks own no borrowed state.
use std::{
    io,
    ptr::{null, null_mut},
    sync::atomic::{AtomicBool, Ordering},
};
use windows_sys::Win32::{
    NetworkManagement::IpHelper::{
        GetBestRoute2, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, NotifyIpInterfaceChange,
        NotifyRouteChange2,
    },
    Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_INET},
};

static DIRTY: AtomicBool = AtomicBool::new(false);

unsafe extern "system" fn route(_: *const std::ffi::c_void, _: *const MIB_IPFORWARD_ROW2, _: i32) {
    DIRTY.store(true, Ordering::Release);
}

unsafe extern "system" fn interface(
    _: *const std::ffi::c_void,
    _: *const MIB_IPINTERFACE_ROW,
    _: i32,
) {
    DIRTY.store(true, Ordering::Release);
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Route {
    adapter: u64,
    interface: u32,
    gateway: [u8; 16],
}

impl Route {
    fn same_adapter(self, other: Self) -> bool {
        // IPv4 and IPv6 can have different indices on one Windows adapter.
        // An index alone is not proof if Windows has since reused it.
        self.adapter == other.adapter && (self.adapter != 0 || self.interface == other.interface)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Routes {
    v4: Option<Route>,
    v6: Option<Route>,
}

// These are route lookup destinations only; no packets or DNS queries are sent.
fn lookup(v6: bool) -> Option<Route> {
    let mut destination = SOCKADDR_INET::default();
    unsafe {
        if v6 {
            destination.Ipv6.sin6_family = AF_INET6;
            let bytes = [
                0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11,
            ];
            std::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                std::ptr::addr_of_mut!(destination.Ipv6.sin6_addr).cast::<u8>(),
                16,
            );
        } else {
            destination.Ipv4.sin_family = AF_INET;
            destination.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes([1, 1, 1, 1]);
        }
    }
    let mut selected = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    if unsafe {
        GetBestRoute2(
            null(),
            0,
            null(),
            &destination,
            0,
            &mut selected,
            &mut source,
        )
    } != 0
    {
        return None;
    }
    let mut gateway = [0; 16];
    unsafe {
        if v6 {
            std::ptr::copy_nonoverlapping(
                std::ptr::addr_of!(selected.NextHop.Ipv6.sin6_addr).cast::<u8>(),
                gateway.as_mut_ptr(),
                16,
            );
        } else {
            gateway[..4].copy_from_slice(&selected.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
        }
    }
    Some(Route {
        adapter: unsafe { selected.InterfaceLuid.Value },
        interface: selected.InterfaceIndex,
        gateway,
    })
}

// Optional family changes need not restart the outer socket, but evidence
// collected on the previous path cannot decide the fate of the new one.
#[cfg(feature = "desktop")]
#[derive(Debug, PartialEq, Eq)]
pub(in crate::automatic) enum Evidence<T> {
    Restart,
    Reset,
    Current(T),
}

impl Routes {
    #[cfg(feature = "desktop")]
    pub(in crate::automatic) fn evidence<T>(
        self,
        current: Self,
        adapter_changed: bool,
        read: impl FnOnce() -> T,
    ) -> Evidence<T> {
        if self.requires_restart(current) {
            Evidence::Restart
        } else if self != current || adapter_changed {
            Evidence::Reset
        } else {
            Evidence::Current(read())
        }
    }

    #[cfg(feature = "desktop")]
    pub(crate) fn available(self, v6: bool) -> bool {
        self.interface(v6).is_some()
    }

    #[cfg(feature = "dev-live")]
    pub(crate) fn interface(self, v6: bool) -> Option<u32> {
        (if v6 { self.v6 } else { self.v4 }).map(|route| route.interface)
    }

    /// Process-local identity for reconnect backoff. Zero means no primary DNS.
    #[cfg(feature = "desktop")]
    pub fn resolver_key(self) -> u64 {
        crate::tunnel::dns::physical::discover(self.interface(false), self.interface(true))
            .resolver_key()
    }

    // The authenticated outer socket is IPv4. A new or withdrawn optional
    // IPv6 default on that link is not a change of its owner. Adapter DNS
    // and the two-family comparison have stricter, independent snapshots.
    fn v6_requires_restart(self, current: Option<Route>) -> bool {
        match (self.v6, current) {
            (Some(a), Some(b)) => a != b,
            (Some(v6), None) | (None, Some(v6)) => self.v4.is_none_or(|v4| !v4.same_adapter(v6)),
            (None, None) => false,
        }
    }

    pub fn requires_restart(self, current: Self) -> bool {
        self.v4 != current.v4 || self.v6_requires_restart(current.v6)
    }
}

#[cfg(feature = "desktop")]
pub(crate) fn internet_hint() -> Option<bool> {
    use windows_sys::Win32::{
        NetworkManagement::IpHelper::GetNetworkConnectivityHint,
        Networking::WinSock::{NL_NETWORK_CONNECTIVITY_HINT, NetworkConnectivityLevelHintInternetAccess},
    };
    let mut hint = NL_NETWORK_CONNECTIVITY_HINT::default();
    if unsafe { GetNetworkConnectivityHint(&mut hint) } != 0 || hint.ConnectivityLevel == 0 {
        return None;
    }
    Some(hint.ConnectivityLevel == NetworkConnectivityLevelHintInternetAccess)
}

pub fn snapshot() -> Routes {
    Routes {
        v4: lookup(false),
        v6: lookup(true),
    }
}

pub(in crate::automatic) struct Watch {
    baseline: Routes,
    missing_since: Option<u64>,
}

impl Watch {
    pub(in crate::automatic) fn start() -> io::Result<Self> {
        // Do not clear notifications after subscribing: a route can change
        // between subscription and the initial snapshot.
        DIRTY.store(false, Ordering::Release);
        unsafe {
            // The handles and callbacks remain valid until this guardian exits.
            let mut handle = null_mut();
            let status = NotifyRouteChange2(0, Some(route), null(), 0, &mut handle);
            if status != 0 {
                return Err(io::Error::from_raw_os_error(status as i32));
            }
            let status = NotifyIpInterfaceChange(0, Some(interface), null(), 0, &mut handle);
            if status != 0 {
                return Err(io::Error::from_raw_os_error(status as i32));
            }
        }
        let baseline = snapshot();
        if baseline.v4.is_none() && baseline.v6.is_none() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        Ok(Self {
            baseline,
            missing_since: None,
        })
    }

    pub(super) fn pending(&self) -> bool {
        self.missing_since.is_some()
    }

    pub(in crate::automatic) fn changed(&mut self, now: u64) -> bool {
        // This also runs on the packet loop. Don't take an exclusive cache
        // line for every packet while the route is stable.
        let dirty = DIRTY.load(Ordering::Acquire) && DIRTY.swap(false, Ordering::AcqRel);
        self.observe(now, dirty, snapshot)
    }

    fn observe(&mut self, now: u64, dirty: bool, read: impl FnOnce() -> Routes) -> bool {
        if !dirty
            && self
                .missing_since
                .is_none_or(|since| now.saturating_sub(since) < 1_000)
        {
            return false;
        }
        let current = read();
        let restart = assess(self.baseline, current, &mut self.missing_since, now);
        if !restart && !self.pending() {
            self.baseline = current;
        }
        restart
    }
}

// Pure policy: synthetic route snapshots and timestamps can be checked offline.
fn assess(baseline: Routes, current: Routes, missing_since: &mut Option<u64>, now: u64) -> bool {
    if !baseline.requires_restart(current) {
        *missing_since = None;
        return false;
    }
    // A complete replacement is actionable immediately. A disappearing
    // route can be a brief DHCP renewal; recheck after one second.
    if (current.v4.is_some() && current.v4 != baseline.v4)
        || (current.v6.is_some() && baseline.v6_requires_restart(current.v6))
    {
        return true;
    }
    let since = *missing_since.get_or_insert(now);
    now.saturating_sub(since) >= 1_000
}
