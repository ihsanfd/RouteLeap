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
    interface: u32,
    gateway: [u8; 16],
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
        interface: selected.InterfaceIndex,
        gateway,
    })
}

#[cfg(feature = "desktop")]
impl Routes {
    pub(crate) fn available(self, v6: bool) -> bool {
        if v6 { self.v6.is_some() } else { self.v4.is_some() }
    }

    pub(crate) fn primary_interface(self) -> Option<u32> {
        self.v4.map(|r| r.interface)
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
        if !dirty
            && self
                .missing_since
                .is_none_or(|since| now.saturating_sub(since) < 1_000)
        {
            return false;
        }
        assess(self.baseline, snapshot(), &mut self.missing_since, now)
    }
}

// Pure policy: synthetic route snapshots and timestamps can be checked offline.
fn assess(baseline: Routes, current: Routes, missing_since: &mut Option<u64>, now: u64) -> bool {
    if current == baseline {
        *missing_since = None;
        return false;
    }
    // A complete replacement is actionable immediately. A disappearing
    // route can be a brief DHCP renewal; recheck after one second.
    if (current.v4.is_some() && current.v4 != baseline.v4)
        || (current.v6.is_some() && current.v6 != baseline.v6)
    {
        return true;
    }
    let since = *missing_since.get_or_insert(now);
    now.saturating_sub(since) >= 1_000
}
