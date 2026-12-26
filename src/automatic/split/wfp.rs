// SPDX-License-Identifier: AGPL-3.0-only
//! Read-only local WFP snapshots. No subscriptions, explicit locks or writes.
use super::{Filter, Result, Snapshot};
use std::ptr::{null, null_mut};
use windows_sys::{
    Win32::{
        Foundation::{FWP_E_FILTER_NOT_FOUND, HANDLE},
        NetworkManagement::{IpHelper::GetNetworkConnectivityHint, WindowsFilteringPlatform::*},
        Networking::WinSock::{
            NL_NETWORK_CONNECTIVITY_HINT, NetworkConnectivityLevelHintLocalAccess,
            NetworkConnectivityLevelHintNone,
        },
        System::Rpc::RPC_C_AUTHN_WINNT,
    },
    core::GUID,
};

// WinDivert v2.2.2 sys/windivert.c:512-523, 576-640, 1773-1783.
// The filters do NOT set providerKey. Never dereference or log rawContext.
const NETWORK: [(u128, GUID); 4] = [
    (
        0x82a99281_0389_4de2_ae2d_a45159162606,
        FWPM_LAYER_INBOUND_IPPACKET_V4,
    ),
    (
        0xb0bb07c6_3b3b_41fe_838b_d837ddb87541,
        FWPM_LAYER_OUTBOUND_IPPACKET_V4,
    ),
    (
        0xd7674846_3ab5_4e93_82d0_2fcc03a2887a,
        FWPM_LAYER_INBOUND_IPPACKET_V6,
    ),
    (
        0x6672f761_a0f2_4578_9250_09030d4e8c46,
        FWPM_LAYER_OUTBOUND_IPPACKET_V6,
    ),
];

fn guid(g: GUID) -> u128 {
    (u128::from(g.data1) << 96)
        | (u128::from(g.data2) << 80)
        | (u128::from(g.data3) << 64)
        | u128::from(u64::from_be_bytes(g.data4))
}

fn offline(starting: bool) -> Result<()> {
    let mut hint = NL_NETWORK_CONNECTIVITY_HINT::default();
    if unsafe { GetNetworkConnectivityHint(&mut hint) } == 0
        && (hint.ConnectivityLevel == NetworkConnectivityLevelHintLocalAccess
            || (!starting && hint.ConnectivityLevel == NetworkConnectivityLevelHintNone))
    {
        Ok(())
    } else {
        Err("offline lab connectivity required")
    }
}

pub(crate) struct Engine(HANDLE, bool);

impl Drop for Engine {
    fn drop(&mut self) {
        unsafe {
            FwpmEngineClose0(self.0);
        }
    }
}

struct Allocation<T>(*mut T);
impl<T> Drop for Allocation<T> {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                FwpmFreeMemory0(&mut self.0.cast());
            }
        }
    }
}

impl Engine {
    pub(crate) fn open() -> Result<Self> {
        offline(true)?;
        Self::connect(false)
    }

    #[cfg(feature = "dev-live")]
    pub(crate) fn open_live() -> Result<Self> {
        use windows_sys::Win32::Networking::WinSock::NetworkConnectivityLevelHintInternetAccess;
        let mut hint = NL_NETWORK_CONNECTIVITY_HINT::default();
        if unsafe { GetNetworkConnectivityHint(&mut hint) } != 0
            || hint.ConnectivityLevel != NetworkConnectivityLevelHintInternetAccess
        {
            return Err("Internet connectivity required");
        }
        Self::connect(true)
    }

    fn connect(live: bool) -> Result<Self> {
        let mut engine = null_mut();
        if unsafe { FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), null(), &mut engine) } != 0
            || engine.is_null()
        {
            return Err("local WFP engine unavailable");
        }
        Ok(Self(engine, live))
    }

    pub(crate) fn snapshot(&self) -> Result<Snapshot> {
        // Live cleanup must remain observable after loss of connectivity.
        if !self.1 {
            offline(false)?;
        }
        let mut handle = null_mut();
        if unsafe { FwpmFilterCreateEnumHandle0(self.0, null(), &mut handle) } != 0
            || handle.is_null()
        {
            return Err("cannot start fresh WFP enumeration");
        }
        let snapshot = self.pages(handle);
        if unsafe { FwpmFilterDestroyEnumHandle0(self.0, handle) } != 0 {
            return Err("cannot finish WFP enumeration");
        }
        snapshot
    }

    fn pages(&self, handle: HANDLE) -> Result<Snapshot> {
        const PAGE: u32 = 256;
        let mut snapshot = Snapshot::default();
        let mut other_visible = false;
        for _ in 0..256 {
            let mut entries = Allocation(null_mut());
            let mut count = 0;
            if unsafe { FwpmFilterEnum0(self.0, handle, PAGE, &mut entries.0, &mut count) } != 0
                || count > PAGE
                || (count != 0 && entries.0.is_null())
            {
                return Err("incomplete WFP enumeration");
            }
            for i in 0..count {
                // WFP owns both the array and rows until the page is freed.
                let row =
                    unsafe { (*entries.0.add(i as usize)).as_ref() }.ok_or("missing WFP row")?;
                let sublayer = guid(row.subLayerKey);
                let Some(direction) = NETWORK.iter().position(|(key, _)| *key == sublayer) else {
                    other_visible = true;
                    continue;
                };
                if guid(row.layerKey) != guid(NETWORK[direction].1)
                    || row.action.r#type != FWP_ACTION_CALLOUT_UNKNOWN
                    || row.weight.r#type != FWP_UINT64
                    || row.numFilterConditions != 0
                    || row.flags
                        & (FWPM_FILTER_FLAG_DISABLED
                            | FWPM_FILTER_FLAG_PERSISTENT
                            | FWPM_FILTER_FLAG_BOOTTIME)
                        != 0
                {
                    return Err("unexpected WinDivert sublayer occupant");
                }
                let weight =
                    unsafe { row.weight.Anonymous.uint64.as_ref() }.ok_or("missing WFP weight")?;
                snapshot.add(Filter {
                    id: row.filterId,
                    key: guid(row.filterKey),
                    weight: *weight,
                    direction,
                })?;
            }
            if count < PAGE {
                return other_visible
                    .then_some(snapshot)
                    .ok_or("no independent WFP visibility");
            }
        }
        Err("WFP inventory exceeds lab limit")
    }

    pub(crate) fn confirm_present(&self, snapshot: &Snapshot) -> Result<()> {
        for filter in &snapshot.filters {
            let mut row = Allocation(null_mut());
            let key = GUID::from_u128(filter.key);
            if unsafe { FwpmFilterGetByKey0(self.0, &key, &mut row.0) } != 0
                || unsafe { row.0.as_ref() }.is_none_or(|f| f.filterId != filter.id)
            {
                return Err("precondition changed before timing");
            }
        }
        Ok(())
    }

    // Enumeration can silently omit inaccessible filters. Require explicit
    // NOT_FOUND by exact key for every disappearance, not just an empty page.
    pub(crate) fn confirm_missing(&self, previous: &Snapshot, current: &Snapshot) -> Result<()> {
        for filter in &previous.filters {
            if !current.filters.contains(filter) {
                let mut row = Allocation(null_mut());
                let key = GUID::from_u128(filter.key);
                if unsafe { FwpmFilterGetByKey0(self.0, &key, &mut row.0) }
                    != FWP_E_FILTER_NOT_FOUND as u32
                {
                    return Err("filter still exists or visibility lost");
                }
            }
        }
        Ok(())
    }
}
