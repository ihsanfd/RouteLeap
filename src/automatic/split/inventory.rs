// SPDX-License-Identifier: AGPL-3.0-only
//! Read-only WFP inventory shared by the worker and the cleanup verifier.
#[cfg(windows)]
#[path = "wfp.rs"]
pub(crate) mod wfp;

pub(crate) type Result<T, E = &'static str> = std::result::Result<T, E>;

// WinDivert 2.2.2 adds 30000 to the signed priority and appends a 16-bit
// handle counter. One passive handle covers all four network directions.
pub(crate) const PASSIVE: u64 = 29_900;
pub(crate) const ACTIVE: u64 = 30_100;
// Automatic bridge observer sees original traffic before the +100 injector.
// Keep the normal lab and split-test observer strictly at -100.
#[cfg(feature = "dev-live")]
pub(crate) const BRIDGE_OBSERVER: u64 = 30_200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Filter {
    pub(crate) id: u64,
    pub(crate) key: u128,
    pub(crate) weight: u64,
    pub(crate) direction: usize, // inbound v4, outbound v4, inbound v6, outbound v6
}

#[derive(Default)]
pub(crate) struct Snapshot {
    pub(crate) filters: Vec<Filter>,
}

impl Snapshot {
    pub(crate) fn add(&mut self, filter: Filter) -> Result<()> {
        if filter.id == 0
            || filter.key == 0
            || self.filters.len() >= 4 + 2 * 8
            || self.filters.iter().any(|f| {
                f.id == filter.id
                    || f.key == filter.key
                    || (f.direction == filter.direction && f.weight == filter.weight)
            })
        {
            return Err("ambiguous filter identity");
        }
        match filter.weight >> 16 {
            PASSIVE if filter.direction < 4 => {
                if self
                    .filters
                    .iter()
                    .any(|f| f.weight >> 16 == PASSIVE && f.weight != filter.weight)
                {
                    return Err("multiple passive handles");
                }
            }
            #[cfg(feature = "dev-live")]
            BRIDGE_OBSERVER if filter.direction < 2 => {
                if self
                    .filters
                    .iter()
                    .any(|f| f.weight >> 16 == BRIDGE_OBSERVER && f.weight != filter.weight)
                {
                    return Err("multiple bridge observers");
                }
            }
            ACTIVE if matches!(filter.direction, 1 | 3) => {
                if self
                    .filters
                    .iter()
                    .filter(|f| f.direction == filter.direction && f.weight >> 16 == ACTIVE)
                    .count()
                    >= 8
                {
                    return Err("too many active handles");
                }
            }
            _ => return Err("unexpected WinDivert filter"),
        }
        self.filters.push(filter);
        Ok(())
    }

    pub(crate) fn passive_count(&self) -> usize {
        self.filters
            .iter()
            .filter(|f| f.weight >> 16 == PASSIVE)
            .count()
    }
}
