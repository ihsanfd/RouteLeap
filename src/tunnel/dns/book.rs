// SPDX-License-Identifier: AGPL-3.0-only
// Short lived answers and subscribers; no address can outlive the generation
// or be reused for a different query type, route or name.
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

type Epoch = (u64, u64);

fn slot(kind: u16) -> Option<usize> {
    match kind {
        1 => Some(0),
        28 => Some(1),
        _ => None,
    }
}
struct Stored<T> {
    value: T,
    at: Instant,
    until: Instant,
    epoch: Epoch,
}
pub(super) struct Book<T> {
    // Borrow wire names for lookups. A cache miss on an ordinary request
    // must not allocate a copy of the name or alias another query type.
    items: [HashMap<Vec<u8>, Stored<T>>; 2],
}
impl<T> Default for Book<T> {
    fn default() -> Self {
        Self {
            items: Default::default(),
        }
    }
}
impl<T> Book<T> {
    pub(super) fn get(
        &self,
        wire: &[u8],
        kind: u16,
        epoch: Epoch,
        now: Instant,
    ) -> Option<(&T, u32)> {
        let item = self.items[slot(kind)?].get(wire)?;
        (item.epoch == epoch && now >= item.at && now < item.until)
            .then(|| (&item.value, now.duration_since(item.at).as_secs() as u32))
    }
    pub(super) fn store(
        &mut self,
        wire: &[u8],
        kind: u16,
        epoch: Epoch,
        now: Instant,
        ttl: u32,
        value: T,
    ) {
        let Some(index) = slot(kind) else { return };
        if ttl == 0 {
            self.items[index].remove(wire);
            return;
        }
        let item = Stored {
            value,
            at: now,
            epoch,
            until: now + Duration::from_secs(u64::from(ttl.min(super::MAX_TTL))),
        };
        if let Some(existing) = self.items[index].get_mut(wire) {
            *existing = item;
            return;
        }
        if self.len() >= 256 {
            // The first stamp belongs to one target, not the whole cache.
            for family in &mut self.items {
                family.retain(|_, e| e.epoch.1 == epoch.1 && e.until > now);
            }
            if self.len() >= 256
                && let Some(oldest) = self
                    .items
                    .iter()
                    .flat_map(HashMap::values)
                    .map(|v| v.until)
                    .min()
            {
                self.items
                    .iter_mut()
                    .find_map(|family| family.extract_if(|_, v| v.until == oldest).next());
            }
        }
        self.items[index].insert(wire.to_vec(), item);
    }

    fn len(&self) -> usize {
        self.items.iter().map(HashMap::len).sum()
    }
}

impl Book<u16> {
    // Only an A/NOERROR negative with a validated SOA proves absence of IPv4.
    // NXDOMAIN, a timeout, and a query that is still in flight do not.
    pub(super) fn no_v4_until(&self, wire: &[u8], epoch: Epoch, now: Instant) -> Option<Instant> {
        let record = self.items[0].get(wire)?;
        (record.epoch == epoch && record.value == 0 && record.at <= now && now < record.until)
            .then_some(record.until)
    }
}

pub(super) fn subscribe<T>(clients: &mut Vec<T>, new: T, same: impl Fn(&T, &T) -> bool) -> bool {
    if clients.iter().any(|v| same(v, &new)) {
        return true;
    }
    if clients.len() >= 64 {
        return false;
    }
    clients.push(new);
    true
}

pub(super) fn can_fallback(authorized: bool, public_scope: bool, kind: u16) -> bool {
    authorized && public_scope && kind == 1
}
pub(super) fn family_allowed(required: bool, six: bool, kind: u16) -> bool {
    !required || kind != 28 || six
}

pub(super) fn same_identity(
    revisions: (u64, u64),
    strict: bool,
    current: (u64, u64),
    current_strict: bool,
) -> bool {
    revisions == current && strict == current_strict
}
