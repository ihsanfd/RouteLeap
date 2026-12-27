// SPDX-License-Identifier: AGPL-3.0-only
// Short lived answers and subscribers; no address can outlive the generation
// or be reused for a different query type, route or name.
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

type Epoch = (u64, u64);
type Question = (Vec<u8>, u16);
struct Stored<T> {
    value: T,
    at: Instant,
    until: Instant,
    epoch: Epoch,
}
pub(super) struct Book<T> {
    items: HashMap<Question, Stored<T>>,
}
impl<T> Default for Book<T> {
    fn default() -> Self {
        Self {
            items: HashMap::new(),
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
        let item = self.items.get(&(wire.to_vec(), kind))?;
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
        let key = (wire.to_vec(), kind);
        if ttl == 0 {
            self.items.remove(&key);
            return;
        }
        if self.items.len() >= 256 {
            self.items.retain(|_, e| e.epoch == epoch && e.until > now);
            if self.items.len() >= 256
                && let Some(old) = self
                    .items
                    .iter()
                    .min_by_key(|(_, e)| e.until)
                    .map(|(k, _)| k.clone())
            {
                self.items.remove(&old);
            }
        }
        self.items.insert(
            key,
            Stored {
                value,
                at: now,
                until: now + Duration::from_secs(u64::from(ttl.min(super::MAX_TTL))),
                epoch,
            },
        );
    }
}

impl Book<u16> {
    // Only an A/NOERROR negative with a validated SOA proves absence of IPv4.
    // NXDOMAIN, a timeout, and a query that is still in flight do not.
    pub(super) fn no_v4_until(&self, wire: &[u8], epoch: Epoch, now: Instant) -> Option<Instant> {
        let record = self.items.get(&(wire.to_vec(), 1))?;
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
