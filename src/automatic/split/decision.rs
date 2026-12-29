// SPDX-License-Identifier: AGPL-3.0-only
//! No IP-to-host inference here. Each evidence record belongs to one exact
//! name and session. User exceptions and managed networks precede learning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Path {
    Managed,
    Direct,
    Tunnel,
    Unavailable,
}

#[derive(Default, Clone, Copy)]
pub(super) struct Policy {
    pub managed: bool,
    pub excluded: bool,
    pub required: bool,
    pub available: bool,
    pub learning: bool,
}
impl Policy {
    pub(super) fn path(self, leased: bool) -> Path {
        if self.managed {
            return Path::Managed;
        }
        if self.excluded {
            return Path::Direct;
        }
        if self.required || leased {
            return if self.available {
                Path::Tunnel
            } else {
                Path::Unavailable
            };
        }
        Path::Direct
    }
    fn may_learn(self) -> bool {
        self.learning && self.available && !self.managed && !self.excluded && !self.required
    }
}

#[derive(Default)]
pub(super) struct Evidence {
    failures: u8,
    pending: Option<bool>,
    lease: bool,
}
impl Evidence {
    // An installed lease was already authenticated. A physical result still
    // awaiting its matching tunnel proof belongs only to the old revision.
    pub(super) fn cancel_comparison(&mut self) {
        self.pending = None;
    }
    pub(super) fn direct(&mut self, conclusive_failure: bool) {
        self.pending = Some(conclusive_failure);
        if !conclusive_failure {
            self.failures = 0;
        }
    }
    pub(super) fn compare(
        &mut self,
        policy: Policy,
        healthy: bool,
        authenticated: bool,
        inbound: bool,
    ) -> bool {
        let differential = self.pending.take();
        if (!self.lease && differential.is_none())
            || !authenticated
            || !inbound
            || !healthy
            || !policy.may_learn()
        {
            return false;
        }
        self.lease = true;
        if differential == Some(true) {
            self.failures = self.failures.saturating_add(1);
        }
        true
    }
    pub(super) fn saved(&self) -> u8 {
        u8::from(self.lease && self.failures >= 2)
    }
}
