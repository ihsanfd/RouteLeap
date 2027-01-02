// SPDX-License-Identifier: AGPL-3.0-only
//! Never retain callback pointers into a window or a stack-allocated attempt.
use super::{Controller, Event, now, record};
use std::{ptr::{null, null_mut}, sync::{Arc, Mutex, Weak, atomic::{AtomicU64, Ordering}}};
use windows_sys::Win32::{
    Foundation::HANDLE,
    NetworkManagement::IpHelper::{CancelMibChangeNotify2, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW,
        NotifyIpInterfaceChange, NotifyRouteChange2},
};

static CONTROLLER: Mutex<Weak<Controller>> = Mutex::new(Weak::new());
static RESUMED: AtomicU64 = AtomicU64::new(0);

fn signal(time: u64, event: Event) {
    let Some(controller) = CONTROLLER.lock().unwrap_or_else(|e| e.into_inner()).upgrade() else { return };
    // A notification is a hint, not proof that the current attempt belongs
    // to an obsolete path. Don't query IP Helper under the controller lock.
    let resume = matches!(event, Event::Resume);
    let observed = if resume {
        None
    } else {
        let plan = controller.lock();
        if plan.exit {
            return;
        }
        let generation = plan.view.generation;
        let sample = plan.view.wanted && !plan.paused() && plan.routes.is_some();
        drop(plan);
        sample.then(|| (generation, crate::automatic::route_state()))
    };
    let mut plan = controller.lock();
    if plan.exit {
        return;
    }
    let wake = if resume {
        super::RESUMES.fetch_add(1, Ordering::Release);
        plan.interrupt(time)
    } else if let Some((generation, current)) = observed
        && generation == plan.view.generation
        && plan.view.wanted
        && !plan.paused()
    {
        let changed = plan.routes.is_some_and(|old| old.requires_restart(current));
        // Preserve the owner's baseline throughout teardown: a late safety
        // failure still needs to compare against the path it actually used.
        if plan.monitoring() {
            plan.routes = Some(current);
        }
        changed && plan.interrupt(time)
    } else {
        false
    };
    let note = wake || (plan.view.wanted && resume);
    let id = plan.view.generation;
    drop(plan);
    routeleap::doctor::network_changed();
    if wake { controller.changed.notify_one(); }
    if note { record(event, id, 1); }
}

pub(super) fn resume(time: u64) {
    // The power broadcast and the SCM relay can report the same resume.
    if RESUMED
        .try_update(Ordering::AcqRel, Ordering::Acquire, |last| {
            (last == 0 || time.saturating_sub(last) >= 2_000).then_some(time.max(1))
        })
        .is_err()
    {
        return;
    }
    signal(time, Event::Resume);
}

unsafe extern "system" fn route(_: *const std::ffi::c_void, _: *const MIB_IPFORWARD_ROW2, _: i32) {
    signal(now(), Event::Network);
}
unsafe extern "system" fn interface(_: *const std::ffi::c_void, _: *const MIB_IPINTERFACE_ROW, _: i32) {
    signal(now(), Event::Network);
}

pub(super) struct Watch([HANDLE; 2]);
impl Watch {
    pub fn new(controller: &Arc<Controller>) -> Self {
        *CONTROLLER.lock().unwrap_or_else(|e| e.into_inner()) = Arc::downgrade(controller);
        let mut handles = [null_mut(); 2];
        // Older Windows builds or restricted policies may deny notifications.
        // The deadline remains armed independently of subscription success.
        unsafe {
            if NotifyRouteChange2(0, Some(route), null(), 0, &mut handles[0]) != 0 { handles[0] = null_mut(); }
            if NotifyIpInterfaceChange(0, Some(interface), null(), 0, &mut handles[1]) != 0 { handles[1] = null_mut(); }
        }
        Self(handles)
    }
}
impl Drop for Watch {
    fn drop(&mut self) {
        *CONTROLLER.lock().unwrap_or_else(|e| e.into_inner()) = Weak::new();
        for handle in self.0 {
            if !handle.is_null() { unsafe { CancelMibChangeNotify2(handle); } }
        }
    }
}
