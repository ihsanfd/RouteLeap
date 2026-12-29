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
    routeleap::doctor::network_changed();
    let mut plan = controller.lock();
    let wake = plan.wake(time, false);
    let note = wake || (plan.view.wanted && matches!(event, Event::Resume));
    let id = plan.view.generation;
    drop(plan);
    if wake { controller.changed.notify_one(); }
    if note { record(event, id, 1); }
}

pub(super) fn resume(time: u64) -> bool {
    // The power broadcast and the SCM relay can report the same resume.
    if RESUMED.try_update(Ordering::AcqRel, Ordering::Acquire, |last|
        (last == 0 || time.saturating_sub(last) >= 2_000).then_some(time)).is_err() { return false; }
    signal(time, Event::Resume);
    true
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
