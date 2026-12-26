// SPDX-License-Identifier: AGPL-3.0-only
//! One serial event loop. The low priority observer never blocks a packet.
//! Only failed endpoints receive higher priority, temporary diversion handles.
mod api;
#[cfg(feature = "dev-live")]
pub(crate) use api::publisher;
#[cfg(feature = "dev-live")]
mod flows;
#[cfg(feature = "dev-live")]
mod tunnel;
use super::{
    owner,
    packet::{self, Action, Engine},
    select::{self, Target, targets},
    supervisor::{Commands, Operation, authorized as current, now, revoke},
};
use api::{Api, Lane, MAX};
pub(super) use api::{Installation, TemporaryDriver, require_absent};
use std::{
    io,
    os::windows::io::{FromRawHandle, OwnedHandle},
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE, WAIT_TIMEOUT},
    NetworkManagement::IpHelper::{
        MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, NotifyIpInterfaceChange, NotifyRouteChange2,
    },
    Storage::FileSystem::{CreateFileW, FILE_FLAG_OVERLAPPED, OPEN_EXISTING},
    System::{
        Performance::{QueryPerformanceCounter, QueryPerformanceFrequency},
        Threading::WaitForMultipleObjects,
    },
};

const LIMIT: usize = 8;

pub(super) fn device_access() -> io::Result<()> {
    // Device access only: no filters, DLL execution or service control at probe.
    unsafe {
        let h = CreateFileW(
            windows_sys::w!(r"\\.\WinDivert"),
            GENERIC_READ | GENERIC_WRITE,
            0,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            null_mut(),
        );
        if h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        drop(OwnedHandle::from_raw_handle(h));
    }
    Ok(())
}

// Registered for this one worker lifetime. Callbacks reference only static
// storage. Stop rather than carry interface numbers across network changes.
fn watch_network() -> io::Result<()> {
    unsafe extern "system" fn route(
        _: *const std::ffi::c_void,
        _: *const MIB_IPFORWARD_ROW2,
        _: i32,
    ) {
        revoke();
    }
    unsafe extern "system" fn interface(
        _: *const std::ffi::c_void,
        _: *const MIB_IPINTERFACE_ROW,
        _: i32,
    ) {
        revoke();
    }
    let mut handle = null_mut();
    unsafe {
        for status in [
            NotifyRouteChange2(0, Some(route), null(), 0, &mut handle),
            NotifyIpInterfaceChange(0, Some(interface), null(), 0, &mut handle),
        ] {
            if status != 0 {
                return Err(io::Error::from_raw_os_error(status as i32));
            }
        }
    }
    Ok(())
}

fn counter() -> i64 {
    let mut ticks = 0;
    unsafe {
        QueryPerformanceCounter(&mut ticks);
    };
    ticks
}

struct Pump<'a> {
    api: &'a Api,
    engine: Engine,
    observer: Lane<'a>,
    active: Vec<(Target, Lane<'a>)>,
    output: Vec<u8>,
    oldest: i64,
    max_delay: i64,
    cutoff: u64,
    packets: [u32; 3],
}

impl Pump<'_> {
    fn reconcile(&mut self, time: u64) -> io::Result<()> {
        let engine = &self.engine;
        for i in (0..self.active.len()).rev() {
            if !targets(engine, time).any(|t| t == self.active[i].0) {
                self.active.swap_remove(i).1.drain()?;
            }
        }
        for target in targets(engine, time) {
            if self.active.iter().any(|(t, _)| *t == target) {
                continue;
            }
            if self.active.len() == LIMIT {
                // Discovery must never displace another recovery or expand
                // the filter budget. Relinquish its slot to a hard failure.
                if target.discovery() {
                    break;
                }
                let Some(index) = self.active.iter().position(|(t, _)| t.discovery()) else {
                    // Exhaustion cannot justify intercepting more traffic or
                    // terminating unrelated recovery. Leave new flows direct.
                    break;
                };
                self.active.swap_remove(index).1.drain()?;
            }
            self.active
                .push((target, Lane::open(self.api, &target.filter(), false)?));
        }
        Ok(())
    }

    fn receive(&mut self, index: usize) -> io::Result<()> {
        let time = now();
        let (target, lane, watching) = if index == 0 {
            (None, &mut self.observer, self.active.as_slice())
        } else {
            let (target, lane) = &mut self.active[index - 1];
            (Some(*target), lane, &[][..])
        };
        let frame = lane.complete()?;
        self.packets[0] = self.packets[0].saturating_add(1);
        let iface = frame.interface();
        let trial = self.engine.trial.filter(|t| t.live);
        let identify = |tuple| {
            let (pid, start, compartment) = owner::identify(tuple)?;
            if let Some(t) = trial {
                // Share evidence only across the controller's authenticated
                // curl instances for this one selected target.
                (t.probe == Some((pid, start))).then_some((t.pid, t.controller_start, compartment))
            } else {
                Some((pid, start, compartment))
            }
        };
        let outbound = frame.outbound();
        let stamp = frame.timestamp();
        let valid = || {
            current()
                && now() < self.cutoff
                && stamp > self.oldest
                && (0..=self.max_delay).contains(&(counter().saturating_sub(stamp)))
        };
        if !valid() {
            if target.is_some() {
                frame.pass()?;
            }
            self.engine.invalidate();
            self.oldest = counter();
        } else if let Some(target) = target {
            // A raced expiry, unparseable address or mismatch stays direct.
            let deadline = target.deadline(&self.engine, time).unwrap_or(0);
            let valid = || valid() && now() < deadline;
            let eligible = outbound
                && time < deadline
                && packet::opening(frame.bytes).is_some_and(|t| target.accepts(iface, t));
            if eligible && target.discovery() {
                let voice = &mut self.engine.voice;
                if let Some(n) =
                    voice.retry(time, iface, frame.bytes, &mut self.output, owner::identify)
                {
                    if frame.adjust(&mut self.output[..n], valid)? {
                        voice.adjusted = voice.adjusted.saturating_add(1);
                    }
                } else {
                    frame.pass()?;
                }
            } else if eligible {
                let action =
                    self.engine
                        .packet(time, iface, true, frame.bytes, &mut self.output, identify);
                match action {
                    Action::Block if valid() => (),
                    Action::Split(sizes) => {
                        if frame.split(&mut self.output, sizes, valid)? {
                            let slot = if sizes[2] == 0 { 1 } else { 2 };
                            self.packets[slot] = self.packets[slot].saturating_add(1);
                        } else {
                            self.engine.invalidate();
                        }
                    }
                    _ => frame.pass()?,
                }
            } else {
                frame.pass()?;
            }
        } else {
            // The lower priority observer sees reinjected copies. Never feed
            // those twice. SYN/FIN/RST are always observer-only.
            let duplicate = outbound
                && !watching.is_empty()
                && packet::opening(frame.bytes)
                    .is_some_and(|tuple| watching.iter().any(|(t, _)| t.accepts(iface, tuple)));
            if !duplicate {
                // A passive copy may race lane creation. It must never be
                // counted as a split or cause an already-sent frame to be replayed.
                self.engine
                    .packet(time, iface, outbound, frame.bytes, &mut [], identify);
            }
        }
        lane.arm()?;
        self.reconcile(now())
    }

    fn run(&mut self, commands: &mut Commands) -> io::Result<()> {
        commands.reply([0; 5], [0; 3], [0; 2], [0; 3], None)?;
        let mut consecutive_observations = 0;
        while current() {
            let mut events = [null_mut(); LIMIT + 2];
            events[0] = commands.event();
            events[1] = self.observer.event();
            for (dest, (_, lane)) in events[2..].iter_mut().zip(&self.active) {
                *dest = lane.event();
            }
            let count = (self.active.len() + 2) as u32;
            let time = now();
            let remaining = self.engine.policy.remaining(time);
            if remaining == 0 {
                break;
            }
            if time >= self.cutoff {
                return Ok(());
            }
            let wait = u64::from(remaining).min(self.cutoff - time) as u32;
            let result = unsafe { WaitForMultipleObjects(count, events.as_ptr(), 0, wait) };
            if !current() {
                break;
            }
            if result == WAIT_TIMEOUT {
                continue;
            }
            if result >= count {
                return Err(io::Error::last_os_error());
            }
            if result == 0 {
                let operation = commands.next()?;
                let time = now();
                match operation {
                    Operation::Finish => return Ok(()),
                    #[cfg(feature = "dev-live")]
                    Operation::Allow(..) | Operation::Policy(_) => return Err(io::ErrorKind::InvalidData.into()),
                    Operation::Select(trial, first) => {
                        if first {
                            self.engine.clear();
                            self.packets = [0; 3];
                        } else if self.engine.stats(time)[2] == 0 {
                            return Err(io::ErrorKind::InvalidInput.into());
                        }
                        self.engine.trial = Some(trial);
                        self.oldest = counter();
                    }
                    Operation::Renew if !self.engine.policy.heartbeat(time) => break,
                    Operation::Renew => {
                        // The trial's first pulse follows verification of the
                        // passive baseline. Never activate before that point.
                        self.engine.trial = commands.trial;
                    }
                }
                let stats = self.engine.stats(time);
                self.engine.voice.expire(time);
                self.reconcile(time)?;
                let voice = &self.engine.voice;
                commands.reply(
                    stats,
                    [voice.requests, voice.replies, voice.adjusted],
                    self.engine.dns.counts,
                    self.packets,
                    self.engine.reset_hops,
                )?;
            } else {
                // Don't leave a held first packet starved behind an unbounded
                // stream of observer copies. Shed state, not ordinary traffic.
                if result == 1 && !self.active.is_empty() {
                    consecutive_observations += 1;
                    if consecutive_observations >= 32 {
                        consecutive_observations = 0;
                        let queued = unsafe {
                            WaitForMultipleObjects(count - 2, events[2..].as_ptr(), 0, 0)
                        };
                        if queued != WAIT_TIMEOUT {
                            self.engine.invalidate();
                            self.reconcile(now())?;
                        }
                    }
                } else {
                    consecutive_observations = 0;
                }
                self.receive(result as usize - 1)?;
            }
        }
        Err(io::ErrorKind::Interrupted.into())
    }
}

pub(super) fn run(commands: &mut Commands, install: &Installation) -> io::Result<()> {
    // Enumerate WFP in the verified worker: a standard controller may
    // receive a partial inventory even when FwpmEngineOpen succeeds.
    #[cfg(feature = "dev-live")]
    let inventory = if install.live {
        let engine = super::split::inventory::wfp::Engine::open_live().map_err(io::Error::other)?;
        if !engine
            .snapshot()
            .map_err(io::Error::other)?
            .filters
            .is_empty()
        {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        Some(engine)
    } else {
        None
    };
    let api = Api::load(install)?;
    // A selective worker and its independent guardian both compare effective
    // paths. Keep the strict notification guard for every other worker mode.
    #[cfg(feature = "dev-live")]
    let selective = commands.trial.and_then(|t| t.bridge).is_some_and(|s| s.selective);
    #[cfg(not(feature = "dev-live"))]
    let selective = false;
    if !selective {
        watch_network()?;
    }
    let mut frequency = 0;
    if unsafe { QueryPerformanceFrequency(&mut frequency) } == 0 || frequency <= 0 || !current() {
        return Err(io::ErrorKind::Interrupted.into());
    }
    #[cfg(feature = "dev-live")]
    if let Some(spec) = commands.trial.and_then(|t| t.bridge) {
        let inventory = inventory.as_ref().ok_or(io::ErrorKind::PermissionDenied)?;
        return tunnel::run(commands, spec, &api, inventory);
    }
    let mut engine = Engine::new(now());
    engine.trial = commands.trial.map(|mut trial| {
        trial.hosts = 0;
        trial
    });
    let mut pump = Pump {
        api: &api,
        engine,
        cutoff: commands.cutoff,
        packets: [0; 3],
        oldest: counter(),
        max_delay: frequency / 4,
        observer: Lane::open(&api, &select::observe(commands.trial.is_some()), true)?,
        active: Vec::with_capacity(LIMIT),
        output: vec![0; 2 * MAX],
    };
    #[cfg(feature = "dev-live")]
    let before = inventory
        .as_ref()
        .map(super::split::console::ready)
        .transpose()?;
    let result = pump.run(commands);
    let stats = pump.engine.stats(now());
    pump.engine.policy.stop();
    #[cfg(feature = "dev-live")]
    let stop = std::time::Instant::now();
    let mut drain = Ok(());
    for (_, mut lane) in pump.active {
        drain = drain.and(lane.drain());
    }
    drain = drain.and(pump.observer.drain());
    drop(pump.observer);
    #[cfg(feature = "dev-live")]
    if let (Some(engine), Some(snapshot)) = (inventory, before) {
        super::split::console::released(&engine, &snapshot, stop)?;
    }
    api::check_close()?;
    result?;
    drain?;
    // A terminal report is only sent after all packet handles have dropped.
    commands.finished(stats, pump.packets, pump.engine.reset_hops)
}
