// SPDX-License-Identifier: AGPL-3.0-only
use super::flows::media::{Media, Path};
use super::{
    Api, Lane, api, current,
    flows::{Decision, Flows, observation::Watch},
    now,
};
use crate::automatic::{
    bridge::{Change, Counts, DIRECT_OUT, Feedback, Pipe, SlotMask, Spec, SLOTS},
    packet::Evidence,
    split::{
        console,
        inventory::{ACTIVE, BRIDGE_OBSERVER, Snapshot, wfp::Engine},
    },
    supervisor::{Commands, Operation},
    watchdog,
};
use std::{
    ffi::CString,
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    time::Instant,
};
use windows_sys::Win32::{
    Foundation::WAIT_TIMEOUT,
    System::Threading::{OpenEventW, WaitForMultipleObjects},
};

// Serialized with flow admission. Only the guardian can outlive this worker.
struct Automatic {
    evidence: Evidence,
    installed: SlotMask,
    learning: bool,
    observation: Option<Watch>,
    audit: super::flows::audit::Audit,
}
impl Automatic {
    fn update(&mut self, flows: &mut Flows, change: Change) -> io::Result<Feedback> {
        let now = now();
        let mut feedback = Feedback::default();
        match change {
            Change::Routing(rules) if self.installed.count_ones() == 0 => {
                crate::automatic::owner::set_routing(rules)?;
                // Do not promote owners from observations made before preferences arrived.
                self.evidence = Evidence::default();
            }
            Change::Learning(enabled) => {
                self.learning = enabled;
                if !enabled { self.evidence.stop_learning(); }
            }
            Change::Application(hash, rule) => {
                let ids = crate::automatic::owner::set_app_rule(hash, rule);
                self.evidence.apps_changed(&ids);
                if rule.is_none() {
                    flows.forget_hash(hash, &ids);
                }
                flows.policy_changed();
            }
            Change::ExactException(hash, blocked) => {
                let ids = crate::automatic::owner::exact_exception(hash, blocked);
                self.evidence.apps_changed(&ids);
                if blocked {
                    flows.forget_hash(hash, &ids);
                }
                flows.policy_changed();
            }
            Change::Observe(nonce, target) => {
                if let Some((hash, tag)) = target {
                    self.observation = Some(Watch::new(nonce, hash, tag, now));
                } else if self.observation.as_ref().is_some_and(|w| w.nonce() == nonce) {
                    self.observation = None;
                }
            }
            Change::Repair(slot) => flows.repair(slot, now),
            Change::Poll => {
                feedback.flow = flows.flow_event(now);
                feedback.signal = self.evidence.pop(now);
                if let Some((label, hash, root)) = feedback.signal.as_ref()
                    .filter(|signal| signal.app != 0)
                    .and_then(|signal| crate::automatic::owner::app_identity(signal.app))
                {
                    feedback.app_label = Some(label);
                    feedback.app_hash = Some(hash);
                    feedback.app_root = root;
                }
                feedback.observation = self.observation.as_mut().map(|watch| watch.snapshot(now));
            }
            Change::Reset => {
                self.audit = Default::default();
                flows.forget(None, now);
                crate::automatic::owner::clear_app_rules();
                self.observation = None;
                self.evidence = Evidence::default();
                self.installed = SlotMask::default();
            }
            Change::Exclude(slot) if usize::from(slot) < SLOTS => {
                flows.forget(Some(slot), now);
                self.evidence.exclude(slot);
                self.installed.remove(usize::from(slot));
            }
            Change::AppException(name, blocked) => {
                let ids = crate::automatic::owner::app_exception(name, blocked);
                self.evidence.apps_changed(&ids);
                if blocked {
                    flows.forget_global_exception(&ids);
                }
                flows.policy_changed();
            }
            Change::Audit(index, endpoint) => feedback.probes = self.audit.change(index, endpoint, now),
            Change::Probe(index, endpoint) => flows.probe(index, endpoint, now),
            Change::Probe6(index, endpoint) => flows.probe6(index, endpoint, now),
            Change::Add(slot, name, app) if !self.installed.contains(usize::from(slot)) => {
                flows.publish(slot, app);
                self.evidence.set_rule(slot, Some(&name));
                self.installed.insert(usize::from(slot));
            }
            Change::Remove(slot) if self.installed.contains(usize::from(slot)) => {
                if flows.retire(slot, now) {
                    self.evidence.set_rule(slot, None);
                    self.installed.remove(usize::from(slot));
                }
            }
            Change::Associate(slot, app) if self.installed.contains(usize::from(slot)) => {
                flows.publish(slot, app)
            }
            Change::Answer(slot, ip, until, tag, source) => {
                feedback.alias = flows.answer(slot, ip, until, tag, source, now);
                feedback.conflict = feedback.alias.is_none();
            }
            Change::Map(slot, ip, ttl, tag) => {
                feedback.conflict = !flows.map(slot, ip, ttl, tag, now)?;
            }
            Change::Direct(ip, ttl, tag, exception) => flows.direct(ip, ttl, tag, exception, now),
            Change::Direct6(ip, ttl, tag, exception) => flows.direct6(ip, ttl, tag, exception, now),
            Change::RevokeDirect(tag) => flows.revoke_direct(tag),
            _ => return Err(io::ErrorKind::InvalidData.into()),
        }
        feedback.active = flows.active(now);
        feedback.installed = self.installed;
        feedback.probes |= flows.probe_count();
        feedback.promoted = flows.promoted();
        Ok(feedback)
    }
}

struct Bridge {
    flows: Flows,
    media: Media,
    pipe: Pipe,
    drops: u32,
    unmatched: u32,
    aborted: u32,
    ipc_errors: u32,
    direct_out: u64,
}

impl Bridge {
    fn counts(&self) -> Counts {
        let mut result: Counts = std::array::from_fn(|_| 0);
        result[..8].copy_from_slice(&self.flows.stats());
        result[8] = self.drops;
        result[9] = self.unmatched;
        result[10..13].copy_from_slice(&self.pipe.metrics());
        result[13..18].copy_from_slice(&self.flows.extra());
        result[18..24].copy_from_slice(&self.pipe.latency_report());
        result[26] = self.aborted;
        result[27] = self.ipc_errors;
        result[24..26].copy_from_slice(&self.flows.app_datagrams());
        result[28..DIRECT_OUT].copy_from_slice(&self.media.counts);
        result[DIRECT_OUT] = self.direct_out as u32;
        result[DIRECT_OUT + 1] = (self.direct_out >> 32) as u32;
        result[crate::automatic::bridge::DELIVERY..].copy_from_slice(&self.flows.delivery_counts());
        result
    }

    fn pump(
        &mut self,
        lane: &mut Lane<'_>,
        commands: &mut Commands,
        spec: Spec,
        mut observer: Option<&mut Lane<'_>>,
        mut network: Option<watchdog::network::Watch>,
    ) -> io::Result<()> {
        let mut policy = if spec.automatic {
            Some(Automatic {
                evidence: Evidence::default(),
                installed: SlotMask::default(),
                learning: true,
                observation: None,
                audit: Default::default(),
            })
        } else {
            None
        };
        let controller = commands.trial.ok_or(io::ErrorKind::InvalidData)?.pid;
        let raw = unsafe { OpenEventW(0x0010_0000, 0, watchdog::STOP_EVENT) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let stop = unsafe { OwnedHandle::from_raw_handle(raw) };
        let events = [
            stop.as_raw_handle(),
            commands.event(),
            lane.event(),
            self.pipe.event(),
            observer
                .as_ref()
                .map_or(std::ptr::null_mut(), |o| o.event()),
        ];
        let count = if observer.is_some() { 5 } else { 4 };
        let cutoff = commands.cutoff;
        let stopping = || {
            !current()
                || now() >= cutoff
                || unsafe {
                    windows_sys::Win32::System::Threading::WaitForSingleObject(
                        stop.as_raw_handle(),
                        0,
                    ) == 0
                }
        };
        let mut wait_ms = 100;
        let mut buffer = [0; crate::automatic::bridge::MAX_MTU];
        let mut inbound = [0; crate::automatic::bridge::ENVELOPE];
        commands.bridge_reply(self.counts(), false, None)?;
        while current() && now() < commands.cutoff {
            // The message pipe is nonblocking. Bound batches on both sides so
            // control/stop always takes priority over sustained network traffic.
            let result = unsafe { WaitForMultipleObjects(count, events.as_ptr(), 0, wait_ms) };
            if network.as_mut().is_some_and(|watch| watch.changed(now())) {
                return Ok(());
            }
            match result {
                // Stop is a request to drain, not a failure to close. The terminal
                // frame is only emitted after filter removal is independently verified.
                0 => return Ok(()),
                1 => {
                    let mut feedback = None;
                    let operation = match commands.next() {
                        Ok(op) => op,
                        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {
                            self.aborted += 1;
                            return Ok(());
                        }
                        Err(e) => return Err(e),
                    };
                    match operation {
                        Operation::Policy(change) => {
                            feedback = Some(
                                policy
                                    .as_mut()
                                    .ok_or(io::ErrorKind::InvalidData)?
                                    .update(&mut self.flows, change)?,
                            );
                        }
                        Operation::Finish => return Ok(()),
                        Operation::Renew => (),
                        Operation::Allow(ip, ttl) if spec.selective => {
                            self.flows.allow(ip, ttl, now())?
                        }
                        Operation::Select(t, true)
                            if !spec.selective
                                && t.endpoint.is_some_and(|ip| {
                                    spec.targets[t.hosts.trailing_zeros() as usize] == ip
                                }) => {}
                        _ => return Err(io::ErrorKind::InvalidInput.into()),
                    }
                    commands.bridge_reply(self.counts(), false, feedback)?;
                }
                2 => {
                    let frame = lane.complete()?;
                    let trial = commands.trial.ok_or(io::ErrorKind::InvalidData)?;
                    if !frame.outbound() || !current() || now() >= commands.cutoff {
                        if !frame.outbound() || !self.flows.withhold(frame.bytes) {
                            frame.pass()?;
                        }
                    } else {
                        let audit = policy.as_ref().is_some_and(|auto| auto.audit.matches(frame.bytes, now(), true));
                        match self.flows.outbound(
                            now(),
                            trial,
                            frame.indices(),
                            frame.bytes,
                            &mut buffer,
                        ) {
                            Decision::Pass => {
                                if let Some(auto) = policy.as_mut()
                                    && auto.learning
                                    && !audit
                                    && matches!(frame.bytes.get(9), Some(6 | 17))
                                {
                                    auto.evidence.observe(
                                        now(),
                                        frame.interface(),
                                        true,
                                        frame.bytes,
                                        controller,
                                    );
                                }
                                frame.pass()?;
                                if audit && let Some(auto) = policy.as_mut() {
                                    auto.audit.record(frame.bytes, now(), (trial.pid, trial.controller_start), crate::automatic::owner::identify, 1);
                                }
                                if let Some(watch) = policy.as_mut().and_then(|auto| auto.observation.as_mut()) {
                                    watch.packet(now(), frame.interface(), frame.bytes, true, false);
                                }
                                self.direct_out =
                                    self.direct_out.saturating_add(frame.bytes.len() as u64);
                                if spec.automatic {
                                    self.media.observe(now(), Path::DirectOut, frame.bytes);
                                }
                            }
                            Decision::Held => (),
                            Decision::Drop => {
                                self.drops += 1;
                                if audit && let Some(auto) = policy.as_mut() {
                                    auto.audit.record(frame.bytes, now(), (trial.pid, trial.controller_start), crate::automatic::owner::identify, 4);
                                }
                            }
                            Decision::Forward(n) => {
                                if let Some(auto) = policy.as_mut()
                                    && !audit
                                    && frame.bytes.get(9) == Some(&6)
                                {
                                    auto.evidence.observe_mapped(now(), frame.interface(), frame.bytes, controller,
                                        auto.learning, self.flows.mapped_slot(frame.bytes));
                                }
                                frame.finalize_ip(&mut buffer[..n])?;
                                if stopping() {
                                    self.aborted += 1;
                                    // Already admitted for the tunnel. A racing stop
                                    // must not send the original packet in clear.
                                    return Ok(());
                                }
                                match self.pipe.send(&buffer[..n]) {
                                    Ok(true) => {
                                        self.flows.sent(&buffer[..n]);
                                        if audit && let Some(auto) = policy.as_mut() {
                                            auto.audit.record(frame.bytes, now(), (trial.pid, trial.controller_start), crate::automatic::owner::identify, 2);
                                        }
                                        if let Some(watch) = policy.as_mut().and_then(|auto| auto.observation.as_mut()) {
                                            watch.packet(now(), frame.interface(), frame.bytes, true, true);
                                        }
                                        if spec.automatic {
                                            self.media.observe(now(), Path::TunnelOut, frame.bytes);
                                        }
                                    }
                                    Ok(false) => {
                                        self.drops += 1;
                                        self.ipc_errors += 1;
                                        if audit && let Some(auto) = policy.as_mut() {
                                            auto.audit.record(frame.bytes, now(), (trial.pid, trial.controller_start), crate::automatic::owner::identify, 4);
                                        }
                                    }
                                    Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {
                                        self.aborted += 1;
                                        return Ok(());
                                    }
                                    Err(e) => return Err(e),
                                }
                            }
                        }
                    }
                    lane.arm()?;
                }
                4 => {
                    let lane = observer.as_mut().ok_or(io::ErrorKind::InvalidData)?;
                    let frame = lane.complete()?;
                    if !frame.outbound() {
                        self.flows.direct_reply(now(), frame.bytes);
                    }
                    if !frame.outbound() && frame.bytes.get(9) == Some(&17) {
                        self.media.observe(now(), Path::DirectIn, frame.bytes);
                    }
                    let auto = policy.as_mut().ok_or(io::ErrorKind::InvalidData)?;
                    if !frame.outbound() && let Some(watch) = auto.observation.as_mut() {
                        watch.packet(now(), frame.interface(), frame.bytes, false, false);
                    }
                    if auto.learning && !auto.audit.matches(frame.bytes, now(), frame.outbound()) {
                        auto.evidence.observe(now(), frame.interface(), frame.outbound(), frame.bytes, controller);
                    }
                    lane.arm()?;
                }
                3 | WAIT_TIMEOUT => (),
                _ => return Err(io::Error::last_os_error()),
            }
            wait_ms = 0;
            // Resume only detached, never-sent openers. A response from another
            // generation or reuse of a socket cannot authorize the held bytes.
            for _ in 0..4 {
                let Some(held) = self.flows.ready(now()) else { break };
                if stopping() { return Ok(()); }
                let trial = commands.trial.ok_or(io::ErrorKind::InvalidData)?;
                if let Decision::Forward(n) = self.flows.resume(now(), trial, &held, &mut buffer) {
                    lane.finalize_held(&mut buffer[..n])?;
                    if stopping() { return Ok(()); }
                    if !self.pipe.send(&buffer[..n])? {
                        self.drops += 1;
                        self.ipc_errors += 1;
                    } else {
                        self.flows.sent(&buffer[..n]);
                        if let Some(watch) = policy.as_mut().and_then(|auto| auto.observation.as_mut()) {
                            watch.packet(now(), u64::from(held.iface.0), &held.packet, true, true);
                        }
                        self.media.observe(now(), Path::TunnelOut, &held.packet);
                    }
                }
            }
            for _ in 0..16 {
                if stopping() {
                    return Ok(());
                }
                let packet = match self.pipe.recv(&mut inbound) {
                    Ok(Some(packet)) => packet,
                    Ok(None) => {
                        wait_ms = 100;
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                        self.drops = self.drops.saturating_add(1);
                        self.ipc_errors = self.ipc_errors.saturating_add(1);
                        continue;
                    }
                    Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {
                        self.aborted += 1;
                        return Ok(());
                    }
                    Err(e) => return Err(e),
                };
                if let Some(indices) = self.flows.inbound(now(), packet) {
                    if let Some(auto) = policy.as_mut() {
                        auto.evidence.observe_mapped_in(now(), u64::from(indices.0), packet);
                    }
                    if stopping() {
                        self.aborted += 1;
                        return Ok(());
                    }
                    lane.deliver(packet, indices)?;
                    self.flows.delivered(packet);
                    if let Some(watch) = policy.as_mut().and_then(|auto| auto.observation.as_mut()) {
                        watch.packet(now(), u64::from(indices.0), packet, false, true);
                    }
                    if spec.automatic {
                        self.media.observe(now(), Path::TunnelIn, packet);
                    }
                } else {
                    self.unmatched += 1;
                    self.drops += 1;
                }
            }
        }
        Err(io::ErrorKind::TimedOut.into())
    }
}

fn verify_inventory(before: &Snapshot, spec: &Spec) -> io::Result<()> {
    // Both families of one WinDivert handle share the full weight, including
    // the low 16-bit counter. A matching priority alone is not enough.
    let mut v4 = None;
    let mut v6 = None;
    let mut observer = false;
    for filter in &before.filters {
        match (filter.weight >> 16, filter.direction) {
            (ACTIVE, 1) if v4.is_none() => v4 = Some(filter.weight),
            // Capture protects selected processes even without a v6 tunnel.
            (ACTIVE, 3) if spec.selective && v6.is_none() => v6 = Some(filter.weight),
            (BRIDGE_OBSERVER, 0) if spec.automatic => observer = true,
            (BRIDGE_OBSERVER, 1) if spec.automatic => (),
            _ => return Err(io::Error::other("unexpected WFP bridge filter")),
        }
    }
    if v4.is_none() || (spec.automatic && !observer)
        || (spec.selective && spec.tunnel6.is_some() && v6.is_none())
        || (v6.is_some() && v6 != v4)
    {
        return Err(io::Error::other("WFP bridge filter inventory mismatch"));
    }
    Ok(())
}

pub(super) fn run(
    commands: &mut Commands,
    spec: Spec,
    api: &Api,
    inventory: &Engine,
) -> io::Result<()> {
    let network = spec.selective.then(watchdog::network::Watch::start).transpose()?;
    let mut bridge = Bridge {
        flows: Flows::new(spec),
        media: Media::default(),
        pipe: commands.data.take().ok_or(io::ErrorKind::BrokenPipe)?,
        drops: 0,
        unmatched: 0,
        aborted: 0,
        ipc_errors: 0,
        direct_out: 0,
    };
    let [a, b, c, d] = spec.targets;
    let filter = if spec.selective {
        format!(
            "outbound and ip and !loopback and !impostor and !fragment and \
            ip.DstAddr >= 1.0.0.0 and ip.DstAddr < 224.0.0.0 and \
            (ip.DstAddr < 10.0.0.0 or ip.DstAddr >= 11.0.0.0) and \
            (ip.DstAddr < 100.64.0.0 or ip.DstAddr >= 100.128.0.0) and \
            (ip.DstAddr < 127.0.0.0 or ip.DstAddr >= 128.0.0.0) and \
            (ip.DstAddr < 169.254.0.0 or ip.DstAddr >= 169.255.0.0) and \
            (ip.DstAddr < 172.16.0.0 or ip.DstAddr >= 172.32.0.0) and \
            (ip.DstAddr < 192.168.0.0 or ip.DstAddr >= 192.169.0.0) and \
            (tcp or (udp and udp.SrcPort != {}))",
            spec.outer
        )
    } else {
        format!(
            "outbound and ip and !loopback and !impostor and !fragment and \
        ((tcp and tcp.DstPort == 443 and (ip.DstAddr == {a} or ip.DstAddr == {b} or ip.DstAddr == {c} or ip.DstAddr == {d})) or \
        (udp and udp.SrcPort != {} and udp.SrcPort == {} and ip.DstAddr == 1.1.1.1 and udp.DstPort == 53))",
            spec.outer, spec.dns
        )
    };
    // A v4-only profile still needs to enforce explicitly selected processes.
    let filter = if spec.selective {
        // The outer peer is IPv4. Its UDP port number does not identify an
        // IPv6 socket and must not exempt unrelated IPv6 traffic from policy.
        format!(
            "({filter}) or (outbound and ipv6 and !loopback and !impostor and (tcp or udp or ipv6.NextHdr == 0 or ipv6.NextHdr == 43 or ipv6.NextHdr == 44 or ipv6.NextHdr == 51 or ipv6.NextHdr == 60))"
        )
    } else {
        filter
    };
    let filter = CString::new(filter).unwrap();
    let mut lane = Lane::open(api, &filter, false)?;
    // Outbound traffic is already present on the forwarding lane. Clone
    // only possible direct media headers; never divert additional packets.
    let mut observer = if spec.automatic {
        let filter=CString::new(format!(
            "ip and !loopback and !impostor and !fragment and ((udp and remotePort == 53) or \
             (inbound and tcp.SrcPort == 443 and (tcp.Syn or tcp.Fin or tcp.Rst or tcp.PayloadLength > 0)) or \
             (inbound and udp.SrcPort == 443) or \
             (inbound and udp and udp.DstPort != {} and ((udp.PayloadLength == 74 and udp.Payload32[0] == 0x00020046) or \
             (udp.Payload[0] >= 128 and udp.Payload[0] < 192 and \
             ((udp.PayloadLength >= 33 and ((udp.Payload[1] >= 96 and udp.Payload[1] <= 127) or udp.Payload[1] >= 224)) or \
             (udp.PayloadLength >= 8 and udp.Payload[1] >= 192 and udp.Payload[1] <= 223))))))",spec.outer
        )).unwrap();
        Some(Lane::bridge_observer(api, &filter)?)
    } else {
        None
    };
    let before = inventory
        .snapshot()
        .map_err(io::Error::other)
        .inspect_err(|_| {
            let _ = lane.drain();
        })?;
    let result = (|| {
        verify_inventory(&before, &spec)?;
        inventory
            .confirm_present(&before)
            .map_err(io::Error::other)?;
        bridge.pump(&mut lane, commands, spec, observer.as_mut(), network)
    })();
    let stop = Instant::now();
    let mut drain = lane.drain_except(|bytes| bridge.flows.withhold(bytes));
    if let Some(mut observer) = observer {
        drain = drain.and(observer.drain());
    }
    drop(lane);
    console::released(inventory, &before, stop)?;
    api::check_close()?;
    drain?;
    result?;
    commands.bridge_reply(bridge.counts(), true, None)
}
