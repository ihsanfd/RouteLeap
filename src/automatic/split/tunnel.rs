// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit dev-live comparison or guardian-scoped selective DNS session.
use super::{
    HOSTS, Trial, Worker, bounded, console, curl_request, guard, launch, now, session,
    standard_user,
};
use crate::automatic::{
    bridge::{Counts, DIRECT_OUT, Spec},
    safety::{LEASE, RELEASE_LIMIT},
    split::{DesktopIssue, SessionStats},
    watchdog::network::{Routes, snapshot},
};
use crate::tunnel::dns::{self, DnsCheck};
#[cfg(feature = "desktop")]
use crate::automatic::watchdog::network::Evidence;
use std::sync::{Arc, Mutex, RwLock};
#[path = "learning.rs"]
mod learning;
#[path = "probe.rs"]
mod probe;
#[path = "race.rs"]
mod race;
#[path = "decision.rs"]
mod decision;
#[cfg(feature = "desktop")]
#[path = "access.rs"]
mod access;

type Resolve = fn(&str) -> io::Result<Ipv4Addr>;
type ResolveAll = fn(&str) -> io::Result<Vec<std::net::IpAddr>>;
struct AutoOptions {
    interval: Option<u64>,
    controls: bool,
    resolve: Resolve,
}
use crate::tunnel::{
    TunnelConfig,
    bridge::{self, Counters, require_wiresock_closed},
};
use std::{
    io,
    net::{Ipv4Addr, UdpSocket},
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

pub(super) fn report(c: Counts) {
    println!(
        "worker active_dropped={} active_ipc_errors={} shutdown_aborted={}",
        c[8], c[27], c[26]
    );
    println!(
        "flows={} tcp_out={} tcp_in={} udp_out={} udp_in={} mss_syn={} mss_synack={} oversize_out={} drops={} unmatched_in={} ipc_in={} ipc_in_max_us={} ipc_out_overflow={}",
        c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7], c[8], c[9], c[10], c[11], c[12]
    );
    let d = &c[crate::automatic::bridge::DELIVERY..];
    println!("ipv6_out={} ipv6_in={} ipv6_unavailable={}", d[11], d[12], d[13]);
    println!(
        "rejected vacant_out={} vacant_in={} unknown_out={} unknown_in={} replaced_out={} replaced_in={} no_tcp_in={} no_udp_in={} invalid_in={} quic_veto={} udp_resumed={}",
        d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7], d[8], d[9], d[10]
    );
    println!(
        "peak_flows={} oversize_tcp={} oversize_udp={} app_tcp={} app_udp={} ipc_in_p50_us={} ipc_in_p95_us={} ipc_in_p99_us={} ipc_in_gt10ms={} ipc_in_backlog_slow={} ipc_in_read_slow={} app_udp_out={} app_udp_in={}",
        c[13], c[14], c[15], c[16], c[17], c[18], c[19], c[20], c[21], c[22], c[23], c[24], c[25]
    );
    println!(
        "discord_media rtp_tunnel_out={} rtp_tunnel_in={} rtp_direct_out={} rtp_direct_in={} tunnel_bins_out={} tunnel_bins_in={} direct_bins_out={} direct_bins_in={} discovery_tunnel_out={} discovery_tunnel_in={} discovery_direct_out={} discovery_direct_in={} unattributed_candidates_out={} unattributed_candidates_in={}",
        c[28],
        c[29],
        c[30],
        c[31],
        c[32],
        c[33],
        c[34],
        c[35],
        c[36],
        c[37],
        c[38],
        c[39],
        c[40],
        c[41]
    );
    println!(
        "discord_headers pt120_tunnel_out={} pt120_tunnel_in={} pt120_direct_out={} pt120_direct_in={}",
        c[42], c[43], c[44], c[45]
    );
    for (i, path) in ["tunnel_out", "tunnel_in", "direct_out", "direct_in"]
        .iter()
        .enumerate()
    {
        // Do not interpret a missing timing sample as zero latency.
        println!(
            "media_path={path} other_rtp_candidates={} rtcp_candidates={} sequence_gaps={} reordered={} jitter_sum_us={} jitter_samples={} discovery_sum_ms={} discovery_samples={}",
            c[46 + i],
            c[50 + i],
            c[54 + i],
            c[58 + i],
            c[62 + i],
            c[74 + i],
            c[66 + i],
            c[70 + i]
        );
    }
}

fn sample(worker: &mut Worker) -> io::Result<Counts> {
    // GetTickCount64 pulses must advance; allow late ACKs to reach the worker.
    thread::sleep(Duration::from_millis(50));
    worker
        .tick()?
        .bridge
        .ok_or(io::ErrorKind::InvalidData.into())
}

fn measure(
    worker: &mut Worker,
    counters: &Counters,
    spec: Spec,
    dns: UdpSocket,
    control: Ipv4Addr,
    end: u64,
) -> io::Result<()> {
    let mut before = sample(worker)?;
    let bytes = counters.bytes();
    let format = "%{http_code} tls=%{ssl_verify_result} total=%{time_total}";
    let (code, result) = curl_request("example.com", control, end, Some((worker, 0, 0)), format)?;
    let after = sample(worker)?;
    let [tx, rx] = counters.bytes();
    println!(
        "direct=example.com curl={code} {result} delta_tx={} delta_rx={}",
        tx.saturating_sub(bytes[0]),
        rx.saturating_sub(bytes[1])
    );
    if code != 0 || !result.starts_with("HTTP/200 tls=0 ") || [tx, rx] != bytes || after != before {
        return Err(io::Error::other("direct connection control failed"));
    }
    let mut passed = true;
    for (i, name) in HOSTS.into_iter().enumerate() {
        require_wiresock_closed()?;
        guard(end)?;
        let ip = spec.targets[i];
        let (code, result) = curl_request(name, ip, end, Some((worker, 1 << i, 0)), format)
            .inspect_err(|e| eprintln!("curl/worker host={name} error={e}"))?;
        let next = sample(worker)?;
        let delta = |j: usize| next[j].saturating_sub(before[j]);
        let bridged = delta(0) > 0 && delta(1) > 0 && delta(2) > 0;
        println!(
            "host={name} ip={ip} curl={code} {result} bridged={bridged} flows={} tcp_out={} tcp_in={} mss_syn={} mss_synack={} oversize={} drops={}",
            delta(0),
            delta(1),
            delta(2),
            delta(5),
            delta(6),
            delta(7),
            delta(8)
        );
        passed &=
            code == 0 && result.contains(" tls=0 ") && !result.starts_with("HTTP/000") && bridged;
        before = next;
    }
    require_wiresock_closed()?;
    let dns_result = bounded(end, Some(worker), move || bridge::dns_test(dns));
    let next = sample(worker)?;
    let dns_bridge = next[3] == before[3] + 1 && next[4] == before[4] + 1;
    println!("dns_application_inbound={dns_bridge}");
    dns_result??;
    if !passed || !dns_bridge {
        return Err(io::Error::other("incomplete bridge evidence"));
    }
    Ok(())
}

enum Request {
    Address(Ipv4Addr, u32, mpsc::SyncSender<()>),
    Check(DnsCheck),
    Family(dns::DnsCheck6),
    PreflightReady,
    Control(bool),
    Sample,
    Quit,
}

struct Panel<'a> {
    #[cfg(feature = "desktop")]
    target: crate::tunnel::profiles::Target,
    filters: crate::tunnel::filters::Rules,
    peer_addresses: fn(&str) -> io::Result<Vec<std::net::IpAddr>>,
    fallback: dns::Fallback,
    prewarm: fn(),
    stop: &'a AtomicBool,
    resumes: &'a AtomicU64,
    resume_at_start: u64,
    #[cfg(feature = "desktop")]
    safety_stop: AtomicBool,
    #[cfg(feature = "desktop")]
    access: std::sync::Mutex<access::Check>,
    #[cfg(feature = "desktop")]
    routes: crate::automatic::Routes,
    publish: &'a (dyn Fn(Option<SessionStats>) + Sync),
}

struct Network {
    policy: crate::routing::Scope,
    routes: Routes,
    ipv6_enabled: Option<bool>,
}

impl Network {
    // A fresh route lookup and adapter enumeration belong to the same sample.
    // Optional family changes retire measurements, not the authenticated IPv4
    // socket. A scoped resolver change, even on that socket's link, is different.
    fn refresh(&mut self, desktop: bool, servers: &dns::physical::Servers) -> io::Result<bool> {
        let policy = crate::routing::Scope::sample(desktop)?;
        let routes = snapshot();
        let adapters = dns::physical::discover(routes.interface(false), routes.interface(true));
        if self.routes.requires_restart(routes)
            || !policy.same_policy(&self.policy)
            || !adapters.same_resolvers(servers)
        {
            crate::routing::network_changed();
            return Err(io::Error::other(bridge::NetworkChanged));
        }
        if policy != self.policy {
            // NCSI changes permission for new learning, not link ownership.
            policy.update_hint(&self.policy);
            self.policy = policy;
        }
        let changed = self.routes != routes || self.ipv6_enabled != adapters.ipv6_enabled;
        self.routes = routes;
        self.ipv6_enabled = adapters.ipv6_enabled;
        Ok(changed)
    }
}

fn awake(panel: Option<&Panel<'_>>) -> io::Result<()> {
    panel.map_or(Ok(()), |p| check_resume(p.resumes, p.resume_at_start))
}

fn check_resume(resumes: &AtomicU64, started: u64) -> io::Result<()> {
    if resumes.load(Ordering::Acquire) != started {
        return Err(io::Error::other(bridge::NetworkChanged));
    }
    Ok(())
}

struct Resolvers {
    local: dns::Listener,
    upstream: UdpSocket,
    servers: Arc<dns::physical::Servers>,
    network: Network,
    v6: bool,
}

fn selective_session(
    worker: &mut Worker,
    counters: &Counters,
    Resolvers {
        local,
        upstream,
        servers,
        mut network,
        v6,
    }: Resolvers,
    end: u64,
    pump: &thread::ScopedJoinHandle<'_, io::Result<()>>,
    automatic: Option<AutoOptions>,
    (panel, port_recovery): (Option<&Panel<'_>>, Option<usize>),
) -> io::Result<()> {
    #[cfg(not(feature = "desktop"))]
    let _ = port_recovery;
    #[cfg(feature = "desktop")]
    let mut access = panel.map(|p| p.access.lock().unwrap_or_else(|e| e.into_inner()));
    #[cfg(feature = "desktop")]
    struct DoctorSession(bool);
    #[cfg(feature = "desktop")]
    impl Drop for DoctorSession {
        fn drop(&mut self) {
            if self.0 {
                crate::doctor::session(false);
            }
        }
    }
    #[cfg(feature = "desktop")]
    let doctor_session = {
        if panel.is_some() {
            crate::doctor::session(true);
        }
        DoctorSession(panel.is_some())
    };
    if let Some(panel) = panel {
        let options = &panel.filters.routing;
        if options.game || !options.direct.is_empty() {
            worker.policy(crate::automatic::bridge::Change::Routing(options.clone()))?;
        }
    }
    network.policy.install();
    let controls = automatic.as_ref().is_some_and(|o| o.controls);
    let mut learning = automatic.map(|o| {
        learning::Learning::new(
            o.resolve,
            o.interval,
            servers.primary.clone(),
            panel.map(|p| p.peer_addresses),
        )
    });
    let routes = RwLock::new(learning::Routes::default());
    let dynamic = learning.is_some();
    let (send, requests) = mpsc::sync_channel(64);
    let (renew, renewals) = mpsc::sync_channel(64);
    let send = Arc::new(send);
    if let Some(policy) = &mut learning {
        policy.on_renew(renew);
        policy.on_lookup(
            panel.map(|p| p.fallback),
            panel.is_some_and(|p| p.filters.blocks(crate::routing::ADAPTER_CONTROL)),
        );
        // The controller must not keep its own request channel alive.
        let wake = Arc::downgrade(&send);
        policy.on_preflight(move || {
            if let Some(send) = wake.upgrade() {
                // A full queue already wakes the controller. Never block a worker.
                let _ = send.try_send(Request::PreflightReady);
            }
        });
    }
    if panel.is_none() {
        let input = send.clone();
        thread::Builder::new().spawn(move || {
            let mut cmd = String::new();
            loop {
                cmd.clear();
                let msg = match io::stdin().read_line(&mut cmd) {
                    Ok(0) | Err(_) => Request::Quit,
                    Ok(_) if cmd.trim().eq_ignore_ascii_case("q") => Request::Quit,
                    Ok(_) if cmd.trim().eq_ignore_ascii_case("s") => Request::Sample,
                    Ok(_) if controls && cmd.trim().eq_ignore_ascii_case("n") => {
                        Request::Control(false)
                    }
                    Ok(_) if controls && cmd.trim().eq_ignore_ascii_case("r") => {
                        Request::Control(true)
                    }
                    _ => continue,
                };
                let quit = matches!(msg, Request::Quit);
                if input.send(msg).is_err() || quit {
                    break;
                }
            }
        })?;
    }
    let stop = AtomicBool::new(false);
    let release = dynamic
        .then(|| -> io::Result<_> {
            let confirmed = Marker::open(crate::automatic::watchdog::NRPT_ACTIVE)?;
            let failed = Marker::open(crate::automatic::watchdog::NRPT_FAILED)?;
            if confirmed.signaled(0)? || failed.signaled(0)? {
                return Err(io::ErrorKind::InvalidData.into());
            }
            Ok((confirmed, failed))
        })
        .transpose()
        .map_err(super::cleanup_error)?;
    let probe = dynamic.then(|| dns::Probe::new(&local)).transpose()?;
    let ready = AtomicBool::new(!dynamic);
    thread::scope(|scope| {
        let cancel = &stop;
        let serving = &ready;
        let table = &routes;
        let resolver_servers = servers.clone();
        let resolver = scope.spawn(move || {
            let servers = resolver_servers;
            if dynamic {
                let empty = crate::tunnel::filters::Rules::default();
                return dns::forward(
                    (local, upstream),
                    cancel,
                    &servers,
                    (panel.map_or(&empty, |p| &p.filters), panel.map(|p| p.fallback)),
                    |name| {
                        let policy = decision::Policy {
                            managed: !crate::routing::route_allowed(name)
                                && !crate::routing::forced(name),
                            excluded: crate::routing::direct(name),
                            // Request fresh verification on demand, including names outside the warm set.
                            required: panel.is_some() && (crate::routing::forced(name) || crate::routing::saved(name)),
                            available: true,
                            learning: crate::routing::learning(),
                        };
                        policy.path(table.read().is_ok_and(|r| r.contains(name))) == decision::Path::Tunnel
                    },
                    |check| serving.load(Ordering::Acquire) && send.try_send(Request::Check(check)).is_ok(),
                    (v6, |check| serving.load(Ordering::Acquire) && send.try_send(Request::Family(check)).is_ok(), &renewals),
                );
            }
            dns::run(local, upstream, cancel, |ip, ttl| {
                let (ack, reply) = mpsc::sync_channel(1);
                send.try_send(Request::Address(ip, ttl, ack))
                    .map_err(|_| io::ErrorKind::BrokenPipe)?;
                reply
                    .recv_timeout(Duration::from_secs(2))
                    .map_err(|_| io::ErrorKind::TimedOut.into())
            })
        });
        #[cfg(feature = "desktop")]
        let mut auditor = None;
        let result = (|| {
            let mut pulse = 0;
            let effective = if let Some(probe) = &probe {
                let stopping = || panel.map_or_else(super::cancelled, |p| p.stop.load(Ordering::Acquire));
                let live = || {
                    awake(panel)?;
                    if stopping()
                        || stop.load(Ordering::Acquire)
                        || resolver.is_finished()
                        || pump.is_finished()
                    {
                        return Err(io::ErrorKind::Interrupted.into());
                    }
                    Ok(())
                };
                let current = || {
                    let changed = network.refresh(panel.is_some(), &servers)?;
                    #[cfg(feature = "desktop")]
                    if changed && let Some(access) = &mut access {
                        access.invalidate(Some(probe), network.ipv6_enabled, network.routes);
                    }
                    #[cfg(not(feature = "desktop"))]
                    let _ = changed;
                    Ok(())
                };
                let marker = Marker::open(crate::automatic::watchdog::NRPT_EFFECTIVE)
                    .map_err(readiness_error)?;
                pulse = activate_dns(
                    worker,
                    live,
                    current,
                    |effective| {
                        #[cfg(feature = "desktop")]
                        if effective {
                            crate::tunnel::events::current(
                                crate::tunnel::events::Event::DnsEffective,
                                1,
                            );
                        }
                        probe.ready()?;
                        #[cfg(feature = "desktop")]
                        if !effective {
                            crate::tunnel::events::current(
                                crate::tunnel::events::Event::DnsReady,
                                1,
                            );
                        }
                        #[cfg(not(feature = "desktop"))]
                        let _ = effective;
                        Ok(())
                    },
                    |timeout| marker.signaled(timeout),
                    now,
                )?;
                let lease = DnsLease::bind(marker)?;
                if stopping() { return Ok(()); }
                ready.store(true, Ordering::Release);
                Some(lease)
            } else {
                None
            };
            #[cfg(feature = "desktop")]
            if let (Some(panel), Some(access)) = (panel, access.as_mut()) {
                auditor = Some(crate::doctor::comparison::Auditor::open());
                access.activated(panel);
            }
            let mut check = 0;
            let mut published = false;
            let mut recheck = Recheck::default();
            let mut published_health = crate::routing::Connectivity::default();
            let mut published_readiness = None;
            #[cfg(feature = "desktop")]
            let mut seen_verified = false;
            let mut next_publish = 0;
            let mut publish_interval = 0;
            if panel.is_none() {
                println!(
                    "selective_ready=true dns=127.0.0.1:53 remaining_ms={} S=stats Q=exit",
                    end.saturating_sub(now())
                );
            }
            while now() < end {
                if panel.is_some_and(|p| p.stop.load(Ordering::Acquire)) {
                    break;
                }
                awake(panel)?;
                if worker.emergency_requested() {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                if resolver.is_finished() && panel.is_some() {
                    return Err(io::Error::other(DesktopIssue::Uncertain));
                }
                if resolver.is_finished() || pump.is_finished() {
                    return Err(io::Error::other("DNS or WireGuard pump terminated"));
                }
                if let Some(lease) = &effective
                    && recheck.paused(lease.require().is_ok(), now(), &ready)?
                {
                    // This is not a drain: keep the direct responder and the
                    // ordinary lease pulses, but admit no new route decisions.
                    published = false;
                    if now() >= pulse {
                        if panel.is_none() {
                            guard(end)?;
                        }
                        worker.renew()?;
                        pulse = now() + 300;
                    }
                    thread::sleep(Duration::from_millis(20));
                    continue;
                }
                #[cfg(feature = "desktop")]
                if let (Some(panel), Some(access), Some(auditor)) = (panel, access.as_mut(), auditor.as_ref()) {
                    access.tick(panel, worker, auditor)?;
                }
                if now() >= pulse {
                    if panel.is_none() {
                        guard(end)?;
                    }
                    let tick = worker.tick()?;
                    let interval = crate::routing::telemetry_ms();
                    if interval < publish_interval {
                        next_publish = 0;
                    }
                    publish_interval = interval;
                    let bytes = counters.bytes();
                    let health = learning.as_mut().map(|policy| policy.heartbeat(bytes)).unwrap_or_default();
                    #[cfg(feature = "desktop")]
                    if panel.is_some() && health.proof != published_health.proof && let Some(at) = health.proof {
                        crate::doctor::trace::tunnel(at);
                    }
                    if let (Some(p), Some(policy), Some(lease)) = (panel, &learning, &effective) {
                        // tick() acknowledges worker preferences, not effective DNS.
                        if lease.require().is_err() {
                            continue;
                        }
                        let readiness = (
                            policy.discord_policy(&p.filters.routing),
                            policy.policy_revision(),
                        );
                        if !published
                            || health != published_health
                            || published_readiness != Some(readiness)
                            || now() >= next_publish
                            || crate::routing::take_sample_request()
                        {
                        #[cfg(feature = "desktop")]
                        {
                            if !crate::routing::publish_connectivity(health, p.stop) {
                                pulse = now() + 300;
                                continue;
                            }
                            if !seen_verified && health.proven() {
                                if port_recovery.is_some_and(|port| port > 0) { crate::doctor::port_status("recovered"); }
                                seen_verified = true;
                            }
                        }
                        published = true;
                        published_health = health;
                        published_readiness = Some(readiness);
                        next_publish = now().saturating_add(interval);
                        let c = tick.bridge.ok_or(io::ErrorKind::InvalidData)?;
                        #[cfg(feature = "desktop")]
                        {
                            let d = &c[crate::automatic::bridge::DELIVERY..];
                            crate::doctor::trace::traffic([d[11], d[12], d[13], c[5], c[6], c[14], c[15]],
                                counters.packet_too_big(), dns::dns_v6_seen());
                        }
                        let [tx, rx] = bytes;
                        let [drops, errors, rekeys] = counters.health();
                        awake(panel)?;
                        if lease.require().is_err() {
                            published = false;
                            continue;
                        }
                        (p.publish)(Some(SessionStats {
                            health,
                            dns_ready: true,
                            dns_generation: lease.0,
                            discord_policy: readiness.0,
                            policy_revision: readiness.1,
                            rules: policy.active_count(),
                            tx,
                            rx,
                            direct_out: u64::from(c[DIRECT_OUT])
                                | (u64::from(c[DIRECT_OUT + 1]) << 32),
                            reconnects: counters.reconnects(),
                            peak_flows: c[13],
                            drops: drops.saturating_add(u64::from(c[8])),
                            ipc_errors: errors.saturating_add(u64::from(c[27])),
                            ipc_in_us: [c[18], c[19], c[20], c[11]],
                            udp: [c[3], c[4]],
                            oversize: [c[14], c[15]],
                            rekeys,
                        }));
                        }
                    }
                    pulse = now() + 300;
                }
                if now() >= check {
                    require_wiresock_closed()?;
                    if let Some(probe) = &probe {
                        let changed = network.refresh(panel.is_some(), &servers)?;
                        #[cfg(feature = "desktop")]
                        if let Some(access) = &mut access {
                            if changed {
                                access.invalidate(
                                    Some(probe),
                                    network.ipv6_enabled,
                                    network.routes,
                                );
                            } else if let Some(issue) = access.passive() {
                                return Err(io::Error::other(issue));
                            }
                        }
                        #[cfg(not(feature = "desktop"))]
                        let _ = changed;
                        probe
                            .heartbeat()
                            .map_err(|_| io::Error::other(DesktopIssue::Uncertain))?;
                    }
                    check = now() + 2000;
                }
                if let Some(policy) = &mut learning {
                    policy.tick(worker, &routes)?;
                }
                let delay = if learning.as_ref().is_some_and(learning::Learning::busy) {
                    5
                } else {
                    75
                };
                match requests.recv_timeout(Duration::from_millis(delay)) {
                    Ok(Request::Address(ip, ttl, ack)) => {
                        worker.allow(ip, ttl)?;
                        ack.send(()).map_err(|_| io::ErrorKind::BrokenPipe)?;
                    }
                    Ok(Request::PreflightReady) => (),
                    Ok(Request::Check(check)) => {
                        if let Some(policy) = &mut learning {
                            policy.dns(worker, check)?;
                        }
                    }
                    Ok(Request::Family(check)) => {
                        if let Some(policy) = &mut learning {
                            policy.dns6(worker, check)?;
                        }
                    }
                    Ok(Request::Control(recovery)) => {
                        if let Some(policy) = &mut learning {
                            policy.control(worker, recovery)?;
                        }
                    }
                    Ok(Request::Sample) => {
                        report(sample(worker)?);
                        counters.report();
                        if let Some(policy) = &learning {
                            policy.report();
                        }
                        println!("sample_complete");
                        pulse = now() + 300;
                    }
                    Ok(Request::Quit) => break,
                    Err(mpsc::RecvTimeoutError::Timeout) => (),
                    Err(_) => return Err(io::ErrorKind::BrokenPipe.into()),
                }
            }
            Ok(())
        })();
        // Stop publishing readiness before any potentially slow policy checks
        // or guardian waits. The responder stays alive until policy release.
        ready.store(false, Ordering::Release);
        if let Some(p) = panel { (p.publish)(None); }
        // The guardian can observe the same loss first. Preserve the reason
        // even when the final tick or the cleanup acknowledgement fails.
        #[cfg(feature = "desktop")]
        let result = result.map_err(|error| {
            let Some(panel) = panel else { return error };
            if panel.stop.load(Ordering::Acquire)
                || bridge::NetworkChanged::matches(&error)
                || panel.resumes.load(Ordering::Acquire) != panel.resume_at_start
            {
                return error;
            }
            let routes = crate::automatic::route_state();
            if network.routes.requires_restart(routes) {
                return error;
            }
            let cause = error
                .get_ref()
                .and_then(|e| e.downcast_ref::<DesktopIssue>())
                .copied();
            // No active measurements can supersede an uncertain ARM.
            if auditor.is_none() && cause == Some(DesktopIssue::DnsActivation) {
                return error;
            }
            let issue = cause
                .filter(|i| {
                    matches!(
                        i,
                        DesktopIssue::Access | DesktopIssue::HttpsAccess | DesktopIssue::Uncertain
                    )
                })
                .or_else(|| {
                    // Emergency stop or a lost worker reply can bypass the periodic check.
                    let adapters =
                        dns::physical::discover(routes.interface(false), routes.interface(true));
                    let changed = network.ipv6_enabled != adapters.ipv6_enabled
                        || !adapters.same_resolvers(&servers);
                    match network.routes.evidence(routes, changed, || {
                        access.as_ref().and_then(|a| a.interrupted())
                    }) {
                        Evidence::Current(issue) => issue,
                        Evidence::Restart | Evidence::Reset => None,
                    }
                });
            if let Some(issue) = issue {
                crate::doctor::trace::issue();
                panel.safety_stop.store(true, Ordering::Release);
                io::Error::other(issue)
            } else { error }
        });
        #[cfg(feature = "desktop")]
        drop(doctor_session);
        // Stop admission first; keep the loopback responder alive (direct
        // fallback only) until the guardian has removed the root policy.
        #[cfg(feature = "desktop")]
        if let Some(access) = &mut access {
            crate::routing::clear_connectivity();
            access.stop();
            drop(auditor);
        }
        drop(requests);
        drop(learning);
        let drain = if let Some((marker, failure)) = release {
            let drain = worker.drain_bridge();
            let removed = marker.confirm(failure);
            #[cfg(feature = "desktop")]
            if panel.is_some() { crate::doctor::trace::policy(removed.is_ok()); }
            drain.and(removed).map_err(super::cleanup_error)
        } else {
            Ok(())
        };
        stop.store(true, Ordering::Release);
        let dns_result = resolver.join().unwrap_or_else(|_| Err(io::Error::other("resolver panic")));
        let result = result.and(dns_result);
        if drain.is_err() {
            Err(super::cleanup_failed(result))
        } else {
            result
        }
    })
}

fn readiness_error(error: io::Error) -> io::Error {
    io::Error::new(error.kind(), DesktopIssue::DnsReadiness)
}

trait DnsWorker {
    fn emergency(&self) -> bool;
    fn arm(&mut self) -> io::Result<()>;
    fn renew(&mut self) -> io::Result<()>;
}

impl DnsWorker for Worker {
    fn emergency(&self) -> bool {
        self.emergency_requested()
    }
    fn arm(&mut self) -> io::Result<()> {
        self.arm_dns()
    }
    fn renew(&mut self) -> io::Result<()> {
        self.tick().map(drop)
    }
}

// The returned tick is the next worker renewal, not proof of effective DNS.
// Local probes and IPC can block. Revalidate the scoped path on both sides
// of readiness and at renewal cadence, never on every 20 ms wait.
fn activate_dns<W: DnsWorker>(
    worker: &mut W,
    live: impl Fn() -> io::Result<()>,
    mut current: impl FnMut() -> io::Result<()>,
    ready: impl Fn(bool) -> io::Result<()>,
    signaled: impl Fn(u32) -> io::Result<bool>,
    clock: impl Fn() -> u64,
) -> io::Result<u64> {
    let running = |worker: &W| -> io::Result<()> {
        live()?;
        if worker.emergency() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        Ok(())
    };
    running(worker)?;
    current()?;
    if signaled(0).map_err(readiness_error)? {
        return Err(io::Error::other(DesktopIssue::DnsReadiness));
    }
    ready(false).map_err(readiness_error)?;
    running(worker)?;
    current()?;
    running(worker)?;
    if signaled(0).map_err(readiness_error)? {
        return Err(io::Error::other(DesktopIssue::DnsReadiness));
    }
    // From the first byte of ARM an absent reply is an unknown write. Keep
    // this classification through cancellation, path changes and teardown.
    let mut arm = || -> io::Result<u64> {
        let deadline = clock() + LEASE;
        let pending = |worker: &W| -> io::Result<()> {
            running(worker)?;
            if clock() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            Ok(())
        };
        worker.arm()?;
        let mut pulse = 0;
        loop {
            pending(worker)?;
            if signaled(20)? {
                pending(worker)?;
                current()?;
                pending(worker)?;
                ready(true)?;
                pending(worker)?;
                current()?;
                pending(worker)?;
                // A notification during the local probe withdraws this
                // observation without authorizing another ARM.
                if signaled(0)? {
                    return Ok(pulse);
                }
            }
            if clock() >= pulse {
                pending(worker)?;
                current()?;
                pending(worker)?;
                pulse = clock() + 300;
                worker.renew()?;
            }
        }
    };
    arm().map_err(|e| io::Error::new(e.kind(), DesktopIssue::DnsActivation))
}

// A reset event revokes copied status immediately. Give the guardian one
// bounded window to certify a harmless edit without restarting the worker.
#[derive(Default)]
struct Recheck {
    deadline: Option<u64>,
}

impl Recheck {
    fn paused(&mut self, current: bool, now: u64, ready: &AtomicBool) -> io::Result<bool> {
        if self.deadline.is_some_and(|end| now >= end) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                DesktopIssue::DnsActivation,
            ));
        }
        if current {
            if self.deadline.take().is_some() {
                ready.store(true, Ordering::Release);
            }
        } else if self.deadline.is_none() {
            ready.store(false, Ordering::Release);
            self.deadline = Some(now.saturating_add(LEASE));
        }
        Ok(!current)
    }
}

// Stats are Copy. Keep the actual event here, not a borrowed raw handle or
// a name which a subsequent guardian may reuse. Only zero-time waits occur
// under this lock. Dropping the loop's lease revokes all outstanding copies.
struct DnsLease(u64);
static EFFECTIVE: Mutex<(u64, Option<Marker>)> = Mutex::new((0, None));

pub(in crate::automatic::split) fn dns_current(generation: u64) -> bool {
    let state = EFFECTIVE.lock().unwrap_or_else(|e| e.into_inner());
    state.0 == generation
        && state
            .1
            .as_ref()
            .is_some_and(|marker| marker.signaled(0).unwrap_or(false))
}

impl DnsLease {
    fn bind(marker: Marker) -> io::Result<Self> {
        let mut state = EFFECTIVE.lock().unwrap_or_else(|e| e.into_inner());
        if state.1.is_some() || !marker.signaled(0).unwrap_or(false) {
            return Err(io::Error::other(DesktopIssue::DnsActivation));
        }
        state.0 = state.0.wrapping_add(1);
        state.1 = Some(marker);
        Ok(Self(state.0))
    }

    fn require(&self) -> Result<(), DesktopIssue> {
        if dns_current(self.0) {
            Ok(())
        } else {
            Err(DesktopIssue::DnsActivation)
        }
    }
}

impl Drop for DnsLease {
    fn drop(&mut self) {
        EFFECTIVE.lock().unwrap_or_else(|e| e.into_inner()).1 = None;
    }
}

// Retain the specific guardian's event through teardown; another session's
// marker (or a handle disappearing on crash) cannot certify this rollback.
struct Marker(std::os::windows::io::OwnedHandle);

impl Marker {
    fn open(name: *const u16) -> io::Result<Self> {
        use std::os::windows::io::FromRawHandle;
        use windows_sys::Win32::System::Threading::OpenEventW;
        let handle = unsafe { OpenEventW(0x0010_0000, 0, name) };
        if handle.is_null() { return Err(io::Error::last_os_error()); }
        Ok(Self(unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(handle) }))
    }

    fn signaled(&self, timeout: u32) -> io::Result<bool> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::Threading::WaitForSingleObject;
        match unsafe { WaitForSingleObject(self.0.as_raw_handle(), timeout) } {
            0 => Ok(true),
            windows_sys::Win32::Foundation::WAIT_TIMEOUT => Ok(false),
            _ => Err(io::Error::last_os_error()),
        }
    }

    fn confirm(self, failure: Self) -> io::Result<()> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::{Foundation::WAIT_TIMEOUT, System::Threading::WaitForMultipleObjects};
        let events = [failure.0.as_raw_handle(), self.0.as_raw_handle()];
        let end = Instant::now() + RELEASE_LIMIT;
        match unsafe {
            WaitForMultipleObjects(2, events.as_ptr(), 0, RELEASE_LIMIT.as_millis() as u32)
        } {
            1 if Instant::now() < end => Ok(()),
            1 | WAIT_TIMEOUT => Err(io::ErrorKind::TimedOut.into()),
            0 => Err(io::Error::other("policy release unverified")),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

fn wait_policy_release() -> io::Result<()> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, ERROR_FILE_NOT_FOUND},
        System::Threading::OpenEventW,
    };
    let deadline = Instant::now() + RELEASE_LIMIT;
    loop {
        let h = unsafe {
            OpenEventW(
                0x0010_0000,
                0,
                crate::automatic::watchdog::NRPT_ACTIVE,
            )
        };
        if h.is_null() {
            let error = io::Error::last_os_error();
            return if error.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) {
                Ok(())
            } else {
                Err(error)
            };
        }
        unsafe {
            CloseHandle(h);
        }
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        thread::sleep(Duration::from_millis(40));
    }
}

pub fn tunnel_test(command: &str, options: &[String], resolve: Resolve) -> io::Result<()> {
    let (selective, endurance, automatic) = match (command, options) {
        ("tunnel-test", []) => (false, false, None),
        ("selective-test", []) => (true, false, None),
        ("selective-test", [flag]) if flag == "--endurance" => (true, true, None),
        ("auto-test", []) => (
            true,
            true,
            Some(AutoOptions {
                interval: None,
                controls: false,
                resolve,
            }),
        ),
        ("auto-test", [key, value, rest @ ..])
            if key == "--recheck-seconds"
                && (rest.is_empty() || matches!(rest,[flag] if flag=="--controls")) =>
        {
            let seconds = value
                .parse::<u64>()
                .ok()
                .filter(|n| (3..=300).contains(n))
                .ok_or(io::ErrorKind::InvalidInput)?;
            (
                true,
                true,
                Some(AutoOptions {
                    interval: Some(seconds * 1000),
                    controls: !rest.is_empty(),
                    resolve,
                }),
            )
        }
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    run(selective, endurance, automatic, resolve, None, 0)
}

#[derive(Debug)]
struct PortReconnect;
impl std::fmt::Display for PortReconnect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("tunnel health check failed")
    }
}
impl std::error::Error for PortReconnect {}

#[derive(Debug)]
struct PortHandshake;
impl std::fmt::Display for PortHandshake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WARP UDP handshake failed")
    }
}
impl std::error::Error for PortHandshake {}

#[cfg(feature = "desktop")]
fn is_port_error<T: std::error::Error + 'static>(error: &io::Error) -> bool {
    error.get_ref().is_some_and(|cause| cause.is::<T>())
}

#[cfg(feature = "desktop")]
pub struct Desktop<'a> {
    pub target: crate::tunnel::profiles::Target,
    pub port: usize,
    pub resolve: Resolve,
    pub peer_addresses: ResolveAll,
    pub fallback: dns::Fallback,
    pub prewarm: fn(),
    pub stop: &'a AtomicBool,
    pub resumes: &'a AtomicU64,
    pub publish: &'a (dyn Fn(Option<SessionStats>) + Sync),
}

#[cfg(feature = "desktop")]
pub fn desktop_ready() -> io::Result<()> {
    require_wiresock_closed()?;
    launch::prepare(true, true)?;
    crate::routing::readiness()?;
    crate::tunnel::filters::Rules::load()?;
    crate::automatic::service_health()
}

#[cfg(feature = "desktop")]
pub fn cleanup_ready() -> io::Result<()> {
    wait_policy_release()?;
    super::divert::require_absent()?;
    crate::automatic::nrpt::require_clear()
}

#[cfg(feature = "desktop")]
pub fn reconcile() -> io::Result<()> {
    wait_policy_release()?;
    // The service's worker lock, not driver visibility, establishes DNS
    // ownership. Keep the driver precondition for a subsequent trial.
    crate::automatic::repair_dns()?;
    super::divert::require_absent()
}

#[cfg(feature = "desktop")]
pub fn run_desktop(attempt: Desktop<'_>) -> io::Result<()> {
    let Desktop { target, port, resolve, peer_addresses, fallback, prewarm, stop, resumes, publish } = attempt;
    crate::routing::reload()?;
    let panel = Panel {
        target, filters: crate::tunnel::filters::Rules::load()?, stop, resumes,
        safety_stop: AtomicBool::new(false),
        access: std::sync::Mutex::new(access::Check::new()),
        routes: crate::automatic::route_state(),
        resume_at_start: resumes.load(Ordering::Acquire), peer_addresses, fallback, prewarm, publish,
    };
    crate::routing::clear_connectivity();
    let options = AutoOptions { interval: None, controls: false, resolve };
    let result = run(true, false, Some(options), resolve, Some(&panel), port);
    // Only re-measure after authenticated worker and DNS teardown. A late
    // manual stop or an interface change invalidates attribution.
    let result = result.map_err(|error| {
        if panel.safety_stop.load(Ordering::Acquire)
            && error.get_ref().and_then(|e| e.downcast_ref::<DesktopIssue>()) == Some(&DesktopIssue::Uncertain) {
            let mut check = panel.access.lock().unwrap_or_else(|e| e.into_inner());
            check.stop();
            io::Error::other(check.restored(&panel, || stop.load(Ordering::Acquire)))
        } else { error }
    });
    crate::routing::network_changed();
    crate::routing::clear_connectivity();
    result.map_err(|e| {
        if panel.safety_stop.load(Ordering::Acquire)
            && e.get_ref().and_then(|e| e.downcast_ref::<DesktopIssue>()) == Some(&DesktopIssue::Cleanup) {
            io::Error::other(DesktopIssue::RollbackUnconfirmed)
        } else if is_port_error::<PortHandshake>(&e) || is_port_error::<PortReconnect>(&e) {
            crate::doctor::port_status(if port == 3 { "failed" } else { "trying" });
            io::Error::new(io::ErrorKind::TimedOut, DesktopIssue::Port)
        } else if bridge::NetworkChanged::matches(&e) {
            io::Error::new(io::ErrorKind::NetworkUnreachable, DesktopIssue::Network)
        } else { e }
    })
}

fn run(
    selective: bool,
    endurance: bool,
    automatic: Option<AutoOptions>,
    resolve: Resolve,
    panel: Option<&Panel<'_>>,
    port: usize,
) -> io::Result<()> {
    if !standard_user() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let cancelled = || panel.map_or_else(super::cancelled, |p| p.stop.load(Ordering::Acquire));
    if cancelled() {
        return Ok(());
    }
    require_wiresock_closed()?;
    let local = selective
        .then(crate::tunnel::dns::bind)
        .transpose()
        .inspect_err(|e| eprintln!("loopback_bind_failed={e} NRPT=not_attempted"))?;
    #[cfg(feature = "desktop")]
    if panel.is_some() && local.is_some() {
        crate::tunnel::events::current(crate::tunnel::events::Event::DnsBound, 1);
    }
    let servers = if automatic.is_some() {
        let servers = probe::servers();
        #[cfg(feature = "desktop")]
        if let Some(p) = panel {
            crate::doctor::trace::network(servers.ipv6_enabled, p.routes.available(true));
            if !p.routes.available(false) && p.routes.available(true) {
                return Err(io::Error::new(
                    io::ErrorKind::NetworkUnreachable,
                    DesktopIssue::Ipv4Required,
                ));
            }
        }
        if servers.primary.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NetworkUnreachable,
                DesktopIssue::PhysicalDns,
            ));
        }
        Arc::new(servers)
    } else {
        Arc::default()
    };
    let mut local = local
        .map(|listener| -> io::Result<_> {
            #[cfg(feature = "desktop")]
            let routes = panel.map_or_else(snapshot, |p| p.routes);
            #[cfg(not(feature = "desktop"))]
            let routes = snapshot();
            let policy = crate::routing::Scope::sample(panel.is_some())?;
            Ok((
                listener,
                Network {
                    policy,
                    routes,
                    ipv6_enabled: servers.ipv6_enabled,
                },
            ))
        })
        .transpose()?;
    let _locks = launch::prepare(true, true)?;
    let _handler = panel.is_none().then(console::handler).transpose()?;
    #[cfg(feature = "desktop")]
    if let (Some(p), Some((_, network))) = (panel, &local) {
        p.access.lock().unwrap_or_else(|e| e.into_inner()).start(
            p,
            servers.clone(),
            &network.policy,
        );
    }
    let mut profile = if let Some(desktop) = panel {
        #[cfg(feature = "desktop")]
        let profile = crate::tunnel::profiles::load_target(desktop.target, desktop.peer_addresses)?;
        #[cfg(not(feature = "desktop"))]
        let profile = crate::tunnel::profiles::load(desktop.peer_addresses)?;
        profile
    } else {
        let path = std::env::var_os("ROUTELEAP_TUNNEL_PROFILE").ok_or(io::ErrorKind::NotFound)?;
        let config = TunnelConfig::load(Path::new(&path), |name| resolve(name).map(Into::into))?;
        if config.endpoint().port() != 2408 {
            return Err(io::ErrorKind::Unsupported.into());
        }
        config
    };
    let original_endpoint = profile.endpoint();
    let compatible = profile.warp_port(port);
    if panel.is_some() && !compatible {
        #[cfg(feature = "desktop")]
        crate::doctor::port_status("manual");
        if port != 0 {
            return Err(io::Error::other("Automatic port recovery is unavailable for this profile"));
        }
    }
    if cancelled() {
        return Ok(());
    }
    let mut targets = [Ipv4Addr::UNSPECIFIED; 4];
    let control = if selective {
        Ipv4Addr::UNSPECIFIED
    } else {
        for (target, name) in targets.iter_mut().zip(HOSTS) {
            *target = resolve(name)?;
        }
        let control = resolve("example.com")?;
        if targets.contains(&control)
            || targets
                .iter()
                .any(|ip| super::super::super::DOH_V4.contains(ip))
        {
            return Err(io::Error::other("overlapping probe destinations"));
        }
        control
    };
    let start = Instant::now();
    let (mut tunnel, mut spec, dns) = match bridge::prepare(&profile, targets, Duration::from_secs(8), &cancelled) {
        Err(e) if compatible && matches!(e.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::ConnectionReset |
            io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionAborted |
            io::ErrorKind::NotConnected | io::ErrorKind::NetworkUnreachable |
            io::ErrorKind::HostUnreachable) => return Err(io::Error::other(PortHandshake)),
        other => other?,
    };
    spec.automatic = automatic.is_some();
    if spec.automatic {
        awake(panel)?;
        if let Some((_, network)) = &mut local {
            let changed = network.refresh(panel.is_some(), &servers)?;
            #[cfg(feature = "desktop")]
            if changed && let Some(p) = panel {
                p.access
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .invalidate(None, network.ipv6_enabled, network.routes);
            }
            #[cfg(not(feature = "desktop"))]
            let _ = changed;
        }
        let server = servers
            .ready(cancelled)
            .map_err(|e| io::Error::new(e.kind(), DesktopIssue::PhysicalDns))?;
        #[cfg(feature = "desktop")]
        if panel.is_some() {
            crate::doctor::trace::prepared_dns(server.is_v6(), spec.tunnel6.is_some());
        }
        #[cfg(not(feature = "desktop"))]
        let _ = server;
    }
    #[cfg(feature = "desktop")]
    if let (Some(p), Some((_, network))) = (panel, &mut local) {
        let mut access = p.access.lock().unwrap_or_else(|e| e.into_inner());
        access.prepared(&cancelled);
        if cancelled() { return Ok(()); }
        awake(panel)?;
        if network.refresh(true, &servers)? {
            access.invalidate(None, network.ipv6_enabled, network.routes);
        }
        require_wiresock_closed()?;
    }
    if panel.is_some() {
        crate::doctor::ipv6_support(spec.tunnel6.is_some());
    }
    if panel.is_none() {
        println!(
            "UDP/{} handshake={:?} keepalive={}s; Ctrl+C / Ctrl+Alt+F10",
            profile.endpoint().port(),
            start.elapsed(),
            profile.keepalive_secs().unwrap_or(25)
        );
    }
    let mut trial = Trial::new(60, 15, true)?;
    trial.bridge = Some(spec);
    trial.temporary = true;
    if cancelled() {
        return Ok(());
    }
    trial.deadline = match (selective, endurance) {
        (true, _) if panel.is_some() => u64::MAX,
        (true, true) => now() + crate::automatic::safety::ENDURANCE_MS,
        (true, false) => now() + 240_000,
        (false, _) => now() + 60_000,
    };
    let counters = Counters::default();
    let result = session(trial, &cancelled, |worker| {
        #[cfg(feature = "desktop")]
        if panel.is_some() {
            crate::tunnel::events::current(crate::tunnel::events::Event::WorkerReady, 1);
        }
        require_wiresock_closed()?;
        let mut pipe = worker.data.take().ok_or(io::ErrorKind::BrokenPipe)?;
        let stop = AtomicBool::new(false);
        let invalidated = AtomicBool::new(false);
        let revalidate = || {
            let Some(panel) = panel else { return Ok(true) };
            if !invalidated.swap(true, Ordering::AcqRel) {
                crate::routing::network_changed();
            }
            (panel.prewarm)();
            #[cfg(feature = "desktop")]
            let refreshed = crate::tunnel::profiles::load_target(panel.target, panel.peer_addresses)?;
            #[cfg(not(feature = "desktop"))]
            let refreshed = crate::tunnel::profiles::load(panel.peer_addresses)?;
            let same = refreshed.endpoint() == original_endpoint;
            if same {
                invalidated.store(false, Ordering::Release);
            }
            Ok(same)
        };
        let result = thread::scope(|scope| {
            let pump = scope.spawn(|| {
                let result = bridge::run(
                    &mut tunnel, &mut pipe, spec, &stop, &counters,
                    panel.map(|p| (p.resumes, p.resume_at_start)), &revalidate,
                );
                if panel.is_some() && result.as_ref().is_err_and(bridge::NetworkChanged::matches)
                    && !invalidated.swap(true, Ordering::AcqRel) {
                    crate::routing::network_changed();
                }
                result
            });
            struct Halt<'a>(&'a AtomicBool);
            impl Drop for Halt<'_> {
                fn drop(&mut self) {
                    self.0.store(true, Ordering::Release);
                }
            }
            let halt = Halt(&stop);
            let probes = if let Some((local, network)) = local {
                selective_session(
                    worker,
                    &counters,
                    Resolvers {
                        local,
                        upstream: dns,
                        servers,
                        network,
                        v6: spec.tunnel6.is_some(),
                    },
                    trial.deadline - 2000,
                    &pump,
                    automatic,
                    (panel, compatible.then_some(port)),
                )
            } else {
                measure(worker, &counters, spec, dns, control, trial.deadline - 1000)
            };
            drop(halt);
            let pump_result = pump.join()
                .unwrap_or_else(|_| Err(io::Error::other("tunnel pump failed")));
            if probes.as_ref().is_err_and(|e| {
                e.get_ref().is_some_and(|c| {
                    c.is::<DesktopIssue>() || c.is::<super::super::IncompleteCleanup>()
                })
            }) {
                return probes;
            }
            if worker.emergency_requested() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            if cancelled() { return Ok(()); }
            pump_result?;
            if !compatible && probes.as_ref().is_err_and(|e| e.get_ref().is_some_and(|c| c.is::<PortReconnect>())) {
                return Err(io::ErrorKind::TimedOut.into());
            }
            probes
        });
        if panel.is_none() {
            let [received, max_us, overflow] = pipe.metrics();
            let [p50, p95, p99, slow, backlog, read] = pipe.latency_report();
            println!(
                "ipc_out={received} ipc_out_max_us={max_us} ipc_in_overflow={overflow} ipc_out_p50_us={p50} ipc_out_p95_us={p95} ipc_out_p99_us={p99} ipc_out_gt10ms={slow} ipc_out_backlog_slow={backlog} ipc_out_read_slow={read}"
            );
        }
        // Keep the channel alive until FINISH has reached the worker.
        worker.data = Some(pipe);
        result
    });
    // Automatic mode holds the exact release handles from before ARM
    // through confirmation. Only the non-automatic trial needs a name wait.
    let incomplete = result.as_ref().is_err_and(|e| {
        e.get_ref().is_some_and(|source| {
            source.is::<super::super::IncompleteCleanup>()
                || source.downcast_ref::<DesktopIssue>() == Some(&DesktopIssue::Cleanup)
        })
    });
    if selective && !incomplete {
        if !spec.automatic && wait_policy_release().is_err() {
            return Err(super::cleanup_failed(result));
        }
        #[cfg(feature = "desktop")]
        if panel.is_some() {
            crate::tunnel::events::current(crate::tunnel::events::Event::Cleanup, 1);
        }
    }
    if panel.is_none() {
        counters.report();
    }
    result.map(drop)
}
