// SPDX-License-Identifier: AGPL-3.0-only
//! One foreground comparison. The controller launches one system curl per
//! request. Only a matching, observed reset admits a segmented follow-up.
use super::super::{
    Stats, divert, launch, standard_user,
    supervisor::{Worker, now},
    watchdog,
};
use super::{HOSTS, Strategy, Trial, cancelled, console};
use std::{
    io::{self, Write},
    net::Ipv4Addr,
    os::windows::io::AsRawHandle,
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Copy)]
pub enum Outcome {
    Http(u16),
    Reset(&'static str),
    Timeout(&'static str),
    Refused(&'static str),
    Stop(&'static str),
}

pub struct Probes {
    pub resolve: fn(&str) -> io::Result<Ipv4Addr>,
    pub head: fn(&str, Ipv4Addr) -> Outcome,
}

fn guard(end: u64) -> io::Result<()> {
    if cancelled() {
        return Err(io::ErrorKind::Interrupted.into());
    }
    if now() >= end {
        return Err(io::ErrorKind::TimedOut.into());
    }
    watchdog::require_network(true)
}

// Keep heartbeat and cancellation on the foreground controller. The probe
// cannot initiate a second connection or keep the packet worker alive.
fn bounded<T: Send + 'static>(
    end: u64,
    mut worker: Option<&mut Worker>,
    request: impl FnOnce() -> T + Send + 'static,
) -> io::Result<T> {
    guard(end)?;
    let until = end.min(now() + 8000);
    let (send, recv) = mpsc::sync_channel(1);
    thread::Builder::new().spawn(move || {
        if !cancelled() && now() < until {
            let _ = send.send(request());
        }
    })?;
    loop {
        guard(until)?;
        let wait = Duration::from_millis(until.saturating_sub(now()).min(150));
        match recv.recv_timeout(wait) {
            Ok(value) => {
                guard(until)?;
                return Ok(value);
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if let Some(w) = worker.as_deref_mut() {
                    w.tick()?;
                }
            }
        }
    }
}

fn control(probes: &Probes, ip: Ipv4Addr, end: u64) -> io::Result<()> {
    let head = probes.head;
    let result = bounded(end, None, move || head("example.com", ip))?;
    println!("control={result:?}");
    match result {
        Outcome::Http(200..=299) => Ok(()),
        _ => Err(io::Error::other("connectivity control failed")),
    }
}

fn restored(temporary: bool, since: Instant) -> io::Result<()> {
    if !temporary {
        return Ok(());
    }
    // The guardian closes the job first, then holds its original SCM handle
    // through the final REFLECT check. Never issue an unscoped stop by name.
    loop {
        match divert::require_absent() {
            Ok(()) => {
                println!("WinDivert=absent device=absent");
                return Ok(());
            }
            Err(e)
                if (e.kind() == io::ErrorKind::AlreadyExists || e.raw_os_error() == Some(1072))
                    && since.elapsed() < Duration::from_secs(5) =>
            {
                thread::sleep(Duration::from_millis(50))
            }
            Err(e) => {
                eprintln!(
                    "WinDivert rollback unverified; no forced stop / Geri dönüş doğrulanamadı"
                );
                return Err(e);
            }
        }
    }
}

fn cleanup_error(_: io::Error) -> io::Error {
    io::Error::other(super::DesktopIssue::Cleanup)
}

fn cleanup_failed<T>(result: io::Result<T>) -> io::Error {
    match result {
        Ok(_) => io::Error::other(super::DesktopIssue::Cleanup),
        Err(e)
            if e.get_ref()
                .is_some_and(|cause| cause.is::<super::IncompleteCleanup>()) =>
        {
            e
        }
        Err(e) => io::Error::other(super::IncompleteCleanup(e)),
    }
}

fn session(trial: Trial, cancel: &dyn Fn() -> bool, work: impl FnOnce(&mut Worker) -> io::Result<()>) -> io::Result<Stats> {
    guard(trial.deadline)?;
    let mut worker = match Worker::start(Some(trial), cancel) {
        Ok(worker) => worker,
        Err(error) => {
            eprintln!("worker_start_failed={error}");
            if restored(trial.temporary, Instant::now()).is_err() {
                return Err(cleanup_failed::<()>(Err(error)));
            }
            return Err(error);
        }
    };
    if trial.bridge.is_some() {
        println!("WinDivertOpen=ok outbound_ipv4_filter=verified");
    } else {
        println!("WinDivertOpen=ok passive_filters=verified");
    }
    let result = work(&mut worker);
    let emergency = trial.bridge.is_some() && worker.emergency_requested();
    let stop = Instant::now();
    let terminal = worker
        .sample(true)
        .inspect_err(|e| eprintln!("worker_stop_failed={e}"));
    let exited = worker.wait_for_exit();
    let drained = terminal.as_ref().is_ok_and(|r| r.finished);
    #[cfg(feature = "desktop")]
    if trial.bridge.is_some_and(|spec| spec.automatic) {
        crate::doctor::trace::worker(exited, drained);
    }
    println!("worker_exited={exited} drained_and_wfp_released={drained}");
    if restored(trial.temporary, stop).is_err() || !exited || !drained {
        return Err(cleanup_failed(result));
    }
    let report = terminal.map_err(cleanup_error)?;
    if let Some(counts) = report.stats.bridge {
        tunnel::report(counts);
        println!("WinDivert_WFP_remaining=0");
    }
    // Only a signaled guardian event AND the verified terminal frame above
    // distinguish cooperative cancellation from an unexpected pipe failure.
    match result {
        Err(e)
            if emergency
                && e.get_ref().is_none()
                && matches!(
                    e.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::BrokenPipe
                ) =>
        {
            println!("emergency_stop=true");
        }
        other => other.inspect_err(|e| eprintln!("probe_failed={e}"))?,
    }
    Ok(report.stats)
}

// Hold the URL back until the worker has acknowledged the process identity.
// Direct requests only, without curlrc, redirects or certificate exceptions.
fn curl_head(
    name: &str,
    ip: Ipv4Addr,
    end: u64,
    selected: Option<(&mut Worker, u8, u8)>,
) -> io::Result<(i32, String)> {
    curl_request(name, ip, end, selected, "%{http_code}")
}

fn curl_request(
    name: &str,
    ip: Ipv4Addr,
    end: u64,
    mut selected: Option<(&mut Worker, u8, u8)>,
    write_out: &str,
) -> io::Result<(i32, String)> {
    use windows_sys::Win32::{
        Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT},
        System::Threading::WaitForSingleObject,
        UI::Shell::FOLDERID_System,
    };
    guard(end)?;
    let mut child = Command::new(crate::paths::folder(&FOLDERID_System)?.join("curl.exe"))
        .args([
            "-q",
            "-sS",
            "--noproxy",
            "*",
            "-I",
            "--max-time",
            "8",
            "--resolve",
            &format!("{name}:443:{ip}"),
            "-o",
            "NUL",
            "-w",
            write_out,
            "--config",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let run = (|| -> io::Result<()> {
        if let Some((worker, host, attempt)) = &mut selected
            && *host != 0
        {
            worker.select(*host, ip, child.id(), *attempt)?;
        }
        guard(end)?;
        writeln!(child.stdin.take().unwrap(), "url = \"https://{name}/\"")?;
        loop {
            guard(end)?;
            match unsafe { WaitForSingleObject(child.as_raw_handle(), 150) } {
                WAIT_OBJECT_0 => return Ok(()),
                WAIT_TIMEOUT => {
                    if let Some((worker, _, _)) = &mut selected {
                        worker.tick()?;
                    }
                }
                _ => return Err(io::Error::last_os_error()),
            }
        }
    })();
    if let Err(error) = run {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }
    let output = child.wait_with_output()?;
    let code = output.status.code().ok_or(io::ErrorKind::Interrupted)?;
    let result = if code == 0 {
        format!("HTTP/{}", String::from_utf8_lossy(&output.stdout).trim())
    } else {
        String::from_utf8_lossy(&output.stderr).trim().to_owned()
    };
    Ok((code, result))
}

fn target(
    worker: &mut Worker,
    strategy: Strategy,
    mask: u8,
    name: &'static str,
    ip: Ipv4Addr,
    end: u64,
) -> io::Result<()> {
    let mut expected = [0u32; 2];
    let steps = std::iter::once(None).chain(strategy.layouts().iter().copied().map(Some));
    for (attempt, step) in steps.enumerate() {
        let (code, result) = curl_head(name, ip, end, Some((worker, mask, attempt as u8)))?;
        // A receive can trail the socket completion. A missing batch is
        // inconclusive, never a reason to repeat a direct request.
        thread::sleep(Duration::from_millis(150));
        let stats = worker.tick()?;
        let [received, two, three] = stats.packets;
        let hops = stats
            .reset_hops
            .map(|[syn, rst]| (syn, rst, i16::from(syn) - i16::from(rst)));
        let (mode, count) = match step {
            None => ("direct-observed", 0),
            Some(layout) => {
                expected[layout.count() - 2] += 1;
                (layout.label(), layout.count())
            }
        };
        let submitted = [two, three] == expected;
        let segments = submitted.then_some(count);
        println!(
            "host={name} mode={mode} curl={code} result={result:?} segments={segments:?} observer_received={received} split2={two} split3={three} syn_rst_delta={hops:?}"
        );
        if matches!(code, 51 | 58 | 60 | 77 | 83 | 90 | 91) {
            return Err(io::Error::other("curl certificate verification failed"));
        }
        if !submitted || !matches!(code, 35 | 56) || stats.pending == 0 {
            break;
        }
    }
    Ok(())
}

#[path = "tunnel.rs"]
mod tunnel;
pub(super) use tunnel::dns_current;
pub use tunnel::tunnel_test;
#[cfg(feature = "desktop")]
pub use tunnel::{Desktop, cleanup_ready, desktop_ready, reconcile, run_desktop};

pub fn compare(args: &[String], probes: Probes) -> io::Result<()> {
    let temporary = args.first().is_some_and(|s| s == "--temporary-driver");
    let args = &args[usize::from(temporary)..];
    let (strategy, args) = match args {
        [flag, rest @ ..] if flag == "--disorder" => (Strategy::Disorder, rest),
        _ => (Strategy::Ordered, args),
    };
    if matches!(args, [arg] if arg == "--check") {
        for layout in strategy.layouts() {
            println!("mode={} segments={}", layout.label(), layout.count());
        }
        println!(
            "build=dev-live helper_pin_configured={} driver_access=not_attempted",
            launch::live_pin().is_ok()
        );
        return Ok(());
    }
    let mut trial = Trial::parse(args, true)?;
    trial.temporary = temporary;
    trial.strategy = strategy;
    if !standard_user() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    // Keep the approved files locked across both phases.
    let installation = launch::prepare(true, temporary)?;
    println!(
        "controller={} helper={}",
        installation.panel.display(),
        installation.exe.display()
    );
    if temporary {
        println!(
            "Geçici WinDivert / Temporary WinDivert: WinDivertOpen → WinDivertClose. Yalnız bu çalıştırmaya ait, paylaşılmayan hizmet durdurulur / Stop only the exclusively owned service."
        );
    }
    for host in HOSTS {
        if trial.accepts(host.as_bytes()) {
            println!("target={host}");
        }
    }
    println!(
        "TCP/443 · example.com · Cloudflare DoH · Ctrl+C / Ctrl+Alt+F10 · 90 s max\nTüm uygulamalardan TCP açılışları görülebilir / TCP openings across applications may be visible."
    );
    println!(
        "Pasif kontrol / Passive control: example.com + 2 s max. Split limit: {} s.",
        trial.seconds
    );
    let _handler = console::handler()?;
    let end = now() + 90_000;
    let resolve = probes.resolve;
    let mut targets = Vec::with_capacity(trial.hosts.count_ones() as usize);
    for (i, name) in HOSTS.into_iter().enumerate() {
        if trial.accepts(name.as_bytes()) {
            let ip = bounded(end - 13_000, None, move || resolve(name))??;
            println!("host={name} ipv4={ip}");
            targets.push((1 << i, name, ip));
        }
    }
    for &(_, name, ip) in &targets {
        let (code, result) = curl_head(name, ip, end - 13_000, None)?;
        println!("host={name} mode=off curl={code} result={result}");
    }
    let reference = bounded(end - 5000, None, move || resolve("example.com"))??;
    control(&probes, reference, end - 5000)?;
    let mut passive = Trial::new(30, 0, true)?;
    passive.temporary = temporary;
    passive.deadline = (now() + 30_000).min(end - 5000);
    let stats = session(passive, &cancelled, |worker| {
        let head = probes.head;
        let response = bounded(passive.deadline, Some(worker), move || {
            head("example.com", reference)
        })?;
        if !matches!(response, Outcome::Http(200)) {
            return Err(io::Error::other("passive connectivity control failed"));
        }
        let until = now() + 2000;
        while now() < until {
            guard(passive.deadline)?;
            thread::sleep(Duration::from_millis(200));
            if worker.tick()?.packets[0] > 0 {
                break;
            }
        }
        Ok(())
    })?;
    println!("passive_received={}", stats.packets[0]);
    if stats.packets[0] == 0 || stats.packets[1..] != [0, 0] {
        return Err(io::Error::other("passive receive not established"));
    }
    control(&probes, reference, end - 5000)?;
    if trial.hosts == 0 {
        return Ok(());
    }
    trial.deadline = (now() + u64::from(trial.seconds) * 1000).min(end - 13_000);
    let result = session(trial, &cancelled, |worker| {
        for (mask, name, ip) in targets {
            guard(trial.deadline)?;
            target(worker, strategy, mask, name, ip, trial.deadline - 1000)?;
        }
        Ok(())
    });
    let check = control(&probes, reference, end);
    result?;
    check
}
