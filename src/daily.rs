// SPDX-License-Identifier: AGPL-3.0-only
//! The UI never owns the driver, the DNS listener or any private key.
use crate::{automatic, doh, paths, startup as login};
use std::{
    io,
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread::{self, JoinHandle},
};
use windows_sys::Win32::UI::Shell::FOLDERID_ProgramFiles;

static RESUMES: AtomicU64 = AtomicU64::new(0);

pub(crate) fn resumed() {
    RESUMES.fetch_add(1, Ordering::AcqRel);
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum State {
    #[default]
    Off,
    Starting,
    Active,
    Stopping,
    Failed,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Snapshot {
    pub state: State,
    pub error: Option<io::ErrorKind>,
    pub failure: Failure,
    pub session: automatic::split::SessionStats,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Failure {
    #[default]
    Other,
    WireSock,
    Nrpt,
    Busy,
    Helper,
    Protocol,
    Driver,
}

pub(crate) fn classify(error: &io::Error) -> Failure {
    let message = error.to_string().to_ascii_lowercase();
    if error.raw_os_error() == Some(1306) {
        Failure::Protocol
    } else if message.contains("wiresock") {
        Failure::WireSock
    } else if message.contains("nrpt") || message.contains("dns policy") {
        Failure::Nrpt
    } else if message.contains("busy") {
        Failure::Busy
    } else if message.contains("helper") || message.contains("routeleap service") || error.raw_os_error() == Some(1060) {
        Failure::Helper
    } else if message.contains("driver") || message.contains("windivert") {
        Failure::Driver
    } else if error.kind() == io::ErrorKind::AlreadyExists {
        Failure::Busy
    } else {
        Failure::Other
    }
}

#[derive(Default)]
struct Connection {
    stop: AtomicBool,
    stats: Mutex<Snapshot>,
}

#[derive(Default)]
pub(crate) struct Engine {
    worker: Option<JoinHandle<io::Result<()>>>,
    connection: Arc<Connection>,
}

fn peer_addresses(host: &str) -> io::Result<Vec<IpAddr>> {
    Ok(doh::lookup_v4(host)?.addresses)
}

fn resolve(host: &str) -> io::Result<Ipv4Addr> {
    peer_addresses(host)?
        .into_iter()
        .find_map(|ip| match ip {
            IpAddr::V4(v4) if !automatic::known_block_page(ip) => Some(v4),
            _ => None,
        })
        .ok_or(io::ErrorKind::AddrNotAvailable.into())
}

impl Connection {
    fn stats(&self) -> std::sync::MutexGuard<'_, Snapshot> {
        self.stats.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn run(&self) -> io::Result<()> {
        automatic::split::run_desktop(resolve, peer_addresses, doh::fallback, doh::prewarm, &self.stop, &RESUMES, &|session| {
            let mut view = self.stats();
            if !self.stop.load(Ordering::Acquire) {
                *view = Snapshot {
                    state: if session.is_some() { State::Active } else { State::Starting },
                    session: session.unwrap_or_default(),
                    error: None,
                    failure: Failure::Other,
                };
            }
        })
    }
}

impl Engine {
    pub(crate) fn start(&mut self) -> io::Result<()> {
        self.snapshot();
        if self.worker.is_some() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        doh::prewarm();
        let connection = Arc::new(Connection::default());
        connection.stats().state = State::Starting;
        let session = connection.clone();
        self.worker = Some(
            thread::Builder::new()
                .name("routeleap-session".into())
                .spawn(move || session.run())?,
        );
        self.connection = connection;
        Ok(())
    }

    pub(crate) fn stop(&mut self) {
        if self.worker.is_some() {
            self.connection.stop.store(true, Ordering::Release);
            self.connection.stats().state = State::Stopping;
        }
    }

    pub(crate) fn snapshot(&mut self) -> Snapshot {
        if self.worker.as_ref().is_some_and(JoinHandle::is_finished) {
            let outcome = self
                .worker
                .take()
                .unwrap()
                .join()
                .unwrap_or_else(|_| Err(io::ErrorKind::Other.into()));
            let mut view = self.connection.stats();
            view.session.rules = 0;
            if let Err(error) = outcome {
                view.error = Some(error.kind());
                view.failure = classify(&error);
            } else {
                view.error = None;
                view.failure = Failure::Other;
            }
            view.state = if view.error.is_some() {
                State::Failed
            } else {
                State::Off
            };
        }
        *self.connection.stats()
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.stop();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

pub(crate) fn startup(enabled: Option<bool>) -> io::Result<bool> {
    let installed = paths::folder(&FOLDERID_ProgramFiles)?
        .join("RouteLeap")
        .join("RouteLeap.exe");
    if !std::env::current_exe()?
        .as_os_str()
        .eq_ignore_ascii_case(installed.as_os_str())
    {
        return if enabled.is_some() {
            Err(io::ErrorKind::PermissionDenied.into())
        } else {
            Ok(false)
        };
    }
    let action = match enabled {
        Some(true) => "on",
        Some(false) => "off",
        None => "status",
    };
    Ok(login::automatic(action, &installed)? == login::Status::Automatic)
}
