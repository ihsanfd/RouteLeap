// SPDX-License-Identifier: AGPL-3.0-only
use super::{Launch, State, io, presentation::idle, w};
use std::{os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle}, ptr::null};
use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent, WaitForSingleObject};

// Open the per-session inbox *before* racing for the instance mutex. The
// winner therefore retains even a request sent before CreateWindowExW. An
// event carries no profile, flags or authority to override startup policy.
pub(super) struct Inbox {
    panel: OwnedHandle,
    connect: OwnedHandle,
    login: OwnedHandle,
    resume: OwnedHandle,
}

fn signal(name: *const u16) -> io::Result<OwnedHandle> {
    let handle = unsafe { CreateEventW(null(), 0, 0, name) };
    if handle.is_null() { return Err(io::Error::last_os_error()); }
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

impl Inbox {

    pub(super) fn open() -> io::Result<Self> {
        Ok(Self {
            panel: signal(w!("Local\\RouteLeapDailyShow"))?,
            connect: signal(w!("Local\\RouteLeapDailyConnect"))?,
            login: signal(w!("Local\\RouteLeapDailyLogin"))?,
            resume: signal(w!("Local\\RouteLeapDailyResume"))?,
        })
    }

    fn event(&self, launch: Launch) -> &OwnedHandle {
        match launch {
            Launch::Panel => &self.panel,
            Launch::Connect => &self.connect,
            Launch::Login => &self.login,
            Launch::Resume => &self.resume,
        }
    }

    pub(super) fn forward(&self, launch: Launch) -> io::Result<()> {
        if unsafe { SetEvent(self.event(launch).as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(super) fn take(&self, launch: Launch) -> bool {
        unsafe { WaitForSingleObject(self.event(launch).as_raw_handle(), 0) == 0 }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Request {
    Show,
    Ensure,
    Connect,
    FirstConnection,
}

impl Launch {
    pub(crate) fn startup(argument: &str) -> Self {
        if argument == "recover-panel" { return Self::Resume; }
        super::logon::issue();
        Self::Login
    }

    pub(super) fn background(self) -> bool {
        matches!(self, Self::Login | Self::Resume)
    }

    pub(super) fn request(self, state: State, has_profile: bool) -> Request {
        match self {
            // Re-evaluate persisted intent in Engine even if profiles.dat is
            // not yet accessible. Never turn a delayed login into a click.
            Self::Login | Self::Resume => Request::Ensure,
            Self::Connect if idle(state) && !has_profile => Request::FirstConnection,
            Self::Connect if idle(state) => Request::Connect,
            Self::Panel | Self::Connect => Request::Show,
        }
    }
}
