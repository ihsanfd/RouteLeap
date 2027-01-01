// SPDX-License-Identifier: AGPL-3.0-only
//! Conservative, transient ownership snapshots. An inconclusive lookup permits no change.
use std::{
    cell::RefCell,
    ffi::c_void,
    mem::size_of,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
};
use windows_sys::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, FILETIME, HANDLE, WAIT_TIMEOUT},
    NetworkManagement::IpHelper::{
        GetCurrentThreadCompartmentId, GetDefaultCompartmentId, GetExtendedTcpTable,
        GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_UDP6ROW_OWNER_PID,
        MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_CONNECTIONS, UDP_TABLE_OWNER_PID,
    },
    Networking::WinSock::{AF_INET, AF_INET6},
    Security::{
        GetTokenInformation, TOKEN_QUERY, TOKEN_STATISTICS, TokenElevation,
        TokenSessionId, TokenStatistics,
    },
    Storage::FileSystem::SYNCHRONIZE,
    System::Threading::{
        GetCurrentProcess, GetCurrentProcessId, GetProcessTimes, OpenProcess, OpenProcessToken,
        PROCESS_QUERY_LIMITED_INFORMATION, WaitForSingleObject,
    },
};

use super::{
    packet::Tuple,
    snapshot::{rows, unique},
};

const MAX_TABLE: usize = 1024 * 1024;
thread_local! {
    static SCRATCH: RefCell<Vec<u32>> = RefCell::new(vec![0; 1024]);
}

fn port(raw: u32) -> u16 {
    u16::from_be(raw as u16)
}

// These four MIB owner records contain only plain integers/byte arrays.
// Bound each row by the returned byte count before reading the C layout.
macro_rules! mib {
    ($kind:ty, $data:expr, $bytes:expr) => {
        rows($data, $bytes, size_of::<$kind>())?
            .map(|words| unsafe { words.as_ptr().cast::<$kind>().read_unaligned() })
    };
}

fn table<R>(udp: bool, family: u16, parse: impl FnOnce(&[u32], usize) -> Option<R>) -> Option<R> {
    SCRATCH.with(|scratch| {
        let mut scratch = scratch.try_borrow_mut().ok()?;
        for _ in 0..3 {
            let mut size = (scratch.len() * 4) as u32;
            let result = unsafe {
                if udp {
                    GetExtendedUdpTable(
                        scratch.as_mut_ptr().cast::<c_void>(),
                        &mut size,
                        0,
                        family as u32,
                        UDP_TABLE_OWNER_PID,
                        0,
                    )
                } else {
                    GetExtendedTcpTable(
                        scratch.as_mut_ptr().cast::<c_void>(),
                        &mut size,
                        0,
                        family as u32,
                        TCP_TABLE_OWNER_PID_CONNECTIONS,
                        0,
                    )
                }
            };
            match result {
                0 => return parse(&scratch, size as usize),
                ERROR_INSUFFICIENT_BUFFER
                    if (size as usize) <= MAX_TABLE && size as usize > scratch.len() * 4 =>
                {
                    scratch.resize((size as usize).div_ceil(4), 0);
                }
                _ => return None,
            }
        }
        None
    })
}

fn tcp(tuple: Tuple) -> Option<u32> {
    let mut found = None;
    match (tuple.local, tuple.remote) {
        (SocketAddr::V4(local), SocketAddr::V4(remote)) => {
            table(false, AF_INET, |data, bytes| {
                for row in mib!(MIB_TCPROW_OWNER_PID, data, bytes) {
                    if row.dwLocalAddr.to_ne_bytes() == local.ip().octets()
                        && row.dwRemoteAddr.to_ne_bytes() == remote.ip().octets()
                        && port(row.dwLocalPort) == local.port()
                        && port(row.dwRemotePort) == remote.port()
                    {
                        unique(&mut found, row.dwOwningPid)?;
                    }
                }
                Some(())
            })?;
        }
        (SocketAddr::V6(local), SocketAddr::V6(remote)) => {
            table(false, AF_INET6, |data, bytes| {
                for row in mib!(MIB_TCP6ROW_OWNER_PID, data, bytes) {
                    if row.ucLocalAddr == local.ip().octets()
                        && row.ucRemoteAddr == remote.ip().octets()
                        && row.dwLocalScopeId == local.scope_id()
                        && row.dwRemoteScopeId == remote.scope_id()
                        && port(row.dwLocalPort) == local.port()
                        && port(row.dwRemotePort) == remote.port()
                    {
                        unique(&mut found, row.dwOwningPid)?;
                    }
                }
                Some(())
            })?;
        }
        _ => return None,
    }
    found
}

enum UdpBinding {
    Vacant,
    Owned(u32),
}

fn udp_source(local: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(addr) = local
        && let Some(ip) = addr.ip().to_ipv4_mapped()
    {
        return (ip, addr.port()).into();
    }
    local
}

// Only sockets capable of using this source compete for a port. An
// inconclusive snapshot must not be mistaken for a vacant socket either.
fn udp_row(
    local: SocketAddr,
    addr: IpAddr,
    scope: u32,
    pid: u32,
    found: &mut Option<u32>,
) -> Option<()> {
    let candidate = match (local, addr) {
        (SocketAddr::V4(local), IpAddr::V4(ip)) => ip.is_unspecified() || ip == *local.ip(),
        (SocketAddr::V4(local), IpAddr::V6(ip)) => {
            // IP Helper does not expose IPV6_V6ONLY. A wildcard could also
            // own this IPv4 datagram, even when a native IPv4 row exists.
            if ip.is_unspecified() {
                return None;
            }
            match ip.to_ipv4_mapped() {
                Some(mapped) if mapped.is_unspecified() => return None,
                Some(mapped) => mapped == *local.ip(),
                None => false,
            }
        }
        (SocketAddr::V6(_), IpAddr::V4(_)) => false,
        (SocketAddr::V6(local), IpAddr::V6(ip)) => {
            (ip.is_unspecified() || ip == *local.ip()) && (scope == 0 || scope == local.scope_id())
        }
    };
    if candidate {
        unique(found, pid)?;
    }
    Some(())
}

fn udp(tuple: Tuple) -> Option<UdpBinding> {
    let local = udp_source(tuple.local);
    let mut found = None;
    // Native IPv6 cannot originate on an AF_INET socket.
    if local.is_ipv4() {
        table(true, AF_INET, |data, bytes| {
            for row in mib!(MIB_UDPROW_OWNER_PID, data, bytes) {
                if port(row.dwLocalPort) == local.port() {
                    let addr = std::net::Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
                    udp_row(local, addr.into(), 0, row.dwOwningPid, &mut found)?;
                }
            }
            Some(())
        })?;
    }
    table(true, AF_INET6, |data, bytes| {
        for row in mib!(MIB_UDP6ROW_OWNER_PID, data, bytes) {
            if port(row.dwLocalPort) == local.port() {
                let addr = Ipv6Addr::from(row.ucLocalAddr);
                udp_row(
                    local,
                    addr.into(),
                    row.dwLocalScopeId,
                    row.dwOwningPid,
                    &mut found,
                )?;
            }
        }
        Some(())
    })?;
    Some(found.map_or(UdpBinding::Vacant, UdpBinding::Owned))
}

// Only used after an inconclusive identity check. A failed or ambiguous
// snapshot is not evidence of a closed socket, nor can this grant access.
pub(super) fn udp_unbound(tuple: Tuple) -> bool {
    matches!(udp(tuple), Some(UdpBinding::Vacant))
}

fn owner(tuple: Tuple) -> Option<u32> {
    match tuple.protocol {
        6 => tcp(tuple),
        17 => match udp(tuple)? {
            UdpBinding::Owned(pid) => Some(pid),
            UdpBinding::Vacant => None,
        },
        _ => None,
    }
}

type Logon = (u32, i32);
static PANEL_LOGON: std::sync::OnceLock<Logon> = std::sync::OnceLock::new();
static PANEL_SESSION: std::sync::OnceLock<u32> = std::sync::OnceLock::new();

// A packet worker serves a single controller session. Preferences can only
// narrow routing and are immutable once received.
#[cfg(feature = "dev-live")]
static ROUTING: std::sync::OnceLock<super::bridge::Routing> = std::sync::OnceLock::new();

#[cfg(feature = "dev-live")]
pub(super) fn set_routing(rules: super::bridge::Routing) -> std::io::Result<()> {
    ROUTING.set(rules).map_err(|_| std::io::ErrorKind::AlreadyExists.into())
}

fn token(process: HANDLE) -> Option<OwnedHandle> {
    let mut raw = std::ptr::null_mut();
    unsafe {
        if OpenProcessToken(process, TOKEN_QUERY, &mut raw) == 0 {
            return None;
        }
        Some(OwnedHandle::from_raw_handle(raw))
    }
}

// Only fixed-size plain Win32 token information structures are used here.
fn information<T: Default>(token: &OwnedHandle, class: i32) -> Option<T> {
    let mut value = T::default();
    let mut returned = 0;
    let size = size_of::<T>() as u32;
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            class,
            (&raw mut value).cast(),
            size,
            &mut returned,
        )
    };
    (ok != 0 && returned == size).then_some(value)
}

fn authentication(token: &OwnedHandle) -> Option<Logon> {
    let id = information::<TOKEN_STATISTICS>(token, TokenStatistics)?.AuthenticationId;
    Some((id.LowPart, id.HighPart))
}

pub(super) fn service_identity() -> bool {
    use windows_sys::Win32::Security::{IsWellKnownSid, TOKEN_USER, TokenUser, WinLocalSystemSid};
    let Some(current) = token(unsafe { GetCurrentProcess() }) else { return false };
    if information::<u32>(&current, TokenSessionId) != Some(0) {
        return false;
    }
    // TOKEN_USER and the SID share the returned, pointer-aligned buffer.
    let mut user = [0usize; 32];
    let mut size = 0;
    unsafe {
        GetTokenInformation(current.as_raw_handle(), TokenUser, user.as_mut_ptr().cast(),
            size_of_val(&user) as u32, &mut size) != 0
            && size as usize >= size_of::<TOKEN_USER>()
            && IsWellKnownSid((*user.as_ptr().cast::<TOKEN_USER>()).User.Sid, WinLocalSystemSid) != 0
    }
}

pub(super) fn standard_panel() -> Option<u32> {
    interactive_session(unsafe { GetCurrentProcess() })
}

// Setup may update *only* the shell user's Stop decision under impersonation.
// Never substitute the approving administrator's token or a Session 0 token.
#[cfg(feature = "desktop")]
pub(crate) fn shell_storage(base: &std::path::Path) -> Option<()> {
    use windows_sys::Win32::{
        Security::{SecurityImpersonation, TokenImpersonationLevel, TOKEN_IMPERSONATE},
        System::Threading::{GetCurrentThread, OpenThreadToken},
        UI::{Shell::FOLDERID_LocalAppData, WindowsAndMessaging::{GetShellWindow, GetWindowThreadProcessId}},
    };
    let mut raw = std::ptr::null_mut();
    if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY | TOKEN_IMPERSONATE, 1, &mut raw) } == 0 {
        return None;
    }
    let user = unsafe { OwnedHandle::from_raw_handle(raw) };
    let session = interactive(information(&user, TokenSessionId)?, information(&user, TokenElevation)?)?;
    if information::<i32>(&user, TokenImpersonationLevel)? < SecurityImpersonation
        || session != information::<u32>(&token(unsafe { GetCurrentProcess() })?, TokenSessionId)? {
        return None;
    }
    let mut pid = 0;
    let shell = unsafe { GetShellWindow() };
    if shell.is_null() || unsafe { GetWindowThreadProcessId(shell, &mut pid) } == 0 || pid == 0 { return None; }
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() { return None; }
    let process = unsafe { OwnedHandle::from_raw_handle(process) };
    if interactive_session(process.as_raw_handle())? != session
        || authentication(&token(process.as_raw_handle())?)? != authentication(&user)? { return None; }
    (crate::paths::folder_for(&FOLDERID_LocalAppData, user.as_raw_handle()).ok()? == base).then_some(())
}

fn interactive(session: u32, elevated: u32) -> Option<u32> {
    (session != 0 && elevated == 0).then_some(session)
}


pub(super) fn interactive_session(process: HANDLE) -> Option<u32> {
    let panel = token(process)?;
    let session = information::<u32>(&panel, TokenSessionId)?;
    interactive(session, information::<u32>(&panel, TokenElevation)?)
}

// The worker runs in Session 0. Use the broker-authenticated panel logon,
// never SYSTEM or the administrator who approved setup.
pub(super) fn bind_panel(process: HANDLE) -> Option<()> {
    let session = interactive_session(process)?;
    PANEL_SESSION.set(session).ok()?;
    PANEL_LOGON.set(authentication(&token(process)?)?).ok()
}

pub(super) fn creation(process: HANDLE) -> Option<u64> {
    unsafe {
        let (mut created, mut exited, mut kernel, mut user) = (
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
        );
        if GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user) == 0 {
            return None;
        }
        let value = (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
        (value != 0).then_some(value)
    }
}

// The authenticated controller holds curl at stdin until this check completes.
pub(super) fn probe(pid: u32) -> Option<(u32, u64)> {
    use std::{ffi::OsString, os::windows::ffi::OsStringExt};
    use windows_sys::Win32::{
        System::Threading::QueryFullProcessImageNameW, UI::Shell::FOLDERID_System,
    };
    let expected = crate::paths::folder(&FOLDERID_System)
        .ok()?
        .join("curl.exe");
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid) };
    if raw.is_null() {
        return None;
    }
    let _process = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut image = [0u16; 1024];
    let mut len = image.len() as u32;
    if unsafe { QueryFullProcessImageNameW(raw, 0, image.as_mut_ptr(), &mut len) } == 0
        || !OsString::from_wide(&image[..len as usize]).eq_ignore_ascii_case(expected.as_os_str())
        || authentication(&token(raw)?)? != *PANEL_LOGON.get()?
        || unsafe { WaitForSingleObject(raw, 0) } != WAIT_TIMEOUT
    {
        return None;
    }
    Some((pid, creation(raw)?))
}

// Retain only handles to already authenticated processes. An executable path
// identifies a group while it is running, never a future occupant of that path.
#[cfg(feature = "dev-live")]
struct Member {
    path: u64,
    pid: u32,
    started: u64,
    id: u64,
    name: String,
    digest: Option<[u8; 32]>,
    root: Option<[u8; 32]>,
    process: OwnedHandle,
}

#[cfg(feature = "dev-live")]
impl Member {
    fn alive(&self) -> bool {
        unsafe { WaitForSingleObject(self.process.as_raw_handle(), 0) == WAIT_TIMEOUT }
    }
}

#[cfg(feature = "dev-live")]
thread_local! {
    // Evidence and flow admission run on the same serial packet loop.
    static MEMBERS: RefCell<Vec<Member>> = const { RefCell::new(Vec::new()) };
    static NEXT_ID: std::cell::Cell<u64> = const { std::cell::Cell::new(1) };
    static EXCEPTIONS: RefCell<std::collections::HashSet<String>> = RefCell::new(std::collections::HashSet::new());
    static EXACT_EXCEPTIONS: RefCell<std::collections::HashSet<[u8; 32]>> = RefCell::new(std::collections::HashSet::new());
    static MANUAL: RefCell<std::collections::HashSet<[u8; 32]>> = RefCell::new(std::collections::HashSet::new());
    static LEARNED: RefCell<std::collections::HashSet<[u8; 32]>> = RefCell::new(std::collections::HashSet::new());
}

#[cfg(feature = "dev-live")]
pub(in crate::automatic) fn clear_app_rules() {
    MANUAL.with_borrow_mut(|apps| apps.clear());
    LEARNED.with_borrow_mut(|apps| apps.clear());
}

#[cfg(feature = "dev-live")]
pub(in crate::automatic) fn set_app_rule(
    hash: [u8; 32],
    rule: Option<crate::routing::AppRule>,
) -> Vec<u64> {
    use crate::routing::AppRule;
    for (rules, kind) in [(&MANUAL, AppRule::Manual), (&LEARNED, AppRule::Learned)] {
        rules.with_borrow_mut(|apps| {
            if rule == Some(kind) {
                apps.insert(hash);
            } else {
                apps.remove(&hash);
            }
        });
    }
    MEMBERS.with_borrow(|members| members.iter()
        .filter(|m| m.digest == Some(hash)).map(|m| m.id).collect())
}

#[cfg(feature = "dev-live")]
fn digest_blocked(digest: Option<[u8; 32]>) -> bool {
    EXACT_EXCEPTIONS.with_borrow(|exceptions|
        digest.map_or(!exceptions.is_empty(), |hash| exceptions.contains(&hash)))
}

#[cfg(feature = "dev-live")]
pub(in crate::automatic) fn exact_exception(hash: [u8; 32], blocked: bool) -> Vec<u64> {
    EXACT_EXCEPTIONS.with_borrow_mut(|exceptions| {
        if blocked { exceptions.insert(hash); } else { exceptions.remove(&hash); }
    });
    if !blocked { return Vec::new(); }
    MEMBERS.with_borrow_mut(|members| {
        let ids = members.iter().filter(|m| m.digest == Some(hash)).map(|m| m.id).collect();
        members.retain(|m| m.digest != Some(hash));
        ids
    })
}

#[cfg(feature = "dev-live")]
pub(in crate::automatic) fn observation_identity(identity: (u32, u64, u32), digest: [u8; 32]) -> Option<bool> {
    use std::{ffi::OsString, os::windows::ffi::OsStringExt};
    use windows_sys::Win32::System::Threading::QueryFullProcessImageNameW;
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, identity.0) };
    if raw.is_null() { return None; }
    let process = unsafe { OwnedHandle::from_raw_handle(raw) };
    let handle = process.as_raw_handle();
    let process_token = token(handle)?;
    if creation(handle)? != identity.1 || authentication(&process_token)? != *PANEL_LOGON.get()?
        || information::<u32>(&process_token, TokenSessionId)? != *PANEL_SESSION.get()?
        || unsafe { WaitForSingleObject(handle, 0) } != WAIT_TIMEOUT
        || unsafe { GetCurrentThreadCompartmentId() } != identity.2
    { return None; }
    let mut image = [0u16; 32768];
    let mut len = image.len() as u32;
    if unsafe { QueryFullProcessImageNameW(handle, 0, image.as_mut_ptr(), &mut len) } == 0 { return None; }
    let path = OsString::from_wide(&image[..len as usize]);
    let result = crate::routing::app_installation(std::path::Path::new(&path)).ok()?.1 == digest;
    if creation(handle)? != identity.1 || authentication(&token(handle)?)? != *PANEL_LOGON.get()?
        || unsafe { WaitForSingleObject(handle, 0) } != WAIT_TIMEOUT {
        return None;
    }
    Some(result)
}

#[cfg(feature = "dev-live")]
pub(in crate::automatic) fn observation_running(digest: [u8; 32], tag: u64) -> (Option<(u32, u64, u32)>, bool) {
    use windows_sys::Win32::{
        Foundation::{INVALID_HANDLE_VALUE, GetLastError, ERROR_NO_MORE_FILES},
        System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, Process32FirstW, Process32NextW,
            PROCESSENTRY32W, TH32CS_SNAPPROCESS},
    };
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if raw == INVALID_HANDLE_VALUE { return (None, true); }
    let snapshot = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
    let mut uncertain = false;
    let mut found = None;
    let mut count = 0;
    let mut ok = unsafe { Process32FirstW(snapshot.as_raw_handle(), &mut entry) };
    while ok != 0 && count < 65536 {
        count += 1;
        let end = entry.szExeFile.iter().position(|&c| c == 0).unwrap_or(entry.szExeFile.len());
        let name = String::from_utf16_lossy(&entry.szExeFile[..end]).to_lowercase();
        if super::bridge::image_tag(&name) == tag {
            let pid = entry.th32ProcessID;
            let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid) };
            if raw.is_null() { uncertain = true; }
            else {
                let process = unsafe { OwnedHandle::from_raw_handle(raw) };
                if let Some(started) = creation(process.as_raw_handle()) {
                    let who = (pid, started, unsafe { GetCurrentThreadCompartmentId() });
                    match observation_identity(who, digest) {
                        Some(true) if found.is_none() => found = Some(who),
                        Some(false) => (),
                        _ => uncertain = true,
                    }
                } else { uncertain = true; }
            }
        }
        ok = unsafe { Process32NextW(snapshot.as_raw_handle(), &mut entry) };
    }
    if count == 65536 || unsafe { GetLastError() } != ERROR_NO_MORE_FILES { uncertain = true; }
    (found, uncertain)
}

#[cfg(feature = "dev-live")]
pub(in crate::automatic) fn app_identity(app: u64) -> Option<(String, [u8; 32], Option<[u8; 32]>)> {
    MEMBERS.with_borrow(|members| members.iter()
        .find(|m| m.id == app && m.alive() && m.digest.is_some())
        .map(|m| (m.name.clone(), m.digest.unwrap(), m.root)))
}

#[cfg(feature = "dev-live")]
pub(in crate::automatic) fn evidence_member(app: u64) -> bool {
    MEMBERS.with_borrow(|members| {
        members
            .iter()
            .any(|m| m.id == app && m.digest.is_some() && m.alive())
    })
}

#[cfg(feature = "dev-live")]
pub(in crate::automatic) fn has_manual_apps() -> bool {
    MANUAL.with_borrow(|apps| !apps.is_empty())
}

#[cfg(feature = "dev-live")]
pub(in crate::automatic) fn app_rule(app: u64) -> Option<crate::routing::AppRule> {
    use crate::routing::AppRule;
    if app == 0 || (!has_manual_apps() && LEARNED.with_borrow(|apps| apps.is_empty())) {
        return None;
    }
    MEMBERS.with_borrow(|members| {
        members.iter().find_map(|member| {
            if member.id != app || !member.alive() {
                return None;
            }
            let hash = member.digest?;
            if MANUAL.with_borrow(|apps| apps.contains(&hash)) {
                Some(AppRule::Manual)
            } else {
                LEARNED
                    .with_borrow(|apps| apps.contains(&hash))
                    .then_some(AppRule::Learned)
            }
        })
    })
}

#[cfg(feature = "dev-live")]
pub(in crate::automatic) fn manual_selected(app: u64) -> bool {
    app_rule(app) == Some(crate::routing::AppRule::Manual)
}

#[cfg(feature = "dev-live")]
pub(in crate::automatic) fn prune_apps(associations: &mut Vec<(u64, super::bridge::SlotMask)>) {
    MEMBERS.with_borrow_mut(|members| {
        members.retain(Member::alive);
        associations.retain(|(id, _)| members.iter().any(|m| m.id == *id));
    });
}

#[cfg(feature = "dev-live")]
pub(in crate::automatic) fn app_exception(name: String, blocked: bool) -> Vec<u64> {
    EXCEPTIONS.with_borrow_mut(|exceptions| {
        if blocked { exceptions.insert(name.clone()); } else { exceptions.remove(&name); }
    });
    if !blocked { return Vec::new(); }
    MEMBERS.with_borrow_mut(|members| {
        let ids = members.iter().filter(|m| m.name == name).map(|m| m.id).collect();
        members.retain(|m| m.name != name);
        ids
    })
}

// Zero means no application-wide authority. A browser may use an exact
// acknowledged DNS alias but visits cannot promote it to an app-wide rule.
#[cfg(feature = "dev-live")]
fn site_only(name: &str, system: bool, selected: bool, game: bool) -> bool {
    system || (!selected && (game || matches!(name,
        "chrome.exe" | "msedge.exe" | "firefox.exe" | "brave.exe" | "opera.exe"
        | "vivaldi.exe" | "iexplore.exe" | "msedgewebview2.exe" | "webviewhost.exe"
        | "webview2.exe" | "curl.exe" | "powershell.exe" | "pwsh.exe" | "cmd.exe"
        | "wscript.exe" | "cscript.exe")))
}


#[cfg(feature = "dev-live")]
pub(in crate::automatic) fn application(identity: (u32, u64, u32)) -> Option<u64> {
    use std::{
        ffi::OsString,
        hash::BuildHasher,
        os::windows::ffi::OsStringExt,
    };
    use windows_sys::Win32::{
        System::Threading::QueryFullProcessImageNameW, UI::Shell::FOLDERID_Windows,
    };

    static HASHER: std::sync::LazyLock<std::collections::hash_map::RandomState> =
        std::sync::LazyLock::new(Default::default);
    let raw = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
            0,
            identity.0,
        )
    };
    if raw.is_null() {
        return None;
    }
    let process = unsafe { OwnedHandle::from_raw_handle(raw) };
    let handle = process.as_raw_handle();
    let image = || {
        let mut buffer = [0u16; 32768];
        let mut len = buffer.len() as u32;
        (unsafe { QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut len) } != 0)
            .then(|| OsString::from_wide(&buffer[..len as usize]))
    };
    if unsafe { WaitForSingleObject(handle, 0) } != WAIT_TIMEOUT
        || creation(handle) != Some(identity.1)
        || authentication(&token(handle)?)? != *PANEL_LOGON.get()?
        || unsafe { GetCurrentThreadCompartmentId() } != identity.2
    {
        return None;
    }
    let path = image()?;
    let pathbuf = std::path::Path::new(&path);
    if !pathbuf.is_absolute() {
        return None;
    }
    let name = pathbuf.file_name()?.to_string_lossy().to_lowercase();
    let routing = ROUTING.get();
    if routing.is_some_and(|rules| rules.direct.contains(&name))
        || EXCEPTIONS.with_borrow(|exceptions| exceptions.contains(&name)) {
        return None;
    }
    let windows = crate::paths::folder(&FOLDERID_Windows).ok()?;
    let normalized = path.to_string_lossy().to_lowercase();
    let system = windows.as_os_str().to_string_lossy().to_lowercase();
    let system_image = normalized == system
        || normalized
            .strip_prefix(&system)
            .is_some_and(|rest| rest.starts_with('\\'));
    if image()?.ne(&path)
        || authentication(&token(handle)?)? != *PANEL_LOGON.get()?
        || creation(handle) != Some(identity.1)
        || unsafe { WaitForSingleObject(handle, 0) } != WAIT_TIMEOUT
        || unsafe { GetCurrentThreadCompartmentId() } != identity.2
    {
        return None;
    }
    let installation = crate::routing::app_installation(pathbuf).ok()
        .filter(|(canonical_name, _, _)| canonical_name == &name);
    let digest = installation.as_ref().map(|(_, hash, _)| *hash);
    let root = installation.and_then(|(_, _, root)| root);
    if digest_blocked(digest) {
        return None;
    }
    let selected = digest.is_some_and(|hash| MANUAL.with_borrow(|apps| apps.contains(&hash)));
    if site_only(&name, system_image, selected, routing.is_some_and(|rules| rules.game)) {
        return Some(0);
    }
    let path = HASHER.hash_one(&normalized);
    MEMBERS.with_borrow_mut(|members| {
        if let Some(m) = members.iter().find(|m| {
            m.pid == identity.0 && m.started == identity.1 && m.path == path
        }) {
            return Some(m.id);
        }
        members.retain(Member::alive);
        if members.len() >= super::bridge::SLOTS {
            return Some(0);
        }
        let id = members.iter().find(|m| m.path == path && digest.is_some() && m.digest == digest).map(|m| m.id)
            .unwrap_or_else(|| {
                let generation = NEXT_ID.get();
                NEXT_ID.set(generation.wrapping_add(1).max(1));
                HASHER.hash_one((path, generation)).max(1)
            });
        members.push(Member { path, pid: identity.0, started: identity.1, id, name, digest, root, process });
        Some(id)
    })
}

#[cfg(feature = "dev-live")]
pub(super) fn discord(identity: (u32, u64, u32)) -> bool {
    use std::{ffi::OsString, os::windows::ffi::OsStringExt};
    use windows_sys::Win32::{
        System::Threading::QueryFullProcessImageNameW, UI::Shell::FOLDERID_LocalAppData,
    };

    let Some(root) = crate::paths::folder(&FOLDERID_LocalAppData)
        .ok()
        .map(|p| p.join("Discord"))
    else {
        return false;
    };
    let raw = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
            0,
            identity.0,
        )
    };
    if raw.is_null() {
        return false;
    }
    let process = unsafe { OwnedHandle::from_raw_handle(raw) };
    let handle = process.as_raw_handle();
    let mut image = [0u16; 32768];
    let mut len = image.len() as u32;
    if unsafe { WaitForSingleObject(handle, 0) } != WAIT_TIMEOUT
        || creation(handle) != Some(identity.1)
        || unsafe { QueryFullProcessImageNameW(handle, 0, image.as_mut_ptr(), &mut len) } == 0
    {
        return false;
    }
    let image = std::path::PathBuf::from(OsString::from_wide(&image[..len as usize]));
    let Some(parent) = image.parent() else {
        return false;
    };
    let Some(name) = image.file_name() else {
        return false;
    };
    let direct = parent.as_os_str().eq_ignore_ascii_case(root.as_os_str())
        && name.eq_ignore_ascii_case("Update.exe");
    let versioned = parent
        .parent()
        .is_some_and(|p| p.as_os_str().eq_ignore_ascii_case(root.as_os_str()))
        && parent
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|s| {
                s.get(..4)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("app-"))
                    && s[4..]
                        .split('.')
                        .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
            })
        && name.eq_ignore_ascii_case("Discord.exe");
    (direct || versioned)
        && token(handle).and_then(|t| authentication(&t)) == PANEL_LOGON.get().copied()
        && PANEL_LOGON.get().is_some()
        && creation(handle) == Some(identity.1)
        && unsafe { WaitForSingleObject(handle, 0) } == WAIT_TIMEOUT
}


pub(super) fn identify(tuple: Tuple) -> Option<(u32, u64, u32)> {
    unsafe {
        // IP Helper owner rows do not carry compartment IDs. Restrict to the
        // ordinary default compartment rather than asserting an unknown one.
        let compartment = GetCurrentThreadCompartmentId();
        if compartment == 0 || compartment != GetDefaultCompartmentId() {
            return None;
        }
        let pid = owner(tuple)?;
        if pid <= 4 || pid == GetCurrentProcessId() {
            return None;
        }
        let raw = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid);
        if raw.is_null() {
            return None;
        }
        let process = OwnedHandle::from_raw_handle(raw);
        let handle = process.as_raw_handle();
        if WaitForSingleObject(handle, 0) != WAIT_TIMEOUT {
            return None;
        }
        let started = creation(handle)?;
        let process_token = token(handle)?;
        if authentication(&process_token)? != *PANEL_LOGON.get()?
            || information::<u32>(&process_token, TokenSessionId)? != *PANEL_SESSION.get()? {
            return None;
        }
        // Hold the original process open and require a second consistent table
        // snapshot while it is still alive, preventing PID reuse across lookup.
        if owner(tuple)? != pid
            || creation(handle)? != started
            || WaitForSingleObject(handle, 0) != WAIT_TIMEOUT
            || GetCurrentThreadCompartmentId() != compartment
        {
            return None;
        }
        Some((pid, started, compartment))
    }
}
