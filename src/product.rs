// SPDX-License-Identifier: AGPL-3.0-only
//! Native daily-use shell. All tunnel operations remain in the daily engine.
mod design;
mod history;
mod launch;
mod presentation;
mod status;
mod tray;
use crate::daily::{Engine, Failure, Snapshot, State};
use launch::{Inbox, Request};
use presentation::{Notice, can_retry, idle};
use routeleap::tunnel::{enroll, filters, profiles};
use std::{
    cell::{Cell, RefCell},
    io,
    mem::{size_of, zeroed},
    os::windows::{ffi::OsStringExt, io::AsRawHandle},
    path::PathBuf,
    ptr::{null, null_mut},
};
use windows_sys::{
    Win32::{
        Foundation::{
            CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HWND, LPARAM, LRESULT, POINT, RECT,
            WPARAM,
        },
        Graphics::Gdi::{CreateFontW, DeleteObject, HFONT, InvalidateRect},
        System::{LibraryLoader::GetModuleHandleW, Threading::CreateMutexW},
        UI::{
            Controls::{
                BST_CHECKED, BST_UNCHECKED, EM_LIMITTEXT,
                Dialogs::{
                    GetOpenFileNameW, OFN_DONTADDTORECENT, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR,
                    OFN_PATHMUSTEXIST, OPENFILENAMEW,
                },
            },
            HiDpi::{
                AdjustWindowRectExForDpi, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
                GetDpiForWindow, SetProcessDpiAwarenessContext,
            },
            Input::KeyboardAndMouse::{EnableWindow, GetFocus, SetFocus, VK_ESCAPE, VK_RETURN,
                MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, RegisterHotKey, UnregisterHotKey, VK_F10},
            Shell::{
                DragAcceptFiles, DragFinish, DragQueryFileW, HDROP, NIF_ICON, NIF_MESSAGE, NIF_TIP,
                NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW, Shell_NotifyIconW,
            },
            WindowsAndMessaging::*,
        },
    },
    core::w,
};

const CLASS: *const u16 = w!("RouteLeapDailyWindow");
const TRAY: u32 = WM_APP + 1;
const EVENT: u32 = WM_APP + 2;
const FIRST_FRAME: u32 = WM_APP + 3;
const TOGGLE: usize = 101;
const SLOTS: usize = 102;
const IMPORT: usize = 103;
const SELECT: usize = 104;
const DELETE: usize = 105;
const STARTUP: usize = 106;
const SHOW: usize = 107;
const QUIT: usize = 108;
const THEME: usize = 109;
const LANGUAGE: usize = 110;
const TITLE: usize = 111;
const PROFILES: usize = 112;
const HINT: usize = 113;
const STATUS: usize = 114;
const HEALTH: usize = 115;
const SETTINGS: usize = 117;
const DETAILS: usize = 118;
const PREFERENCES: usize = 119;
const STATS: usize = 120;
const CURRENT: usize = 121;
const RECOVER: usize = 122;
const REPAIR_DNS: usize = 123;
const FILTERS: usize = 124;
const ROUTES: usize = 125;
const ROUTE_LIST: usize = 126;
const ROUTE_INPUT: usize = 127;
const ROUTE_ADD: usize = 128;
const ROUTE_REMOVE: usize = 129;
const ROUTE_RESET: usize = 130;
const ROUTE_LABEL: usize = 131;
const ROUTE_REFRESH: usize = 132;
const ROUTE_SEARCH: usize = 133;
const ROUTE_ACTIVE: usize = 134;
const ROUTE_EXCEPTIONS: usize = 135;
const LEARNING: usize = 136;
const LEARNING_SUMMARY: usize = 137;
const ADD_APP: usize = 138;
const DIAGNOSE: usize = 139;
const COVER: usize = 140;
const DOCTOR: usize = 141;
const DOCTOR_TEXT: usize = 142;
const DOCTOR_COPY: usize = 143;
const UPDATE: usize = 144;
const BETA: usize = 145;
const UPDATE_BADGE: usize = 146;
const DOCTOR_CANCEL: usize = 147;
const VERSION: usize = 148;
const TRY_NOW: usize = 150;
const TIMING: usize = 151;
const UPDATE_EXIT: usize = 152;
const STOP: usize = 153;
const WIDTH: i32 = 452;
const HEIGHT: i32 = 526;

thread_local! {
    static EN: Cell<bool> = const { Cell::new(false) };
}
fn tr(turkish: &'static str, english: &'static str) -> &'static str {
    if EN.get() { english } else { turkish }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

type Control = (HWND, i32, i32, i32, i32);

struct App {
    engine: RefCell<Engine>,
    inbox: Inbox,
    notice: Cell<Notice>,
    last_error: Cell<Option<(io::ErrorKind, Failure)>>,
    success_age: Cell<u64>,
    updater: std::cell::LazyCell<RefCell<crate::update::Updater>>,
    icon: HICON,
    tray: Cell<bool>,
    taskbar: u32,
    stats: HWND,
    toggle: HWND,
    slots: HWND,
    controls: Vec<Control>,
    fonts: Cell<[HFONT; 5]>,
    settings: Cell<bool>,
    routes_page: Cell<bool>,
    exceptions_page: Cell<bool>,
    doctor_page: Cell<bool>,
    report: RefCell<Option<String>>,
    doctor_view: Cell<u64>,
    doctor_job: RefCell<Option<std::thread::JoinHandle<io::Result<()>>>>,
    route_view: Cell<u64>,
    reset_wait: Cell<Option<(u64, std::time::Instant)>>,
    stats_view: Cell<u64>,
    saved_count: Cell<usize>,
    active_count: Cell<usize>,
    route_rows: RefCell<Vec<RouteRow>>,
    scale: Cell<i32>,
    history: RefCell<history::History>,
    dark: Cell<bool>,
    last: Cell<Option<Snapshot>>,
    active: Cell<Option<u8>>,
    filled: Cell<[bool; 8]>,
    enrollment: RefCell<Option<std::thread::JoinHandle<Result<u8, enroll::Failure>>>>,
    connect_after: Cell<bool>,
    emergency_pending: Cell<bool>,
}

unsafe fn text(hwnd: HWND, value: &str) {
    unsafe {
        SetWindowTextW(hwnd, wide(value).as_ptr());
    }
}
unsafe fn show(hwnd: HWND) {
    unsafe {
        ShowWindow(hwnd, SW_RESTORE);
        SetForegroundWindow(hwnd);
    }
}
// Capture the action shown at click time, not a later worker state. Setup
// marks replacement (but not uninstall) with lParam=1 on the legacy Quit ID.
fn clicked(id: usize, source: LPARAM, displayed: Option<State>) -> usize {
    match id {
        QUIT if source == 1 => UPDATE_EXIT,
        TOGGLE if displayed.is_some_and(|state| !idle(state)) => STOP,
        _ => id,
    }
}

// Potentially reentrant operations are handled by the outer message loop, not here.
unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    unsafe {
        let app = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut App;
        if !app.is_null() {
            match msg {
                WM_HOTKEY if wp == RECOVER => {
                    // Native dialogs and popup menus run a nested pump. A
                    // command posted to our outer loop can be consumed there.
                    // Cancel now unless an engine operation is already on-stack.
                    let app = &*app;
                    app.connect_after.set(false);
                    if app.engine.try_borrow_mut().is_ok() {
                        manual_stop(hwnd, app, true);
                    } else {
                        app.emergency_pending.set(true);
                    }
                    return 0;
                }
                WM_ERASEBKGND => return 1,
                WM_PAINT => {
                    design::paint(hwnd, &*app, null_mut());
                    return 0;
                }
                WM_PRINTCLIENT => {
                    design::paint(hwnd, &*app, wp as _);
                    return 0;
                }
                WM_CTLCOLORSTATIC | WM_CTLCOLORBTN => {
                    return design::colors(&*app, wp as _, lp as HWND);
                }
                _ => {}
            }
        }
        if msg == FIRST_FRAME && !app.is_null() {
            return 1;
        }
        if msg == WM_POWERBROADCAST && (wp == 7 || wp == 18) {
            crate::daily::resumed();
            return 1;
        }
        if msg == WM_QUERYENDSESSION {
            return 1;
        }
        if msg == WM_ENDSESSION && wp != 0 && !app.is_null() {
            let _ = crate::recovery::register(false);
            if let Ok(mut engine) = (*app).engine.try_borrow_mut() {
                engine.shutdown();
            }
            PostQuitMessage(0);
            return 0;
        }
        if msg == WM_DESTROY {
            PostQuitMessage(0);
            return 0;
        }
        if !app.is_null()
            && (msg == WM_CLOSE
                || msg == WM_TIMER
                || msg == WM_COMMAND
                || msg == WM_DROPFILES
                || msg == WM_DPICHANGED
                || msg == WM_ACTIVATE
                || msg == WM_SIZE
                || msg == WM_SHOWWINDOW
                || msg == TRAY
                || msg == (*app).taskbar)
        {
            // WM_DPICHANGED's RECT pointer is valid only during this callback.
            if msg == WM_DPICHANGED {
                let r = &*(lp as *const RECT);
                SetWindowPos(
                    hwnd,
                    null_mut(),
                    r.left,
                    r.top,
                    r.right - r.left,
                    r.bottom - r.top,
                    SWP_NOZORDER | SWP_NOACTIVATE,
                );
                PostMessageW(hwnd, EVENT, msg as usize, 0);
            } else {
                PostMessageW(
                    hwnd,
                    EVENT,
                    msg as usize,
                    if msg == WM_COMMAND {
                        clicked(wp & 0xffff, lp, (*app).last.get().map(|s| s.state)) as isize
                    } else if msg == WM_DROPFILES {
                        wp as isize
                    } else {
                        lp
                    },
                );
            }
            return if matches!(msg, WM_ACTIVATE | WM_SIZE | WM_SHOWWINDOW) { DefWindowProcW(hwnd, msg, wp, lp) } else { 0 };
        }
        DefWindowProcW(hwnd, msg, wp, lp)
    }
}

unsafe fn control(
    hwnd: HWND,
    app: &mut App,
    class: *const u16,
    label: &str,
    style: u32,
    id: usize,
    bounds: [i32; 4],
) -> HWND {
    unsafe { add_control(hwnd, &mut app.controls, class, label, style, id, bounds) }
}

unsafe fn add_control(
    hwnd: HWND,
    controls: &mut Vec<Control>,
    class: *const u16,
    label: &str,
    style: u32,
    id: usize,
    [x, y, width, height]: [i32; 4],
) -> HWND {
    unsafe {
        let child = CreateWindowExW(
            0,
            class,
            wide(label).as_ptr(),
            WS_CHILD | style,
            x,
            y,
            width,
            height,
            hwnd,
            id as _,
            GetModuleHandleW(null()),
            null(),
        );
        if style & WS_TABSTOP != 0 && !matches!(id, SLOTS | STARTUP | BETA | ROUTE_LIST | ROUTE_INPUT | ROUTE_SEARCH | DOCTOR_TEXT) {
            design::style_button(child);
        }
        controls.push((child, x, y, width, height));
        child
    }
}
unsafe fn layout(hwnd: HWND, app: &App) {
    unsafe {
        let dpi = design::fit(hwnd, WIDTH, HEIGHT);
        app.scale.set(dpi);
        let fonts =
            [(15, 400), (21, 700), (26, 700), (15, 600), (13, 400)].map(|(size, weight)| {
                CreateFontW(
                    -size * dpi / 96,
                    0,
                    0,
                    0,
                    weight,
                    0,
                    0,
                    0,
                    1,
                    0,
                    0,
                    5,
                    0,
                    w!("Segoe UI"),
                )
            });
        for &(child, x, y, w, h) in &app.controls {
            SendMessageW(
                child,
                WM_SETFONT,
                fonts[match GetDlgCtrlID(child) as usize {
                    TITLE => 1,
                    STATUS => 2,
                    PROFILES | PREFERENCES | TOGGLE => 3,
                    VERSION | STATS | DETAILS | TIMING | HINT | HEALTH | ROUTES | DOCTOR | COVER | LEARNING | LEARNING_SUMMARY | BETA => 4,
                    _ => 0,
                }] as usize,
                0,
            );
            MoveWindow(
                child,
                x * dpi / 96,
                y * dpi / 96,
                w * dpi / 96,
                h * dpi / 96,
                1,
            );
        }
        if !app.settings.get() && app.last.get().is_some_and(can_retry) {
            status::actions(hwnd, dpi, true);
        }
        for old in app.fonts.replace(fonts) {
            if !old.is_null() {
                DeleteObject(old);
            }
        }
    }
}
unsafe fn page(hwnd: HWND, app: &App, settings: bool) {
    unsafe {
        app.settings.set(settings);
        app.report.take();
        if settings { refresh_preferences(hwnd); }
        app.routes_page.set(false);
        app.doctor_page.set(false);
        app.route_rows.borrow_mut().clear();
        SendMessageW(GetDlgItem(hwnd, ROUTE_LIST as _), LB_RESETCONTENT, 0, 0);
        text(GetDlgItem(hwnd, ROUTE_INPUT as _), "");
        text(GetDlgItem(hwnd, ROUTE_SEARCH as _), "");
        app.exceptions_page.set(false);
        for &(child, ..) in &app.controls {
            let visible = match GetDlgCtrlID(child) as usize {
                TITLE | VERSION | SETTINGS | QUIT | HEALTH | ROUTES | DOCTOR => true,
                UPDATE_BADGE => !settings && app.updater.borrow().available().is_some(),
                STATUS | DETAILS | TIMING | TOGGLE | STATS | CURRENT | LEARNING | LEARNING_SUMMARY => !settings,
                TRY_NOW => !settings && app.last.get().is_some_and(can_retry),
                ROUTE_LIST | ROUTE_INPUT | ROUTE_ADD | ROUTE_REMOVE | ROUTE_RESET | ROUTE_LABEL | ROUTE_REFRESH | ROUTE_SEARCH | ROUTE_ACTIVE | ROUTE_EXCEPTIONS | ADD_APP | DIAGNOSE | COVER | DOCTOR_TEXT | DOCTOR_COPY | DOCTOR_CANCEL => false,
                _ => settings,
            };
            ShowWindow(child, if visible { SW_SHOWNA } else { SW_HIDE });
        }
        text(
            GetDlgItem(hwnd, SETTINGS as _),
            if settings {
                tr("Geri", "Back")
            } else {
                tr("Ayarlar", "Settings")
            },
        );
        if !settings { status::actions(hwnd, app.scale.get(), app.last.get().is_some_and(can_retry)); }
        update_labels(hwnd, app);
        InvalidateRect(hwnd, null(), 0);
        SetFocus(if settings {
            GetDlgItem(hwnd, SETTINGS as _)
        } else {
            app.toggle
        });
    }
}
unsafe fn message(hwnd: HWND, value: &str, flags: MESSAGEBOX_STYLE) -> i32 {
    unsafe { MessageBoxW(hwnd, wide(value).as_ptr(), w!("RouteLeap"), flags) }
}
unsafe fn route_page(hwnd: HWND, app: &App) {
    unsafe {
        app.settings.set(true);
        app.routes_page.set(true);
        app.report.take();
        app.doctor_page.set(false);
        let exceptions = app.exceptions_page.get();
        for &(child, ..) in &app.controls {
            let id = GetDlgCtrlID(child) as usize;
            let visible = matches!(id, TITLE | VERSION | SETTINGS | QUIT | HEALTH | ROUTES | DOCTOR | ROUTE_LIST |
                ROUTE_REMOVE | ROUTE_LABEL | ROUTE_REFRESH | ROUTE_SEARCH | ROUTE_ACTIVE | ROUTE_EXCEPTIONS | ROUTE_INPUT | ROUTE_ADD)
                || id == ADD_APP || (!exceptions && matches!(id, ROUTE_RESET | DIAGNOSE | COVER));
            ShowWindow(child, if visible { SW_SHOWNA } else { SW_HIDE });
        }
        text(GetDlgItem(hwnd, SETTINGS as _), tr("Geri", "Back"));
        text(GetDlgItem(hwnd, ROUTE_LABEL as _), if exceptions {
            tr("İstisnaları ara · Alan adı veya uygulama.exe ekle", "Search exclusions · Add a domain or application.exe")
        } else {
            tr("Yolları ara · Aşağıya alan adı gir", "Search routes · Enter a domain below")
        });
        text(GetDlgItem(hwnd, ROUTE_ADD as _), if exceptions { tr("Ekle", "Add") } else { tr("+ Site ekle", "+ Add site") });
        text(GetDlgItem(hwnd, ROUTE_REMOVE as _), tr("Seçili kayıt işlemleri…", "Selected entry actions…"));
        text(GetDlgItem(hwnd, ADD_APP as _), if exceptions {
            tr("+ Doğrudan uygulama (.exe)", "+ Direct application (.exe)")
        } else { tr("+ Uygulama (.exe) ekle", "+ Add application (.exe)") });
        update_routes(hwnd, app);
        InvalidateRect(hwnd, null(), 0);
        SetFocus(GetDlgItem(hwnd, ROUTE_LIST as _));
    }
}

#[derive(Clone, PartialEq, Eq)]
struct RouteRow {
    key: routeleap::routing::Key,
    www: Option<routeleap::routing::Key>,
    protected: bool,
}

impl RouteRow {
    fn contains(&self, key: &routeleap::routing::Key) -> bool {
        &self.key == key || self.www.as_ref() == Some(key)
    }

    // The two authorities can have different policies. Never guess which
    // one to diagnose, remove or exclude when the user selected a group.
    unsafe fn target(&self, hwnd: HWND, app: &App, button: usize) -> Option<routeleap::routing::Key> {
        let Some(www) = &self.www else { return Some(self.key.clone()) };
        unsafe {
            let menu = CreatePopupMenu();
            if menu.is_null() { return None; }
            AppendMenuW(menu, MF_STRING, 1, wide(&self.key.name).as_ptr());
            AppendMenuW(menu, MF_STRING, 2, wide(&www.name).as_ptr());
            let mut rect = RECT::default();
            GetWindowRect(GetDlgItem(hwnd, button as _), &mut rect);
            let picked = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_NONOTIFY, rect.left, rect.bottom, 0, hwnd, null());
            DestroyMenu(menu);
            let index = SendMessageW(GetDlgItem(hwnd, ROUTE_LIST as _), LB_GETCURSEL, 0, 0);
            if index < 0 || app.route_rows.borrow().get(index as usize) != Some(self) {
                return None;
            }
            match picked {
                1 => Some(self.key.clone()),
                2 => Some(www.clone()),
                _ => None,
            }
        }
    }
}

unsafe fn update_routes(hwnd: HWND, app: &App) {
    unsafe {
        let list = GetDlgItem(hwnd, ROUTE_LIST as _);
        let selected = SendMessageW(list, LB_GETCURSEL, 0, 0);
        let selected = if selected >= 0 { app.route_rows.borrow().get(selected as usize).cloned() } else { None };
        SendMessageW(list, LB_RESETCONTENT, 0, 0);
        let mut rows = app.route_rows.borrow_mut();
        rows.clear();
        app.route_view.set(routeleap::routing::view_id());
        let search = GetDlgItem(hwnd, ROUTE_SEARCH as _);
        let mut query = [0u16; 254];
        let len = GetWindowTextW(search, query.as_mut_ptr(), query.len() as i32);
        let query = String::from_utf16_lossy(&query[..len as usize]).to_lowercase();
        if !app.exceptions_page.get() {
        let snapshot = routeleap::routing::snapshot();
        SendMessageW(list, LB_SETHORIZONTALEXTENT, (1200 * app.scale.get() / 96) as usize, 0);
        for (base, www) in snapshot.rows() {
            let route = www.filter(|w| w.active && !base.active).unwrap_or(base);
            let reason = match route.reason {
                "dns" => tr("DNS engeli algılandı", "DNS blocking detected"),
                "rst" => tr("TLS sıfırlama algılandı", "TLS reset detected"),
                "timeout" => tr("Zaman aşımı algılandı", "Timeout detected"),
                "tls-alert" => tr("TLS uyarısı algılandı", "TLS alert detected"),
                "app" => tr("Uygulama yolu", "Application route"),
                "direct-ok" => tr("Doğrudan denetim başarılı", "Direct probe succeeded"),
                "verifying" => tr("Doğrulanıyor", "Verifying"),
                "both-failed" => tr("İki yol da başarısız (geçici geri çekilme)", "Both paths failed (temporary backoff)"),
                "shared" => tr("Paylaşılan yol", "Shared route"),
                "dns-check" => tr("DNS engeli kontrol ediliyor", "Checking for DNS blocking"),
                "reset-check" => tr("Bağlantı sıfırlaması kontrol ediliyor", "Checking for a connection reset"),
                "tls-check" => tr("Güvenli bağlantı kontrol ediliyor", "Checking secure connection"),
                "timeout-check" => tr("Zaman aşımı kontrol ediliyor", "Checking for a timeout"),
                "cached-check" => tr("Kayıtlı yol doğrulanıyor", "Checking saved route"),
                "cached" => tr("Kayıtlı öğrenilmiş yol", "Saved learned route"),
                "manual" => tr("Elle eklendi", "Added manually"),
                "unverified" => tr("Doğrulanamadı · Daha sonra denenecek", "Could not verify · Will retry later"),
                _ => tr("Diğer", "Other"),
            };
            let seen = if route.last_seen == 0 { tr("Bilinmiyor", "Unknown").to_owned() } else {
                let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
                let minutes = now.saturating_sub(route.last_seen) / 60;
                if minutes < 60 {
                    format!("{minutes} {}", tr("dk önce", "min ago"))
                } else if minutes < 1440 {
                    format!("{} {}", minutes / 60, tr("saat önce", "hours ago"))
                } else {
                    format!("{} {}", minutes / 1440, tr("gün önce", "days ago"))
                }
            };
            let key = base.key();
            let alias = www.map(|r| r.key());
            let warning = routeleap::doctor::warning(&key) || alias.as_ref().is_some_and(routeleap::doctor::warning);
            let describe = |r: &routeleap::routing::Route| {
                let rule = if r.active { tr("Etkin kural", "Enabled rule") } else { tr("Kayıtlı", "Saved") };
                if r.app {
                    return if r.hash.is_none() { tr("Eski kayıt · kimlik doğrulanmadı", "Legacy · identity unverified") } else { rule }.to_owned();
                }
                format!("{rule} · {}", presentation::flow(routeleap::routing::flow_status(&r.name)))
            };
            let mut label = format!("{}{} · {} · {}", if warning { "⚠ " } else { "" }, if route.app { tr("Uygulama", "App") } else { tr("Alan adı", "Domain") }, key.label(), describe(base));
            if let Some(alias) = www {
                label.push_str(&format!("  |  www: {}", describe(alias)));
            }
            label.push_str(&format!(" · {} · {}: {}", reason, tr("Son görülme", "Last seen"), seen));
            if !query.is_empty() && !label.to_lowercase().contains(&query)
                && !www.is_some_and(|w| w.name.contains(&query)) { continue; }
            SendMessageW(list, LB_ADDSTRING, 0, wide(&label).as_ptr() as isize);
            rows.push(RouteRow { key, www: alias, protected: false });
        }
        } else {
            SendMessageW(list, LB_SETHORIZONTALEXTENT, (800 * app.scale.get() / 96) as usize, 0);
            match routeleap::routing::exceptions() {
                Ok(exceptions) => for (key, protected) in exceptions {
                    let label = format!("{} · {} · {}", if key.app { tr("Uygulama", "App") } else { tr("Alan adı", "Domain") }, key.label(),
                        if protected { tr("Korumalı varsayılan", "Protected default") }
                        else if key.app && key.hash.is_none() { tr("Bu addaki tüm kurulumlar", "All installations with this name") }
                        else { tr("Doğrudan istisna", "Direct exclusion") });
                    if !label.to_lowercase().contains(&query) { continue; }
                    SendMessageW(list, LB_ADDSTRING, 0, wide(&label).as_ptr() as isize);
                    rows.push(RouteRow { key, www: None, protected });
                },
                Err(e) => error(hwnd, e),
            }
        }
        if let Some(index) = selected.and_then(|s| rows.iter().position(|r| *r == s)) {
            SendMessageW(list, LB_SETCURSEL, index, 0);
        }
    }
}

fn security_products() -> Vec<&'static str> {
    use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, KEY_READ, RegCloseKey, RegOpenKeyExW};
    let mut found = Vec::new();
    for (name, keys) in [
        ("Kaspersky", [r"SOFTWARE\KasperskyLab", r"SOFTWARE\WOW6432Node\KasperskyLab"]),
        ("ESET", [r"SOFTWARE\ESET", r"SOFTWARE\WOW6432Node\ESET"]),
    ] {
        if keys.iter().any(|key| unsafe {
            let mut handle = null_mut();
            if RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide(key).as_ptr(), 0, KEY_READ, &mut handle) == 0 {
                RegCloseKey(handle);
                true
            } else {
                false
            }
        }) {
            found.push(name);
        }
    }
    found
}
fn friendly(kind: io::ErrorKind) -> &'static str {
    match kind {
        io::ErrorKind::PermissionDenied => tr(
            "RouteLeap hizmetini ve kurulum izinlerini kontrol et.",
            "Check the RouteLeap service and installation permissions.",
        ),
        io::ErrorKind::NotFound => tr(
            "Profil veya yardımcı bileşen bulunamadı. Kurulumu ve antivirüs karantinasını kontrol et.",
            "Profile or helper is missing. Check installation and antivirus quarantine.",
        ),
        io::ErrorKind::AddrInUse => tr(
            "Yerel DNS bağlantı noktası 53 kullanımda.",
            "Local DNS port 53 is already in use.",
        ),
        io::ErrorKind::AlreadyExists => tr(
            "Başka bir oturum veya ağ bileşeni meşgul. Diğer VPN ve RouteLeap oturumlarını kontrol et.",
            "Another session or network component is busy. Check other VPN and RouteLeap sessions.",
        ),
        io::ErrorKind::Unsupported => tr(
            "IPv4, UDP/2408 veya 51820 ve MTU değerini kontrol et.",
            "Check IPv4, UDP port 2408 or 51820 and the MTU.",
        ),
        io::ErrorKind::NotConnected => tr(
            "İnternet bağlantını kontrol et.",
            "Check your internet connection.",
        ),
        io::ErrorKind::NetworkUnreachable => tr(
            "Ağ erişimi sınırlı. Tarayıcıda ağ oturumu açman gerekebilir.",
            "Limited access. You may need to sign in to this network.",
        ),
        io::ErrorKind::TimedOut => tr(
            "Tünel yanıt vermedi. Profili kontrol edin.",
            "Tunnel timed out. Check your profile.",
        ),
        io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput => tr(
            "Profil veya bileşen doğrulanamadı.",
            "Unable to validate profile or component.",
        ),
        io::ErrorKind::Interrupted => tr("Başlatma iptal edildi.", "Startup cancelled."),
        _ => tr(
            "Bağlantı kesildi. Ağ ve profili kontrol edin.",
            "Connection interrupted. Check network and profile.",
        ),
    }
}
fn failure_text(kind: io::ErrorKind, failure: Failure) -> &'static str {
    match failure {
        Failure::WireSock => tr("WireSock etkin. Bağlantıyı kesip yeniden dene.", "WireSock is active. Disconnect it and try again."),
        Failure::Nrpt => tr("Windows DNS politikası (NRPT) çakışıyor veya meşgul. Diğer VPN ve DNS uygulamalarını kontrol et.", "Windows DNS policy (NRPT) conflicts or is busy. Check other VPN and DNS applications."),
        Failure::Busy => friendly(io::ErrorKind::AlreadyExists),
        Failure::Protocol => tr("Uygulama ve hizmet sürümleri farklı. RouteLeap’i yeniden başlat veya güncelle.", "Service version mismatch. Restart or update RouteLeap."),
        Failure::Helper => tr("RouteLeapService başlatılamadı. Kurulumu, Defender koruma geçmişini ve Kaspersky/ESET karantinasını kontrol et.", "The service could not start. Check setup, Defender history and Kaspersky/ESET quarantine."),
        Failure::Driver => tr("WinDivert kullanılamıyor. Sürücü engelini, Defender koruma geçmişini ve Kaspersky/ESET karantinasını kontrol et.", "WinDivert unavailable. Check driver blocking, Defender history and Kaspersky/ESET quarantine."),
        Failure::Cleanup => tr("Ağ temizliği doğrulanamadı. Diğer VPN’leri kapat ve geçici DNS kurallarını denetle.", "Network cleanup unverified. Close other VPNs and check temporary DNS rules."),
        Failure::Profile => tr("Seçili profil kullanılamıyor. Bağlantıyı kes ve kayıtlı profili kontrol et.", "Selected profile unavailable. Disconnect and check the saved profile."),
        Failure::ServiceStopped => tr("RouteLeap hizmeti durduruldu. Windows Hizmetler’den başlatıp yeniden dene.", "RouteLeap service stopped. Start it in Windows Services and retry."),
        Failure::Storage => tr("Bağlantı tercihi kaydedilemedi. Hesap izinlerini ve boş alanı kontrol et.", "Could not save the connection preference. Check account permissions and disk space."),
        Failure::Other => friendly(kind),
    }
}
unsafe fn error(hwnd: HWND, e: io::Error) {
    unsafe {
        message(hwnd, failure_text(e.kind(), crate::daily::classify(&e)), MB_OK | MB_ICONERROR);
    }
}
unsafe fn slot(app: &App) -> u8 {
    unsafe { (SendMessageW(app.slots, CB_GETCURSEL, 0, 0).max(0) + 1) as u8 }
}
unsafe fn refresh(hwnd: HWND, app: &App) {
    unsafe {
        if app.enrollment.borrow().is_some() {
            return;
        }
        let snapshot = app.engine.borrow_mut().snapshot();
        if let Some((epoch, since)) = app.reset_wait.get() {
            if routeleap::routing::synchronized(epoch) {
                app.reset_wait.set(None);
            } else if matches!(snapshot.state, State::Off | State::Failed) || since.elapsed().as_secs() >= 5 {
                app.reset_wait.set(None);
                message(hwnd, tr(
                    "Tercihler kaydedildi ancak motor değişikliği doğrulamadı. Bağlantıyı kesip yeniden bağlan.",
                    "Preferences saved, but the engine did not confirm the change. Disconnect and reconnect.",
                ), MB_OK | MB_ICONWARNING);
            }
        }
        let revision = routeleap::routing::view_id();
        let routes_changed = app.stats_view.get() != revision;
        if routes_changed {
            let (saved, active) = routeleap::routing::snapshot().rows().fold(
                (0, 0), |(n, active), (r, www)| (n + 1, active + usize::from(r.active || www.is_some_and(|w| w.active)))
            );
            app.saved_count.set(saved);
            app.active_count.set(active);
            app.stats_view.set(revision);
        }
        let previous = app.last.replace(Some(snapshot));
        app.history.borrow_mut().update(snapshot);
        let doctor_version = routeleap::doctor::revision();
        let doctor_changed = app.doctor_view.replace(doctor_version) != doctor_version;
        if app.routes_page.get() && (app.route_view.get() != routeleap::routing::view_id() || doctor_changed) {
            update_routes(hwnd, app);
        }
        if app.doctor_page.get() && app.report.borrow().is_none() && doctor_changed {
            ShowWindow(GetDlgItem(hwnd, DOCTOR_CANCEL as _), if routeleap::doctor::observing() { SW_SHOWNA } else { SW_HIDE });
            text(GetDlgItem(hwnd, DOCTOR_TEXT as _), &doctor_detail());
        }
        let learning = routeleap::routing::learning();
        SendMessageW(GetDlgItem(hwnd, LEARNING as _), BM_SETCHECK, if learning { BST_CHECKED } else { BST_UNCHECKED } as usize, 0);
        text(GetDlgItem(hwnd, LEARNING as _), if learning { tr("Akıllı öğrenme: Açık", "Smart learning: On") } else { tr("Akıllı öğrenme: Kapalı", "Smart learning: Off") });
        text(GetDlgItem(hwnd, LEARNING_SUMMARY as _), &format!("{} · {} {}", if learning { tr("Açık Yol", "Open route") } else { tr("Kapalı", "Off") }, app.saved_count.get(), tr("kayıt", "saved")));
        if let Some(kind) = snapshot.error {
            app.last_error.set(Some((kind, snapshot.failure)));
        }
        let changed = previous.is_none_or(|s| s.state != snapshot.state || s.error != snapshot.error
            || s.failure != snapshot.failure || s.wanted != snapshot.wanted
            || s.manually_stopped != snapshot.manually_stopped || s.retry_secs != snapshot.retry_secs);
        tray::sync(hwnd, app, changed);
        let now = std::time::SystemTime::now();
        let age = snapshot.last_success.and_then(|t| now.duration_since(t).ok())
            .map_or(0, |elapsed| elapsed.as_secs() / 60);
        if app.success_age.replace(age) != age || changed || previous.is_none_or(|s| s.last_success != snapshot.last_success) {
            text(GetDlgItem(hwnd, TIMING as _), &presentation::timing(snapshot, now));
        }
        if previous == Some(snapshot) && !routes_changed { return; }
        let stopped = idle(snapshot.state);
        if changed || (routes_changed && snapshot.state == State::Active) {
            status::render(hwnd, snapshot, app.active.get().is_some(), app.filled.get().contains(&true), routeleap::routing::internet());
        }
        if previous.is_none_or(|s| s.state != snapshot.state || can_retry(s) != can_retry(snapshot)) {
            if !app.settings.get() { status::actions(hwnd, app.scale.get(), can_retry(snapshot)); }
            let name = match app.active.get() {
                Some(n) => format!("{} {n}   ·   {}", tr("Yerel profil", "Local profile"), tr("Kayıtlı", "Saved")),
                None if !stopped => tr("Seçili profil bekleniyor", "Waiting for selected profile").into(),
                None => tr("Kendi .conf dosyamı seç…", "Choose my .conf file…").into(),
            };
            text(GetDlgItem(hwnd, CURRENT as _), &name);
            EnableWindow(GetDlgItem(hwnd, CURRENT as _), (stopped || app.active.get().is_some()).into());
            InvalidateRect(hwnd, null(), 0);
        }
        let s = snapshot.session;
        let stats = if app.active.get().is_none() {
            tr(
                "Profil yalnızca bu Windows hesabında saklanır.",
                "Profiles stay in this Windows account.",
            )
            .to_owned()
        } else if snapshot.state == State::Off && s.tx == 0 && s.rx == 0 {
            format!("{} {} · {}", app.saved_count.get(), tr("kayıtlı yol", "saved routes"),
                tr("Bağlantılar doğrudan", "Connections are direct"))
        } else {
            format!(
                "{} {} · {} {} · {} ↑ · {} ↓",
                app.saved_count.get(),
                tr("kayıtlı", "saved"),
                app.active_count.get(),
                tr("etkin kural", "enabled rules"),
                history::bytes(s.tx),
                history::bytes(s.rx)
            )
        };
        text(app.stats, &stats);
        for id in [SLOTS, IMPORT, SELECT, DELETE, FILTERS] {
            let filled = app.filled.get()[usize::from(slot(app) - 1)];
            EnableWindow(
                GetDlgItem(hwnd, id as i32),
                (stopped
                    && (filled || !matches!(id, SELECT | DELETE))
                    && (id != SELECT || app.active.get() != Some(slot(app))))
                    as i32,
            );
        }
    }
}
unsafe fn refresh_profiles(app: &App) {
    unsafe { load_profiles(app, false); }
}

unsafe fn load_profiles(app: &App, background: bool) {
    unsafe {
        let current = slot(app);
        let (active, filled) = match profiles::slots() {
            Ok(profiles) => profiles,
            Err(e) => {
                if !background { error(GetParent(app.slots), e); }
                return;
            }
        };
        if background && active == app.active.get() && filled == app.filled.get()
            && SendMessageW(app.slots, CB_GETCOUNT, 0, 0) > 0 { return; }
        let current = if background { active.unwrap_or(current) } else { current };
        app.filled.set(filled);
        app.active.set(active);
        app.last.set(None);
        SendMessageW(app.slots, CB_RESETCONTENT, 0, 0);
        for n in 1..=8u8 {
            let s = format!(
                "{}  ·  {}{}",
                n,
                if filled[usize::from(n - 1)] {
                    tr("Profil", "Profile")
                } else {
                    tr("Boş", "Empty")
                },
                if active == Some(n) {
                    tr("  (seçili)", "  (selected)")
                } else {
                    ""
                }
            );
            SendMessageW(app.slots, CB_ADDSTRING, 0, wide(&s).as_ptr() as isize);
        }
        SendMessageW(app.slots, CB_SETCURSEL, (current - 1) as usize, 0);
    }
}

unsafe fn refresh_preferences(hwnd: HWND) {
    unsafe {
        status::preferences(hwnd, crate::daily::startup(None).unwrap_or(false));
    }
}
fn doctor_detail() -> String {
    format!("{}\r\n\r\n{}", routeleap::doctor::message(EN.get()), tr(
        "Bağlanmadan önce açık uygulamaların bağlantılarını yeniden başlatmanız gerekebilir.",
        "You may need to restart connections in applications that were open before connecting."))
}

unsafe fn doctor_page(hwnd: HWND, app: &App, report: Option<String>) {
    unsafe {
        app.settings.set(true);
        app.routes_page.set(false);
        app.doctor_page.set(true);
        let health = report.is_some();
        app.report.replace(report);
        for &(child, ..) in &app.controls {
            let id = GetDlgCtrlID(child) as usize;
            let visible = matches!(id, TITLE | VERSION | SETTINGS | QUIT | HEALTH | ROUTES | DOCTOR | DOCTOR_TEXT | DOCTOR_COPY)
                || (id == DOCTOR_CANCEL && !health && routeleap::doctor::observing());
            ShowWindow(child, if visible { SW_SHOWNA } else { SW_HIDE });
        }
        text(GetDlgItem(hwnd, SETTINGS as _), tr("Geri", "Back"));
        text(GetDlgItem(hwnd, DOCTOR_COPY as _), if health { tr("Raporu kopyala", "Copy report") }
            else { tr("Anonim teşhis özeti kopyala", "Copy anonymous diagnostic summary") });
        if let Some(report) = app.report.borrow().as_deref() {
            text(GetDlgItem(hwnd, DOCTOR_TEXT as _), report);
        } else {
            text(GetDlgItem(hwnd, DOCTOR_TEXT as _), &doctor_detail());
        }
        InvalidateRect(hwnd, null(), 0);
        SetFocus(GetDlgItem(hwnd, DOCTOR_TEXT as _));
    }
}

unsafe fn finish_doctor(hwnd: HWND, app: &App) {
    unsafe {
        let finished = app.doctor_job.borrow().as_ref().is_some_and(|job| job.is_finished());
        if finished {
            let job = app.doctor_job.borrow_mut().take().unwrap();
            match job.join() {
                Ok(Ok(())) => {}
                Ok(Err(e)) if e.kind() == io::ErrorKind::WouldBlock => { message(hwnd, tr("Denetim sürüyor veya site bekleme süresi istedi. Daha sonra yeniden deneyin.", "A check is running or the site requested a cooldown. Try again later."), MB_OK | MB_ICONWARNING); }
                Ok(Err(_)) | Err(_) => { message(hwnd, tr("Tanılama tamamlanamadı. Yeniden dene.", "Diagnostics could not finish. Try again."), MB_OK | MB_ICONWARNING); }
            }
            if app.doctor_page.get() && app.report.borrow().is_none() { text(GetDlgItem(hwnd, DOCTOR_TEXT as _), &doctor_detail()); }
        }
    }
}

unsafe fn start_doctor(hwnd: HWND, app: &App, target: Option<routeleap::routing::Key>) {
    unsafe {
        if routeleap::doctor::observing() { doctor_page(hwnd, app, None); return; }
        if app.doctor_job.borrow().is_some() {
            message(hwnd, tr("Tanılama zaten sürüyor.", "Diagnostics are already running."), MB_OK | MB_ICONINFORMATION);
            return;
        }
        if let Some(key) = target.as_ref().filter(|k| k.app) {
            if key.hash.is_none() {
                message(hwnd, tr("Önce uygulamayı tam dosyasından ekleyin.", "Add the exact application file first."), MB_OK | MB_ICONINFORMATION);
                return;
            }
            let prompt = format!("{}\n{}", key.label(), tr("Uygulamayı 60 saniye gözlemle? Yalnızca geçici trafik sayaçları tutulur. İçerik kaydedilmez.", "Observe this application for 60 seconds? Only temporary traffic counters are kept. No content is recorded."));
            if message(hwnd, &prompt, MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION) != IDYES { return; }
            let index = SendMessageW(GetDlgItem(hwnd, ROUTE_LIST as _), LB_GETCURSEL, 0, 0);
            if index < 0 || !app.route_rows.borrow().get(index as usize).is_some_and(|row| row.contains(key)) { return; }
        } else if message(hwnd, tr(
            "Tanılama için HTTPS GET isteği gönderilsin mi? Yönlendirmeler izlenmez; içerik kaydedilmez.",
            "Send an HTTPS GET request for diagnostics? Redirects are not followed and content is not recorded."
        ), MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION) != IDYES {
            return;
        }
        *app.doctor_job.borrow_mut() = Some(std::thread::spawn(move || routeleap::doctor::request(target)));
        doctor_page(hwnd, app, None);
    }
}

unsafe fn copy_summary(hwnd: HWND, report: Option<&str>) -> io::Result<()> {
    use windows_sys::Win32::{
        Foundation::GlobalFree,
        System::{
            DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData},
            Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE},
        },
    };
    unsafe {
        let value = match report {
            Some(report) => wide(report),
            None => wide(&routeleap::doctor::summary()),
        };
        let memory = GlobalAlloc(GMEM_MOVEABLE, value.len() * size_of::<u16>());
        if memory.is_null() { return Err(io::Error::last_os_error()); }
        let ptr = GlobalLock(memory) as *mut u16;
        if ptr.is_null() { GlobalFree(memory); return Err(io::Error::last_os_error()); }
        std::ptr::copy_nonoverlapping(value.as_ptr(), ptr, value.len());
        GlobalUnlock(memory);
        if OpenClipboard(hwnd) == 0 { GlobalFree(memory); return Err(io::Error::last_os_error()); }
        let ok = EmptyClipboard() != 0 && !SetClipboardData(13, memory).is_null(); // CF_UNICODETEXT
        CloseClipboard();
        if !ok { GlobalFree(memory); return Err(io::Error::last_os_error()); }
        Ok(())
    }
}

unsafe fn choose_app(hwnd: HWND) -> Option<PathBuf> {
    unsafe {
        let mut buf = vec![0u16; 32768];
        let mut ofn: OPENFILENAMEW = zeroed();
        ofn.lStructSize = size_of::<OPENFILENAMEW>() as u32;
        ofn.hwndOwner = hwnd;
        ofn.lpstrFilter = w!("Uygulama (*.exe)\0*.exe\0\0");
        let title = wide(tr("Uygulama seç", "Select an application"));
        ofn.lpstrTitle = title.as_ptr();
        ofn.lpstrFile = buf.as_mut_ptr();
        ofn.nMaxFile = buf.len() as u32;
        ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_DONTADDTORECENT | OFN_NOCHANGEDIR;
        if GetOpenFileNameW(&mut ofn) == 0 { return None; }
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Some(PathBuf::from(std::ffi::OsString::from_wide(&buf[..len])))
    }
}

unsafe fn choose_file(hwnd: HWND, rules: bool) -> Option<PathBuf> {
    unsafe {
        let mut buf = vec![0u16; 32768];
        let mut ofn: OPENFILENAMEW = zeroed();
        ofn.lStructSize = size_of::<OPENFILENAMEW>() as u32;
        ofn.hwndOwner = hwnd;
        ofn.lpstrFilter = if rules {
            w!("DNS (*.txt)\0*.txt\0\0")
        } else {
            w!("WireGuard (*.conf)\0*.conf\0\0")
        };
        let title = wide(if rules {
            tr("Kural listesi seç", "Select a rule list")
        } else {
            tr("Yetkili WireGuard profilini seç", "Select an authorized WireGuard profile")
        });
        ofn.lpstrTitle = title.as_ptr();
        ofn.lpstrFile = buf.as_mut_ptr();
        ofn.nMaxFile = buf.len() as u32;
        ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_DONTADDTORECENT | OFN_NOCHANGEDIR;
        if GetOpenFileNameW(&mut ofn) == 0 {
            return None;
        }
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Some(PathBuf::from(std::ffi::OsString::from_wide(&buf[..len])))
    }
}
unsafe fn filter_menu(hwnd: HWND) {
    use filters::{Change, Rules};
    unsafe {
        let choice = match Rules::load() {
            Err(_) => {
                if message(hwnd, tr(
                    "Kurallar okunamadı. Filtreler, istisnalar ve oyun modu sıfırlansın mı?",
                    "Could not read rules. Reset filters, exceptions and game mode?",
                ), MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES {
                    return;
                }
                Change::Reset
            }
            Ok(rules) => {
                let s = rules.summary();
                drop(rules);
                let menu = CreatePopupMenu();
                if menu.is_null() {
                    return;
                }
                for (id, label, checked) in [
                    (1, tr("Reklam alan adları", "Ad domains"), s.ads),
                    (2, tr("İzleyici alan adları", "Tracking domains"), s.trackers),
                    (6, tr("Oyun modu", "Game mode"), s.game),
                ] {
                    AppendMenuW(menu, MF_STRING | if checked { MF_CHECKED } else { 0 }, id, wide(label).as_ptr());
                }
                AppendMenuW(menu, MF_SEPARATOR, 0, null());
                AppendMenuW(menu, MF_STRING, 3, wide(tr("Liste yükle…", "Load list…")).as_ptr());
                let clear = format!("{} ({})", tr("Özel listeyi kaldır", "Remove custom list"), s.entries);
                AppendMenuW(menu, MF_STRING | if s.entries == 0 { MF_GRAYED } else { 0 }, 4, wide(&clear).as_ptr());
                AppendMenuW(menu, MF_STRING, 5, wide(tr("Nasıl çalışır?", "How it works")).as_ptr());
                let mut r = RECT::default();
                GetWindowRect(GetDlgItem(hwnd, FILTERS as i32), &mut r);
                let action = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTALIGN | TPM_BOTTOMALIGN,
                    r.right, r.top, 0, hwnd, null());
                DestroyMenu(menu);
                match action {
                    1 => Change::ToggleAds,
                    2 => Change::ToggleTrackers,
                    6 => {
                        if !s.game && message(hwnd, tr(
                            "Yalnızca doğrulanan web hedefleri (443) tüneli kullanır. Diğer oyun ve ses bağlantıları doğrudan gider. Discord sesi etkilenebilir.\n\nOyun modu açılsın mı?",
                            "Only verified web targets (443) use the tunnel. Other game and voice connections stay direct. Discord voice may be affected.\n\nTurn on game mode?",
                        ), MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION) != IDYES {
                            return;
                        }
                        Change::ToggleGame
                    }
                    3 => {
                        let Some(path) = choose_file(hwnd, true) else { return };
                        let Ok(list) = Rules::import(&path) else {
                            message(hwnd, tr(
                                "Liste değişmedi. UTF-8 .txt dosyasında her satıra bir kural yaz. Sınır: 4 MiB, 100.000 kural. Uygulama adları toplam 253 karakter.",
                                "List unchanged. Use one rule per line in a UTF-8 .txt file. Limit: 4 MiB, 100,000 rules and 253 characters for app names.",
                            ), MB_OK | MB_ICONWARNING);
                            return;
                        };
                        let mut prompt = format!("{} {}", list.summary().entries, tr(
                            "kural bulundu. Önceki özel liste ve uygulama istisnaları değiştirilsin mi?",
                            "rules found. Replace the previous custom list and application exceptions?",
                        ));
                        if !list.direct_apps().is_empty() {
                            prompt.push_str(tr(
                                "\n\nBu adlardaki tüm uygulamalar tünel dışında kalır. DNS kuralları yine uygulanır:\n",
                                "\n\nAll apps with these filenames stay outside the tunnel. DNS rules still apply:\n",
                            ));
                            prompt.push_str(&list.direct_apps().join(", "));
                        }
                        if message(hwnd, &prompt, MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION) != IDYES {
                            return;
                        }
                        Change::Replace(list)
                    }
                    4 if s.entries > 0 => {
                        if message(hwnd, tr("Özel liste ve uygulama istisnaları kaldırılsın mı?", "Remove custom rules and application exceptions?"),
                            MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION) != IDYES {
                            return;
                        }
                        Change::ClearList
                    }
                    5 => {
                        message(hwnd, tr(
                            "Reklam ve izleyici seçenekleri küçük başlangıç listeleridir. Tarayıcının kendi DNS’i filtreyi atlayabilir.\n\nGüvendiğin bir .txt listesinden örnek satırlar:\nblock risk.example.com\n*.ads.example.com\nallow safe.ads.example.com\ndirect oyun.exe\n\nEn özel alan adı kuralı geçerli olur. direct, bu adı taşıyan tüm uygulamaları tünel dışında bırakır; DNS’i değiştirmez. Oyun modunda uygulamanın tamamı yerine yalnızca doğrulanan web hedefleri yönlendirilir.",
                            "Ad and tracker options are small starter lists. Browser DNS can bypass them.\n\nExample lines from a trusted .txt list:\nblock risk.example.com\n*.ads.example.com\nallow safe.ads.example.com\ndirect game.exe\n\nThe most specific domain rule wins. direct excludes all apps with this filename from the tunnel, not from DNS. Game mode limits routing to verified web targets instead of entire apps.",
                        ), MB_OK | MB_ICONINFORMATION);
                        return;
                    }
                    _ => return,
                }
            }
        };
        match filters::update(choice) {
            Ok(s) => {
                let state = |v| if v { tr("Açık", "On") } else { tr("Kapalı", "Off") };
                let info = format!("{}: {}\n{}: {}\n{}: {}\n{}: {}\n{}: {}\n\n{}",
                    tr("Reklam", "Ads"), state(s.ads), tr("İzleyici", "Trackers"), state(s.trackers),
                    tr("Oyun modu", "Game mode"), state(s.game),
                    tr("Özel DNS kuralları", "Custom DNS rules"), s.entries - s.direct_apps,
                    tr("Uygulama istisnaları", "App exceptions"), s.direct_apps,
                    tr("Bir sonraki bağlantıda uygulanır.", "Applies on the next connection."));
                message(hwnd, &info, MB_OK | MB_ICONINFORMATION);
            }
            Err(_) => {
                message(hwnd, tr("Kurallar kaydedilemedi.", "Could not save rules."), MB_OK | MB_ICONWARNING);
            }
        }
    }
}

unsafe fn import(hwnd: HWND, app: &App, path: PathBuf) {
    unsafe {
        if app.enrollment.borrow().is_some() || !matches!(
            app.engine.borrow_mut().snapshot().state,
            State::Off | State::Failed
        ) {
            return;
        }
        let first = !app.settings.get() && app.active.get().is_none();
        let n = if first {
            match profiles::slots() {
                Ok((None, filled)) => match filled.iter().position(|&used| !used) {
                    Some(i) => i as u8 + 1,
                    None => {
                        page(hwnd, app, true);
                        return;
                    }
                },
                Ok((Some(_), _)) => {
                    refresh_profiles(app);
                    refresh(hwnd, app);
                    return;
                }
                Err(e) => {
                    error(hwnd, e);
                    return;
                }
            }
        } else {
            slot(app)
        };
        if !first && profiles::exists(n)
            && message(
                hwnd,
                tr(
                    "Seçili profil değiştirilsin mi?",
                    "Replace the selected profile?",
                ),
                MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2,
            ) != IDYES
        {
            return;
        }
        let result = if first {
            profiles::import_first(n, &path)
        } else {
            profiles::import(n, &path)
        };
        if let Err(e) = result {
            if e.kind() == io::ErrorKind::AlreadyExists {
                message(
                    hwnd,
                    tr(
                        "Bu cihaz anahtarı başka bir profilde kayıtlı. Mevcut profili seçin veya değiştirin.",
                        "This device key is already in another profile. Select or replace that profile.",
                    ),
                    MB_OK | MB_ICONWARNING,
                );
            } else {
                error(hwnd, e);
            }
            return;
        }
        refresh_profiles(app);
        SendMessageW(app.slots, CB_SETCURSEL, (n - 1) as usize, 0);
        page(hwnd, app, false);
        if first && app.active.get() == Some(n) {
            connect(hwnd, app);
        }
        refresh(hwnd, app);
    }
}
unsafe fn connect(hwnd: HWND, app: &App) {
    unsafe {
        let result = app.engine.borrow_mut().start();
        if let Err(e) = result {
            error(hwnd, e);
        }
    }
}
// Only a deliberate click on the acceptance command can create a device.
// The packaged panel has a v6 controls manifest. Development builds may not.
unsafe fn first_connection(hwnd: HWND, app: &App) {
    use windows_sys::Win32::{
        System::LibraryLoader::GetProcAddress,
        UI::Controls::{TASKDIALOGCONFIG, TASKDIALOG_BUTTON, TDCBF_CANCEL_BUTTON, TDF_USE_COMMAND_LINKS},
    };
    unsafe {
        show(hwnd);
        if app.filled.get().contains(&true) {
            page(hwnd, app, true);
            return;
        }
        page(hwnd, app, false);
        let title = wide(tr("Bu bilgisayar için profil oluştur", "Create a profile for this PC"));
        let disclosure = tr(
            "RouteLeap, Cloudflare’ın resmî istemcisi değildir. Bu deneysel seçenek Cloudflare WARP’a yeni bir cihaz kaydeder. Cloudflare IP adresini, açık anahtarını ve onay zamanını görür. Özel anahtar bu bilgisayarda şifreli saklanır.",
            "RouteLeap is not an official Cloudflare client. This experimental option registers a new WARP device. Cloudflare sees your IP address, public key and consent time. Your private key stays encrypted on this PC.",
        );
        let content = wide(disclosure);
        let accept = wide(tr("Cloudflare koşullarını kabul et ve bağlan", "Accept Cloudflare terms and connect"));
        let read = wide(tr("Kullanım koşullarını oku", "Read the terms of service"));
        let manual = wide(tr("Kendi .conf dosyamı seç", "Choose my .conf file"));
        let buttons = [
            TASKDIALOG_BUTTON { nButtonID: 101, pszButtonText: accept.as_ptr() },
            TASKDIALOG_BUTTON { nButtonID: 102, pszButtonText: read.as_ptr() },
            TASKDIALOG_BUTTON { nButtonID: 103, pszButtonText: manual.as_ptr() },
        ];
        let config = TASKDIALOGCONFIG {
            cbSize: size_of::<TASKDIALOGCONFIG>() as u32,
            hwndParent: hwnd,
            dwFlags: TDF_USE_COMMAND_LINKS,
            dwCommonButtons: TDCBF_CANCEL_BUTTON,
            pszWindowTitle: w!("RouteLeap"),
            pszMainInstruction: title.as_ptr(),
            pszContent: content.as_ptr(),
            cButtons: buttons.len() as u32,
            pButtons: buttons.as_ptr(),
            nDefaultButton: IDCANCEL,
            ..Default::default()
        };
        let mut choice = IDCANCEL;
        let module = GetModuleHandleW(w!("comctl32.dll"));
        if let Some(proc) = GetProcAddress(module, c"TaskDialogIndirect".as_ptr().cast()) {
            let dialog: unsafe extern "system" fn(*const TASKDIALOGCONFIG, *mut i32, *mut i32, *mut i32) -> i32
                = std::mem::transmute(proc);
            if dialog(&config, &mut choice, null_mut(), null_mut()) < 0 {
                choice = IDCANCEL;
            }
        } else {
            let prompt = format!("{disclosure}\n\nhttps://www.cloudflare.com/application/terms/\n\n{}",
                tr("Koşulları kabul edip bağlanmak istiyor musun?", "Accept these terms and connect?"));
            if message(hwnd, &prompt, MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) == IDYES {
                choice = 101;
            }
        }
        match choice {
            102 => {
                if windows_sys::Win32::UI::Shell::ShellExecuteW(
                    hwnd, w!("open"), w!("https://www.cloudflare.com/application/terms/"),
                    null(), null(), SW_SHOWNORMAL,
                ) as isize <= 32 {
                    message(hwnd, "https://www.cloudflare.com/application/terms/", MB_OK);
                }
                return;
            }
            103 => {
                if let Some(path) = choose_file(hwnd, false) {
                    import(hwnd, app, path);
                }
                return;
            }
            101 => {}
            _ => return,
        }
        let job = std::thread::Builder::new().name("profile-enrollment".into()).spawn(enroll::cloudflare);
        match job {
            Ok(job) => app.enrollment.replace(Some(job)),
            Err(e) => return error(hwnd, e),
        };
        app.connect_after.set(true);
        app.last.set(None);
        tray::sync(hwnd, app, true);
        text(GetDlgItem(hwnd, STATUS as _), tr("Profil oluşturuluyor…", "Creating profile…"));
        text(GetDlgItem(hwnd, DETAILS as _), tr("Cloudflare yanıtı bekleniyor.", "Waiting for Cloudflare."));
        text(app.toggle, tr("Bağlanmadan kaydet", "Save without connecting"));
        for id in [CURRENT, SETTINGS] {
            EnableWindow(GetDlgItem(hwnd, id as _), 0);
        }
    }
}

unsafe fn finish_enrollment(hwnd: HWND, app: &App) {
    if !app.enrollment.borrow().as_ref().is_some_and(|job| job.is_finished()) {
        return;
    }
    let job = app.enrollment.take().unwrap();
    let result = job.join().unwrap_or(Err(enroll::Failure::Store));
    unsafe {
        for id in [CURRENT, SETTINGS, TOGGLE] {
            EnableWindow(GetDlgItem(hwnd, id as _), 1);
        }
        refresh_profiles(app);
        refresh(hwnd, app);
        let failure = match result {
            Ok(n) if app.active.get() == Some(n) => {
                message(hwnd, tr("Cloudflare cihaz kaydı tamamlandı ve profil yerel olarak kaydedildi. Bu, tünel bağlantısı veya TLS doğrulaması değildir.", "Cloudflare device registration completed and the profile was saved locally. This does not establish tunnel connectivity or verify TLS."), MB_OK | MB_ICONINFORMATION);
                SendMessageW(app.slots, CB_SETCURSEL, usize::from(n - 1), 0);
                if app.connect_after.get() {
                    connect(hwnd, app);
                    refresh(hwnd, app);
                }
                return;
            }
            Ok(_) | Err(enroll::Failure::Store) => tr(
                "Profil kaydedilemedi. Kayıtlı profillerini kontrol et.",
                "Could not save the profile. Check your existing profiles.",
            ).to_owned(),
            Err(enroll::Failure::Network) => tr(
                "Cloudflare kaydı doğrulanamadı. İnternet bağlantını kontrol et.",
                "Could not confirm Cloudflare registration. Check your connection.",
            ).to_owned(),
            Err(enroll::Failure::Http(code)) => format!("{} (HTTP {code}).", tr(
                "Cloudflare kaydı kabul etmedi", "Cloudflare did not accept registration")),
            Err(enroll::Failure::Incompatible) => tr(
                "Cloudflare uyumlu bir WireGuard profili döndürmedi.",
                "Cloudflare did not return a compatible WireGuard profile.",
            ).to_owned(),
        };
        let prompt = format!("{failure}\n\n{}", tr("Kendi .conf dosyanı seçmek ister misin?", "Choose your own .conf file instead?"));
        if message(hwnd, &prompt, MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING) == IDYES
            && let Some(path) = choose_file(hwnd, false)
        {
            if !app.connect_after.get() {
                page(hwnd, app, true);
            }
            import(hwnd, app, path);
        }
    }
}

unsafe fn tray_menu(hwnd: HWND, app: &App) -> usize {
    unsafe {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return 0;
        }
        AppendMenuW(menu, MF_STRING, SHOW, wide(tr("Göster", "Show")).as_ptr());
        let enrolling = app.enrollment.borrow().is_some();
        let snapshot = app.engine.borrow_mut().snapshot();
        let active = !idle(snapshot.state);
        let action = if active { STOP } else { TOGGLE };
        let title = if enrolling { tr("Profil oluşturuluyor…", "Creating profile…").to_owned() } else { presentation::title(snapshot) };
        AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, wide(&title).as_ptr());
        AppendMenuW(
            menu,
            MF_STRING,
            action,
            wide(if enrolling {
                tr("Bağlanmadan kaydet", "Save without connecting")
            } else {
                presentation::action(snapshot.state, app.active.get().is_some(), app.filled.get().contains(&true))
            })
            .as_ptr(),
        );
        if enrolling {
            if !app.connect_after.get() {
                EnableMenuItem(menu, TOGGLE as u32, MF_BYCOMMAND | MF_GRAYED);
            }
        } else if active {
            if can_retry(snapshot) {
                AppendMenuW(menu, MF_STRING, TRY_NOW, wide(tr("Şimdi dene", "Try now")).as_ptr());
            }
            if snapshot.state == State::Stopping {
                EnableMenuItem(menu, STOP as u32, MF_BYCOMMAND | MF_GRAYED);
            }
            AppendMenuW(
                menu,
                MF_STRING,
                RECOVER,
                wide(tr(
                    "Acil durdur\tCtrl+Alt+F10",
                    "Emergency stop\tCtrl+Alt+F10",
                ))
                .as_ptr(),
            );
        } else {
            AppendMenuW(
                menu,
                MF_STRING,
                REPAIR_DNS,
                wide(tr("Geçici DNS kurallarını temizle…", "Clean up temporary DNS rules…")).as_ptr(),
            );
        }
        let enabled = crate::daily::startup(None).unwrap_or(false);
        AppendMenuW(
            menu,
            MF_STRING | if enabled { MF_CHECKED } else { MF_UNCHECKED },
            STARTUP,
            wide(tr("Windows ile başlat", "Start with Windows")).as_ptr(),
        );
        AppendMenuW(
            menu,
            MF_STRING,
            HEALTH,
            wide(tr("Oturum raporu", "Session report")).as_ptr(),
        );
        AppendMenuW(menu, MF_SEPARATOR, 0, null());
        AppendMenuW(menu, MF_STRING, QUIT, wide(tr("Çıkış", "Quit")).as_ptr());
        let mut p = POINT { x: 0, y: 0 };
        GetCursorPos(&mut p);
        SetForegroundWindow(hwnd);
        let selected = TrackPopupMenu(
            menu,
            TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
            p.x,
            p.y,
            0,
            hwnd,
            null(),
        ) as usize;
        DestroyMenu(menu);
        PostMessageW(hwnd, WM_NULL, 0, 0);
        selected
    }
}
unsafe fn confirm_all(hwnd: HWND, name: &str) -> io::Result<()> {
    let (count, revision) = routeleap::routing::all_matches(name)?;
    let question = if EN.get() {
        format!("Always use the direct path for ALL installations named {name}?\n{count} saved matches and any future installations will be affected.")
    } else {
        format!("{name} adlı TÜM kurulumlar her zaman doğrudan bağlansın mı?\nKayıtlı {count} eşleşme ve gelecekteki kurulumlar etkilenecek.")
    };
    if unsafe { message(hwnd, &question, MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION) } == IDYES {
        routeleap::routing::exclude_all(name, revision)?;
    }
    Ok(())
}

unsafe fn row_actions(hwnd: HWND, app: &App, key: &routeleap::routing::Key) -> io::Result<()> {
    use routeleap::routing;
    unsafe {
        let exception = app.exceptions_page.get();
        let menu = CreatePopupMenu();
        if menu.is_null() { return Err(io::Error::last_os_error()); }
        let add = |id, label: &str| { AppendMenuW(menu, MF_STRING, id, wide(label).as_ptr()); };
        if exception {
            add(1, tr("Otomatik algılamaya geri aç", "Allow automatic detection"));
        } else {
            add(1, tr("Yalnız bu kaydı kaldır", "Remove only this entry"));
            if !key.app || key.hash.is_some() {
                add(2, tr("Her zaman doğrudan bağlan", "Always connect directly"));
            }
            if key.app { add(3, tr("Aynı adlı tüm uygulamalar doğrudan…", "All apps with this name direct…")); }
        }
        if key.hash.is_some() { add(4, tr("Yeniden eşleştir…", "Reassign installation…")); }
        let mut rect = RECT::default();
        GetWindowRect(GetDlgItem(hwnd, ROUTE_REMOVE as _), &mut rect);
        let action = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_NONOTIFY, rect.left, rect.bottom, 0, hwnd, null());
        DestroyMenu(menu);
        let selected = || {
            let index = SendMessageW(GetDlgItem(hwnd, ROUTE_LIST as _), LB_GETCURSEL, 0, 0);
            index >= 0 && app.exceptions_page.get() == exception
                && app.route_rows.borrow().get(index as usize).is_some_and(|row| row.contains(key))
        };
        if !selected() { return Ok(()); }
        match action {
            1 | 2 => routing::change_row(key, exception, action == 2),
            3 => confirm_all(hwnd, &key.name),
            4 => {
                let original = if routing::needs_original(key, exception)? {
                    if message(hwnd, tr(
                        "Önce bu kaydın eski uygulama dosyasını seç. Dosya yoksa eşleştirme yapılmaz; yeni bir kayıt ekleyebilirsin.",
                        "Select the original executable first. If missing, add a new entry instead. No permission will transfer.",
                    ), MB_OKCANCEL | MB_ICONINFORMATION) != IDOK { return Ok(()); }
                    let Some(old) = choose_app(hwnd) else { return Ok(()) };
                    Some(old)
                } else { None };
                let Some(path) = choose_app(hwnd) else { return Ok(()) };
                let plan = routing::rebind(key, exception, original.as_deref(), &path)?;
                let scope = if exception { tr("Doğrudan", "Direct") } else { tr("Tünel", "Tunnel") };
                let prompt = format!("{}: {}\n{} → {}", tr("Yalnız bu kurulumu değiştir?", "Reassign only this installation?"), scope, key.label(), plan.label());
                if message(hwnd, &prompt, MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION) == IDYES && selected() {
                    plan.confirm()?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

unsafe fn dispatch(hwnd: HWND, app: &App, launch: Launch) {
    unsafe {
        let state = app.engine.borrow_mut().snapshot().state;
        if launch != Launch::Login { show(hwnd); }
        if app.enrollment.borrow().is_some() { return; }
        match launch.request(state, app.active.get().is_some()) {
            Request::Show => return,
            Request::Ensure => {
                let result = app.engine.borrow_mut().ensure_connected();
                if let Err(e) = result {
                    show(hwnd);
                    error(hwnd, e);
                }
            }
            Request::FirstConnection => first_connection(hwnd, app),
            Request::Connect => connect(hwnd, app),
        }
        refresh(hwnd, app);
    }
}

unsafe fn manual_stop(hwnd: HWND, app: &App, emergency: bool) {
    // Don't let a queued explicit Connect or a late enrollment restart us.
    app.inbox.take(Launch::Connect);
    app.connect_after.set(false);
    let result = app.engine.borrow_mut().stop();
    unsafe {
        if emergency && crate::automatic::emergency_stop().is_err_and(|e| e.kind() != io::ErrorKind::NotFound) {
            message(hwnd, tr("Acil durdurma doğrulanamadı. Oturum raporunu kontrol et.",
                "Emergency stop unconfirmed. Check the session report."), MB_OK | MB_ICONWARNING);
        }
        if let Err(e) = result {
            message(hwnd, failure_text(e.kind(), Failure::Storage), MB_OK | MB_ICONWARNING);
        }
    }
}

unsafe fn command(hwnd: HWND, app: &App, id: usize) -> bool {
    unsafe {
        // A dialog or a queued command can outlive the state that enabled it.
        if matches!(id, SELECT | DELETE) && !idle(app.engine.borrow_mut().snapshot().state) {
            return false;
        }
        if app.enrollment.borrow().is_some() && !matches!(id, QUIT | UPDATE_EXIT | SHOW) {
            if matches!(id, TOGGLE | STOP | RECOVER) {
                manual_stop(hwnd, app, id == RECOVER);
                text(app.toggle, tr("Yalnızca kaydedilecek", "Saving only"));
                EnableWindow(app.toggle, 0);
            }
            return false;
        }
        match id {
            LEARNING => {
                if let Err(e) = routeleap::routing::set_learning(!routeleap::routing::learning()) { error(hwnd, e); }
                refresh(hwnd, app);
                return false;
            }
            LEARNING_SUMMARY => {
                app.exceptions_page.set(false);
                route_page(hwnd, app);
                return false;
            }
            DOCTOR => {
                start_doctor(hwnd, app, None);
                return false;
            }
            DOCTOR_CANCEL => {
                routeleap::doctor::cancel_observation();
                refresh(hwnd, app);
                return false;
            }
            ROUTE_LIST => {
                let index = SendMessageW(GetDlgItem(hwnd, ROUTE_LIST as _), LB_GETCURSEL, 0, 0);
                let is_app = index >= 0 && app.route_rows.borrow().get(index as usize).is_some_and(|row| row.key.app);
                text(GetDlgItem(hwnd, DIAGNOSE as _), if is_app {
                    tr("Uygulamayı gözlemle", "Observe application")
                } else { tr("Tanıla ve Onar", "Diagnose and repair") });
                return false;
            }
            DOCTOR_COPY => {
                if copy_summary(hwnd, app.report.borrow().as_deref()).is_err() {
                    message(hwnd, tr("Özet panoya kopyalanamadı.", "Could not copy the summary to the clipboard."), MB_OK | MB_ICONWARNING);
                } else {
                    message(hwnd, tr("Panoya kopyalandı.", "Copied to the clipboard."), MB_OK | MB_ICONINFORMATION);
                }
                return false;
            }
            ADD_APP => {
                if let Some(path) = choose_app(hwnd) {
                    match routeleap::routing::add_app(&path, app.exceptions_page.get()) {
                        Ok(()) => update_routes(hwnd, app),
                        Err(e) => error(hwnd, e),
                    }
                }
                return false;
            }
            DIAGNOSE | COVER => {
                let index = SendMessageW(GetDlgItem(hwnd, ROUTE_LIST as _), LB_GETCURSEL, 0, 0);
                let selected = if index >= 0 { app.route_rows.borrow().get(index as usize).cloned() } else { None };
                if let Some(row) = selected {
                    let Some(key) = row.target(hwnd, app, id) else { return false };
                    let name = &key.name;
                    if id == DIAGNOSE {
                        start_doctor(hwnd, app, Some(key));
                    } else if key.app {
                        message(hwnd, tr("Alt alan adları yalnızca siteler için kapsanabilir.", "Subdomains apply only to sites."), MB_OK | MB_ICONINFORMATION);
                    } else if message(hwnd, tr("Bu sitenin tüm alt alan adları da kapsansın mı?", "Include all subdomains of this site?"), MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION) == IDYES {
                        if let Err(e) = routeleap::routing::cover(name) { error(hwnd, e); }
                        update_routes(hwnd, app);
                    }
                } else {
                    message(hwnd, tr("Önce bir yol seç.", "Select a route first."), MB_OK | MB_ICONINFORMATION);
                }
                return false;
            }
            ROUTES => {
                if app.routes_page.get() {
                    page(hwnd, app, false);
                } else {
                    routeleap::routing::request_sample();
                    route_page(hwnd, app);
                }
                return false;
            }
            ROUTE_ACTIVE | ROUTE_EXCEPTIONS => {
                app.exceptions_page.set(id == ROUTE_EXCEPTIONS);
                text(GetDlgItem(hwnd, ROUTE_SEARCH as _), "");
                route_page(hwnd, app);
                return false;
            }
            ROUTE_SEARCH => {
                if app.routes_page.get() { update_routes(hwnd, app); }
                return false;
            }
            ROUTE_REFRESH => {
                routeleap::routing::request_sample();
                update_routes(hwnd, app);
                return false;
            }
            ROUTE_ADD => {
                let input = GetDlgItem(hwnd, ROUTE_INPUT as _);
                let mut value = [0u16; 254];
                let len = GetWindowTextW(input, value.as_mut_ptr(), value.len() as i32);
                let name = String::from_utf16_lossy(&value[..len as usize]);
                let name = name.trim();
                let is_app = name.to_ascii_lowercase().ends_with(".exe");
                let result = if app.exceptions_page.get() {
                    if is_app { confirm_all(hwnd, name) } else { routeleap::routing::exclude_site(name) }
                } else {
                    routeleap::routing::add_site(name)
                };
                match result {
                    Ok(()) => { text(input, ""); update_routes(hwnd, app); }
                    Err(e) if !app.exceptions_page.get() && e.kind() == io::ErrorKind::AlreadyExists => {
                        text(input, "");
                        text(GetDlgItem(hwnd, ROUTE_SEARCH as _), name.trim_end_matches('.'));
                        update_routes(hwnd, app);
                        text(GetDlgItem(hwnd, ROUTE_LABEL as _), tr(
                            "Bu site zaten kayıtlı. Yeniden eklemen gerekmiyor.",
                            "This site is already saved. No need to add it again.",
                        ));
                    }
                    Err(e) if matches!(e.kind(), io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData) => {
                        message(hwnd, if app.exceptions_page.get() { tr("Geçerli bir alan adı veya yol içermeyen uygulama.exe gir.", "Enter a valid domain or application.exe basename.") } else { tr("Geçerli bir alan adı gir.", "Enter a valid domain.") }, MB_OK | MB_ICONWARNING);
                    }
                    Err(e) => error(hwnd, e),
                }
                return false;
            }
            ROUTE_REMOVE => {
                let index = SendMessageW(GetDlgItem(hwnd, ROUTE_LIST as _), LB_GETCURSEL, 0, 0);
                let selected = if index >= 0 { app.route_rows.borrow().get(index as usize).cloned() } else { None };
                if let Some(row) = selected {
                    let Some(key) = row.target(hwnd, app, id) else { return false };
                    if row.protected {
                        message(hwnd, tr("Bu varsayılan istisna korumalıdır.", "This default exclusion is protected."), MB_OK | MB_ICONINFORMATION);
                    } else if let Err(e) = row_actions(hwnd, app, &key) {
                        if e.kind() == io::ErrorKind::PermissionDenied {
                            message(hwnd, tr("Kurulum konumu veya uygulama kimliği eşleşmedi. Önceki tercih korundu.", "Installation or application identity did not match. The previous choice was kept."), MB_OK | MB_ICONWARNING);
                        } else {
                            error(hwnd, e);
                        }
                    }
                    update_routes(hwnd, app);
                }
                return false;
            }
            ROUTE_RESET => {
                let plan = match routeleap::routing::reset_preview() {
                    Ok(value) => value,
                    Err(e) => { error(hwnd, e); return false; }
                };
                let prompt = if EN.get() {
                    format!("Remove {} learned routes?\n{} manual sites, applications, scopes and exclusions will be kept.", plan.removed, plan.kept)
                } else {
                    format!("Öğrenilen {} yol silinsin mi?\n{} manuel site, uygulama, kapsam ve istisna kaydı korunacak.", plan.removed, plan.kept)
                };
                if message(hwnd, &prompt, MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION) == IDYES {
                    match routeleap::routing::reset(plan) {
                        Ok(epoch) if app.engine.borrow_mut().snapshot().state == State::Active => {
                            app.reset_wait.set(Some((epoch, std::time::Instant::now())));
                        }
                        Ok(_) => {}
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            message(hwnd, tr("Liste değişti. Yeniden gözden geçir.", "The list changed. Review it again."), MB_OK | MB_ICONWARNING);
                        }
                        Err(e) => error(hwnd, e),
                    }
                    update_routes(hwnd, app);
                }
                return false;
            }
            FILTERS => {
                if matches!(app.engine.borrow_mut().snapshot().state, State::Off | State::Failed) {
                    filter_menu(hwnd);
                }
                return false;
            }
            SLOTS => {
                app.last.set(None);
                refresh(hwnd, app);
                return false;
            }
            CURRENT if app.active.get().is_none() => {
                if let Some(path) = choose_file(hwnd, false) {
                    import(hwnd, app, path);
                }
                return false;
            }
            UPDATE | UPDATE_BADGE | BETA => {
                let mut updater = app.updater.borrow_mut();
                if id == BETA {
                    let enabled = SendMessageW(GetDlgItem(hwnd, BETA as _), BM_GETCHECK, 0, 0) == BST_CHECKED as isize;
                    updater.set_beta(enabled);
                } else if updater.available().is_some() {
                    updater.install();
                } else if id == UPDATE {
                    updater.check();
                }
                drop(updater);
                update_labels(hwnd, app);
                return false;
            }
            SETTINGS | CURRENT => {
                page(hwnd, app, !app.settings.get());
                return false;
            }
            THEME => {
                app.dark.set(!app.dark.get());
                // ComCtl32 v6 otherwise paints black checkbox text over our dark card.
                let theme = if app.dark.get() { w!("") } else { null() };
                for id in [STARTUP, BETA] {
                    windows_sys::Win32::UI::Controls::SetWindowTheme(
                        GetDlgItem(hwnd, id as i32), theme, theme,
                    );
                }
                InvalidateRect(hwnd, null(), 1);
                for (child, ..) in &app.controls {
                    InvalidateRect(*child, null(), 1);
                }
            }
            LANGUAGE => {
                EN.set(!EN.get());
                labels(hwnd);
                page(hwnd, app, true);
            }
            HEALTH => {
                routeleap::routing::request_sample();
                let snapshot = app.engine.borrow_mut().snapshot();
                let s = snapshot.session;
                let [p50, p95, p99, max] = s.ipc_in_us;
                let state = presentation::title(snapshot);
                let last_error = snapshot.error.map(|kind| (kind, snapshot.failure)).or(app.last_error.get())
                    .map_or(tr("yok", "none"), |(kind, failure)| failure_text(kind, failure));
                let mut report = format!(
                    "RouteLeap {} · {state}\n{}\n\n{} ↑ / ↓ (B): {} / {}\n{}: {}\nUDP ↑ / ↓: {} / {}\n{}: {} / {}\n{}: {} / {}\n{}: {} / {}\nIPC ↓ p50 / p95 / p99 / max (µs): {}",
                    env!("CARGO_PKG_VERSION"),
                    format_args!("{}\n{}: {last_error}\n{}: {}", presentation::timing(snapshot, std::time::SystemTime::now()),
                        tr("Son hata", "Last error"), tr("Oturum nesli", "Session generation"), snapshot.generation),
                    tr("Tünel", "Tunnel"),
                    s.tx,
                    s.rx,
                    tr("Tepe akış", "Peak flows"),
                    s.peak_flows,
                    s.udp[0],
                    s.udp[1],
                    tr("MTU üstü TCP / UDP", "Oversize TCP / UDP"),
                    s.oversize[0],
                    s.oversize[1],
                    tr("Düşen paket / IPC hatası", "Drops / IPC errors"),
                    s.drops,
                    s.ipc_errors,
                    tr("Yeniden bağlantı / el sıkışma", "Reconnects / rehandshakes"),
                    s.reconnects,
                    s.rekeys,
                    if max == 0 {
                        tr("Örnek yok", "No samples").to_owned()
                    } else {
                        format!("{p50} / {p95} / {p99} / {max}")
                    },
                );
                if snapshot.state == State::Active {
                    report.push_str("\n\n");
                    report.push_str(match routeleap::routing::internet() {
                        "verified" => tr("Tünel hazır · İnternet doğrulandı.", "Tunnel ready · Internet verified."),
                        "dns-failed" => tr("İnternet kontrolü başarısız: DNS.", "Internet check failed: DNS."),
                        "tls-failed" => tr("İnternet kontrolü başarısız: TLS.", "Internet check failed: TLS."),
                        "no-path" => tr("İnternet kontrolü başarısız: yol yok.", "Internet check failed: no path."),
                        _ => tr("İnternet kontrol ediliyor.", "Checking internet."),
                    });
                }
                report.push_str(if app.active.get().is_some() { tr(
                    "\n\nYerel profil: seçili ve bu Windows hesabında saklı. Sağlayıcı kayıt durumu ayrıca doğrulanmadı.",
                    "\n\nLocal profile: selected and saved in this Windows account. Provider registration status has not been independently checked.",
                ) } else { tr(
                    "\n\nYerel profil: seçili profil yok. Sağlayıcı kayıt durumu bilinmiyor.",
                    "\n\nLocal profile: none selected. Provider registration status is unknown.",
                ) });
                let products = security_products();
                if !products.is_empty() {
                    report.push_str(&format!("\n{}: {}. {}", tr("Güvenlik yazılımı kayıtları bulundu", "Security software registry entries found"), products.join(", "), tr("Bu bilgi tek başına çakışma göstermez.", "This does not by itself indicate a conflict.")));
                }
                app.history.borrow().describe(&mut report);
                let mut report = report.replace('\n', "\r\n");
                report.push_str("\r\n\r\n");
                report.push_str(&crate::daily::timeline(EN.get()));
                show(hwnd);
                doctor_page(hwnd, app, Some(report));
                return false;
            }
            REPAIR_DNS => {
                if matches!(app.engine.borrow_mut().snapshot().state, State::Off | State::Failed) {
                    match crate::automatic::repair_dns() {
                        Ok(()) => message(hwnd, tr(
                            "RouteLeap’in geçici DNS kuralları temizlendi. DNS önbelleği yenilendi.",
                            "RouteLeap temporary DNS rules were cleared and the DNS cache refreshed.",
                        ), MB_OK | MB_ICONINFORMATION),
                        Err(e) if e.raw_os_error() == Some(1223) => return false,
                        Err(_) => message(hwnd, tr(
                            "Temizlik doğrulanamadı. Diğer RouteLeap oturumlarını kapatıp yeniden dene.",
                            "Cleanup was not verified. Close other RouteLeap sessions and try again.",
                        ), MB_OK | MB_ICONWARNING),
                    };
                }
                return false;
            }
            RECOVER | STOP => manual_stop(hwnd, app, id == RECOVER),
            SHOW => show(hwnd),
            QUIT => {
                manual_stop(hwnd, app, false);
                return true;
            }
            UPDATE_EXIT => return true,
            TRY_NOW => {
                let mut engine = app.engine.borrow_mut();
                if can_retry(engine.snapshot()) { engine.try_now(); }
            }
            TOGGLE => {
                if idle(app.engine.borrow_mut().snapshot().state) {
                    if app.active.get().is_none() {
                        first_connection(hwnd, app);
                    } else {
                        connect(hwnd, app);
                    }
                }
            }
            IMPORT => {
                if let Some(path) = choose_file(hwnd, false) {
                    import(hwnd, app, path);
                }
            }
            SELECT => {
                if let Err(e) = profiles::select(slot(app)) {
                    error(hwnd, e);
                }
            }
            DELETE => {
                if message(
                    hwnd,
                    tr("Seçili profil silinsin mi?", "Delete the selected profile?"),
                    MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2,
                ) == IDYES && let Err(e) = profiles::remove(slot(app)) {
                    error(hwnd, e);
                }
            }
            STARTUP => {
                let result = crate::daily::startup(None).and_then(|enabled| crate::daily::startup(Some(!enabled)));
                refresh_preferences(hwnd);
                if let Err(e) = result { error(hwnd, e); }
            }
            _ => {}
        }
        if matches!(id, SELECT | DELETE | LANGUAGE) {
            refresh_profiles(app);
        }
        refresh(hwnd, app);
        false
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Launch {
    Panel,
    Connect,
    Login,
}



pub(crate) fn run(launch: Launch) -> io::Result<()> {
    unsafe {
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let inbox = Inbox::open()?;
        let mutex = CreateMutexW(null(), 0, w!("Local\\RouteLeapDailyInstance"));
        if mutex.is_null() {
            return Err(io::Error::last_os_error());
        }
        if GetLastError() == ERROR_ALREADY_EXISTS {
            let result = inbox.forward(launch);
            CloseHandle(mutex);
            return result;
        }
        let result = run_window(launch, inbox);
        CloseHandle(mutex);
        result
    }
}
unsafe fn update_labels(hwnd: HWND, app: &App) {
    use crate::update::Status;
    let updater = app.updater.borrow();
    let state = updater.status();
    let busy = matches!(state, Status::Checking | Status::Installing);
    unsafe {
        let button = GetDlgItem(hwnd, UPDATE as _);
        let beta = GetDlgItem(hwnd, BETA as _);
        let badge = GetDlgItem(hwnd, UPDATE_BADGE as _);
        let version = updater.available();
        let caption = match state {
            Status::Disabled => tr("Güncelleme kanalı henüz açılmadı", "Update channel not configured"),
            Status::Checking => tr("Kontrol ediliyor…", "Checking…"),
            Status::Current => tr("Güncel · Tekrar kontrol et", "Up to date · Check again"),
            Status::Installing => tr("Güncelleme doğrulanıyor…", "Verifying update…"),
            Status::Failed => updater.error().unwrap_or(tr("Güncelleme başarısız · Yeniden dene", "Update failed · Retry")),
            Status::Idle | Status::Available => tr("Güncellemeleri kontrol et", "Check for updates"),
        };
        if let Some(version) = version.filter(|_| !busy && state != Status::Failed) {
            text(button, &format!("{} · v{version}", tr("Güncelle", "Update")));
            text(badge, tr("Güncelleme var", "Update available"));
        } else {
            text(button, caption);
        }
        let visible = version.is_some() && !busy && !app.settings.get() && !app.routes_page.get() && !app.doctor_page.get();
        ShowWindow(badge, if visible { SW_SHOWNA } else { SW_HIDE });
        EnableWindow(button, (!busy && state != Status::Disabled).into());
        EnableWindow(beta, (!busy).into());
        SendMessageW(beta, BM_SETCHECK, if updater.beta() { BST_CHECKED } else { BST_UNCHECKED } as usize, 0);
    }
}

unsafe fn labels(hwnd: HWND) {
    for (id, label) in [
        (THEME, tr("Tema", "Theme")),
        (ROUTES, tr("Yollar", "Routes")),
        (DOCTOR, tr("Bağlantı Doktoru", "Connection Doctor")),
        (DOCTOR_COPY, tr("Anonim teşhis özeti kopyala", "Copy anonymous diagnostic summary")),
        (DOCTOR_CANCEL, tr("Gözlemi iptal et", "Cancel observation")),
        (ADD_APP, tr("+ Uygulama (.exe) ekle", "+ Add application (.exe)")),
        (DIAGNOSE, tr("Tanıla ve Onar", "Diagnose and repair")),
        (COVER, tr("Alt alan adlarını da kapsa", "Include subdomains")),
        (ROUTE_LABEL, tr("Yolları ve akışları ara", "Search routes and flows")),
        (ROUTE_ACTIVE, tr("Yol kuralları", "Route rules")),
        (ROUTE_EXCEPTIONS, tr("İstisnalar", "Exclusions")),
        (ROUTE_ADD, tr("Ekle", "Add")),
        (ROUTE_REMOVE, tr("Doğrudan / kaldır", "Direct / remove")),
        (ROUTE_REFRESH, tr("Yenile", "Refresh")),
        (ROUTE_RESET, tr("Öğrenileni sil", "Reset learned")),
        (FILTERS, tr("Gelişmiş filtreler", "Advanced filters")),
        (LANGUAGE, tr("English", "Türkçe")),
        (PROFILES, tr("WireGuard &profilleri", "WireGuard &profiles")),
        (PREFERENCES, tr("Tercihler", "Preferences")),
        (IMPORT, tr("İçe aktar…", "Import…")),
        (SELECT, tr("Seç", "Select")),
        (DELETE, tr("Sil", "Delete")),
        (QUIT, tr("Çıkış", "Quit")),
        (HEALTH, tr("Oturum raporu", "Session report")),
        (
            HINT,
            tr(
                "IPv4 · UDP 2408 / 51820.\r\nProfili veya filtreleri değiştirmek için bağlantıyı kes.",
                "IPv4 · UDP 2408 / 51820.\r\nDisconnect to change profiles or DNS filters.",
            ),
        ),
        (STARTUP, tr("Windows ile başlat", "Start with Windows")),
        (BETA, tr("Betaları dahil et", "Include beta releases")),
    ] {
        unsafe {
            text(GetDlgItem(hwnd, id as i32), label);
        }
    }
}

unsafe fn run_window(launch: Launch, inbox: Inbox) -> io::Result<()> {
    unsafe {
        let _graphics = design::Graphics::start()?;
        let resume = crate::automatic::resume_event()?;
        let instance = GetModuleHandleW(null());
        let icon = crate::brand::make_icon();
        if icon.is_null() {
            return Err(io::Error::last_os_error());
        }
        let class = WNDCLASSW {
            lpfnWndProc: Some(wndproc),
            hInstance: instance,
            hIcon: icon,
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            lpszClassName: CLASS,
            ..zeroed()
        };
        if RegisterClassW(&class) == 0 {
            return Err(io::Error::last_os_error());
        }
        let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;
        let hwnd = CreateWindowExW(
            0,
            CLASS,
            w!("RouteLeap"),
            style,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            700,
            440,
            null_mut(),
            null_mut(),
            instance,
            null(),
        );
        if hwnd.is_null() {
            let e = io::Error::last_os_error();
            UnregisterClassW(CLASS, instance);
            return Err(e);
        }
        let mut app = App {
            engine: RefCell::new(Engine::default()),
            inbox,
            notice: Cell::new(Notice::Quiet),
            last_error: Cell::new(None),
            success_age: Cell::new(0),
            report: RefCell::default(),
            updater: std::cell::LazyCell::new(|| RefCell::new(crate::update::Updater::new())),
            icon,
            tray: Cell::new(false),
            taskbar: RegisterWindowMessageW(w!("TaskbarCreated")),
            stats: null_mut(),
            toggle: null_mut(),
            slots: null_mut(),
            controls: Vec::new(),
            fonts: Cell::new([null_mut(); 5]),
            settings: Cell::new(false),
            routes_page: Cell::new(false),
            exceptions_page: Cell::new(false),
            doctor_page: Cell::new(false),
            doctor_view: Cell::new(u64::MAX),
            doctor_job: RefCell::default(),
            route_view: Cell::new(0),
            reset_wait: Cell::new(None),
            stats_view: Cell::new(u64::MAX),
            saved_count: Cell::new(0),
            active_count: Cell::new(0),
            route_rows: RefCell::default(),
            scale: Cell::new(96),
            history: RefCell::default(),
            dark: Cell::new(false),
            last: Cell::new(None),
            active: Cell::new(None),
            filled: Cell::new([false; 8]),
            enrollment: RefCell::default(),
            connect_after: Cell::new(false),
            emergency_pending: Cell::new(false),
        };
        let button = w!("BUTTON");
        let label = w!("STATIC");
        let tab = WS_TABSTOP;
        let center = 1; // SS_CENTER
        control(hwnd, &mut app, label, "RouteLeap", 0, TITLE, [65, 9, 120, 27]);
        control(hwnd, &mut app, label, concat!("v", env!("CARGO_PKG_VERSION")), 0, VERSION, [66, 36, 118, 20]);
        control(hwnd, &mut app, button, "", tab, UPDATE_BADGE, [185, 14, 130, 36]);
        app.toggle = status::create(hwnd, &mut app.controls);
        control(hwnd, &mut app, button, "", tab, CURRENT, [42, 355, 368, 40]);
        app.stats = control(hwnd, &mut app, label, "", center, STATS, [22, 433, 408, 25]);
        control(hwnd, &mut app, button, "", tab | BS_AUTOCHECKBOX as u32 | BS_PUSHLIKE as u32, LEARNING, [32, 397, 205, 34]);
        control(hwnd, &mut app, button, "", tab, LEARNING_SUMMARY, [241, 397, 179, 34]);
        control(hwnd, &mut app, button, "", tab, SETTINGS, [320, 14, 110, 36]);
        control(hwnd, &mut app, label, "", 0, PROFILES, [40, 87, 348, 24]);
        app.slots = control(
            hwnd, &mut app, w!("COMBOBOX"), "",
            tab | CBS_DROPDOWNLIST as u32 | WS_VSCROLL, SLOTS, [40, 123, 208, 240],
        );
        control(hwnd, &mut app, button, "", tab, SELECT, [256, 118, 74, 34]);
        control(hwnd, &mut app, button, "", tab, DELETE, [338, 118, 74, 34]);
        control(hwnd, &mut app, button, "", tab, IMPORT, [40, 162, 372, 38]);
        control(hwnd, &mut app, label, "", 0, HINT, [40, 210, 372, 43]);
        control(hwnd, &mut app, label, "", 0, PREFERENCES, [40, 279, 335, 23]);
        let checkbox = tab | BS_AUTOCHECKBOX as u32;
        control(hwnd, &mut app, button, "", checkbox, STARTUP, [40, 307, 193, 27]);
        control(hwnd, &mut app, button, "", checkbox, BETA, [235, 307, 177, 27]);
        control(hwnd, &mut app, button, "", tab, UPDATE, [40, 345, 372, 40]);
        control(hwnd, &mut app, button, "", tab, THEME, [40, 395, 102, 40]);
        control(hwnd, &mut app, button, "", tab, LANGUAGE, [150, 395, 110, 40]);
        control(hwnd, &mut app, button, "", tab, FILTERS, [268, 395, 144, 40]);
        control(hwnd, &mut app, button, "", tab, HEALTH, [12, 474, 108, 36]);
        control(hwnd, &mut app, button, "", tab, ROUTES, [122, 474, 126, 36]);
        control(hwnd, &mut app, button, "", tab, DOCTOR, [250, 474, 126, 36]);
        control(hwnd, &mut app, button, "", tab, ROUTE_ACTIVE, [40, 70, 180, 34]);
        control(hwnd, &mut app, button, "", tab, ROUTE_EXCEPTIONS, [226, 70, 186, 34]);
        control(hwnd, &mut app, label, "", 0, ROUTE_LABEL, [40, 108, 372, 25]);
        control(hwnd, &mut app, w!("EDIT"), "", tab | WS_BORDER | ES_AUTOHSCROLL as u32, ROUTE_SEARCH, [40, 133, 372, 28]);
        control(hwnd, &mut app, w!("LISTBOX"), "", tab | WS_BORDER | WS_VSCROLL | WS_HSCROLL | LBS_NOTIFY as u32, ROUTE_LIST, [40, 165, 372, 78]);
        let route_input = control(hwnd, &mut app, w!("EDIT"), "", tab | WS_BORDER | ES_AUTOHSCROLL as u32, ROUTE_INPUT, [40, 249, 246, 30]);
        SendMessageW(route_input, EM_LIMITTEXT, 253, 0);
        control(hwnd, &mut app, button, "", tab, ROUTE_ADD, [292, 245, 120, 38]);
        control(hwnd, &mut app, button, "", tab, ADD_APP, [40, 284, 230, 35]);
        control(hwnd, &mut app, button, "", tab, ROUTE_REFRESH, [276, 284, 136, 35]);
        control(hwnd, &mut app, button, "", tab, ROUTE_REMOVE, [40, 322, 230, 35]);
        control(hwnd, &mut app, button, "", tab, ROUTE_RESET, [276, 322, 136, 35]);
        control(hwnd, &mut app, button, "", tab, DIAGNOSE, [40, 360, 180, 35]);
        control(hwnd, &mut app, button, "", tab, COVER, [225, 360, 187, 35]);
        control(hwnd, &mut app, w!("EDIT"), "", tab | WS_BORDER | WS_VSCROLL | ES_MULTILINE as u32 | ES_READONLY as u32 | ES_AUTOVSCROLL as u32, DOCTOR_TEXT, [40, 90, 372, 250]);
        control(hwnd, &mut app, button, "", tab, DOCTOR_COPY, [40, 350, 372, 38]);
        control(hwnd, &mut app, button, "", tab, DOCTOR_CANCEL, [40, 394, 372, 34]);
        control(hwnd, &mut app, button, "", tab, QUIT, [378, 474, 62, 36]);
        labels(hwnd);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, (&mut app as *mut App) as isize);
        // Prove that the window can dispatch a posted message, not just that
        // CreateProcess succeeded. Defer all mutable state and network work.
        let timer = SetTimer(hwnd, 1, 1000, None);
        let first_launch = std::env::args_os().nth(1).is_some_and(|v| v.to_string_lossy().starts_with("--first-launch="));
        let ready = (|| -> io::Result<()> {
            if timer == 0 || app.controls.iter().any(|(child, ..)| child.is_null()) {
                return Err(io::Error::other("Panel initialization failed"));
            }
            if first_launch {
                layout(hwnd, &app);
                ShowWindow(hwnd, SW_SHOWNORMAL);
                let mut sentinel: MSG = zeroed();
                if IsWindowVisible(hwnd) == 0 || PostMessageW(hwnd, FIRST_FRAME, 0, 0) == 0
                    || GetMessageW(&mut sentinel, hwnd, FIRST_FRAME, FIRST_FRAME) <= 0
                    || DispatchMessageW(&sentinel) != 1
                {
                    return Err(io::Error::other("Panel is not responding"));
                }
                crate::first_launch::panel_ready()?;
            }
            Ok(())
        })();
        if let Err(error) = ready {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            DestroyWindow(hwnd);
            return Err(error);
        }
        DragAcceptFiles(hwnd, 1);
        load_profiles(&app, launch == Launch::Login);
        let active = app.active.get();
        if let Some(n) = active {
            SendMessageW(app.slots, CB_SETCURSEL, (n - 1) as usize, 0);
        }
        layout(hwnd, &app);
        page(hwnd, &app, false);
        refresh(hwnd, &app);
        if launch != Launch::Login || !app.tray.get() {
            ShowWindow(hwnd, SW_SHOW);
            SetFocus(app.toggle);
        }
        // panel_ready has authenticated setup and received its commit. Do not
        // start a worker while the candidate can still be rolled back.
        if first_launch || launch == Launch::Login {
            dispatch(hwnd, &app, Launch::Login);
        } else if launch == Launch::Connect {
            dispatch(hwnd, &app, launch);
        }
        let mut foreground = IsWindowVisible(hwnd) != 0 && IsIconic(hwnd) == 0 && GetForegroundWindow() == hwnd;
        routeleap::routing::set_foreground(foreground);
        // Session 0 cannot receive the interactive desktop's hotkeys.
        let hotkey = RegisterHotKey(hwnd, RECOVER as i32, MOD_CONTROL | MOD_ALT | MOD_NOREPEAT, VK_F10.into()) != 0;
        app.updater.borrow_mut().tick();
        update_labels(hwnd, &app);
        let mut sampled = std::time::Instant::now();
        let mut maintenance = sampled;
        let mut msg: MSG = zeroed();
        let result = {
            loop {
                let n = GetMessageW(&mut msg, null_mut(), 0, 0);
                if n == -1 {
                    break Err(io::Error::last_os_error());
                }
                if n == 0 {
                    break Ok(());
                }
                let hotkey_stop = msg.hwnd == hwnd && msg.message == WM_HOTKEY && msg.wParam == RECOVER;
                if app.emergency_pending.replace(false) || hotkey_stop {
                    command(hwnd, &app, RECOVER);
                    if hotkey_stop { continue; }
                }
                if msg.hwnd == hwnd && msg.message == EVENT {
                    let event = msg.wParam as u32;
                    if event == WM_CLOSE {
                        tray::sync(hwnd, &app, true);
                        if app.tray.get() { ShowWindow(hwnd, SW_HIDE); }
                    } else if event == WM_TIMER {
                        for request in [Launch::Panel, Launch::Connect, Launch::Login] {
                            if app.inbox.take(request) { dispatch(hwnd, &app, request); }
                        }
                        if windows_sys::Win32::System::Threading::WaitForSingleObject(resume.as_raw_handle(), 0) == 0 {
                            crate::daily::resumed();
                        }
                        if app.updater.borrow_mut().tick() {
                            update_labels(hwnd, &app);
                        }
                        finish_enrollment(hwnd, &app);
                        finish_doctor(hwnd, &app);
                        let snapshot = app.engine.borrow_mut().snapshot();
                        let upkeep = maintenance.elapsed().as_secs() >= 10;
                        let changed = app.last.get().is_none_or(|previous|
                            previous.state != snapshot.state || previous.error != snapshot.error || previous.failure != snapshot.failure
                                || previous.retry_secs != snapshot.retry_secs || previous.manually_stopped != snapshot.manually_stopped
                                || previous.generation != snapshot.generation || (previous.outage_secs < 60 && snapshot.outage_secs >= 60));
                        if app.enrollment.borrow().is_none()
                            && (app.active.get().is_none() || snapshot.failure == Failure::Profile)
                            && (upkeep || app.last.get().is_none_or(|s| s.state != snapshot.state || s.failure != snapshot.failure))
                        {
                            load_profiles(&app, true);
                        }
                        let foreground = IsWindowVisible(hwnd) != 0 && IsIconic(hwnd) == 0 && GetForegroundWindow() == hwnd;
                        if changed || app.last.get().is_none() || foreground || app.reset_wait.get().is_some() || app.stats_view.get() != routeleap::routing::view_id()
                            || app.doctor_view.get() != routeleap::doctor::revision()
                            || sampled.elapsed() >= std::time::Duration::from_secs(10) {
                            refresh(hwnd, &app);
                            sampled = std::time::Instant::now();
                        }
                        if upkeep {
                            tray::sync(hwnd, &app, true);
                            maintenance = std::time::Instant::now();
                        }
                    } else if matches!(event, WM_ACTIVATE | WM_SIZE | WM_SHOWWINDOW) {
                        let now_foreground = IsWindowVisible(hwnd) != 0 && IsIconic(hwnd) == 0 && GetForegroundWindow() == hwnd;
                        if now_foreground != foreground {
                            foreground = now_foreground;
                            routeleap::routing::set_foreground(foreground);
                            if foreground {
                                routeleap::routing::request_sample();
                                app.last.set(None);
                                refresh(hwnd, &app);
                                sampled = std::time::Instant::now();
                            }
                        }
                    } else if event == WM_DPICHANGED {
                        layout(hwnd, &app);
                    } else if event == app.taskbar && event != 0 {
                        tray::sync(hwnd, &app, true);
                    } else if event == WM_DROPFILES {
                        let drop = msg.lParam as HDROP;
                        let len = DragQueryFileW(drop, 0, null_mut(), 0);
                        if len > 0 && DragQueryFileW(drop, u32::MAX, null_mut(), 0) == 1 {
                            let mut path = vec![0u16; len as usize + 1];
                            DragQueryFileW(drop, 0, path.as_mut_ptr(), len + 1);
                            import(
                                hwnd,
                                &app,
                                PathBuf::from(std::ffi::OsString::from_wide(&path[..len as usize])),
                            );
                        }
                        DragFinish(drop);
                    } else {
                        let id = if event == WM_COMMAND {
                            msg.lParam as usize
                        } else if event == TRAY {
                            match msg.lParam as u32 {
                                WM_LBUTTONUP | WM_LBUTTONDBLCLK => SHOW,
                                WM_RBUTTONUP | WM_CONTEXTMENU => tray_menu(hwnd, &app),
                                _ => 0,
                            }
                        } else {
                            0
                        };
                        if id != 0 && command(hwnd, &app, id) {
                            break Ok(());
                        }
                    }
                } else if msg.message == WM_KEYDOWN
                    && GetDlgCtrlID(GetFocus()) as usize != SLOTS
                    && msg.wParam == VK_ESCAPE as usize
                {
                    if app.settings.get() {
                        page(hwnd, &app, false);
                    } else {
                        PostMessageW(hwnd, WM_CLOSE, 0, 0);
                    }
                } else if msg.message == WM_KEYDOWN
                    && msg.wParam == VK_RETURN as usize
                    && GetDlgCtrlID(GetFocus()) as usize != SLOTS
                    && GetDlgCtrlID(GetFocus()) as usize != ROUTE_LIST
                    && GetDlgCtrlID(GetFocus()) as usize != ROUTE_INPUT
                    && GetDlgCtrlID(GetFocus()) as usize != ROUTE_SEARCH
                    && GetDlgCtrlID(GetFocus()) as usize != DOCTOR_TEXT
                {
                    if msg.lParam & (1 << 30) == 0 {
                        SendMessageW(GetFocus(), BM_CLICK, 0, 0);
                    }
                } else if IsDialogMessageW(hwnd, &msg) == 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
        };
        if hotkey { UnregisterHotKey(hwnd, RECOVER as i32); }
        if timer != 0 {
            KillTimer(hwnd, 1);
        }
        app.engine.borrow_mut().shutdown();
        DragAcceptFiles(hwnd, 0);
        tray::remove(hwnd, &app);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        DestroyWindow(hwnd);
        UnregisterClassW(CLASS, instance);
        for font in app.fonts.get() {
            if !font.is_null() {
                DeleteObject(font);
            }
        }
        DestroyIcon(icon);
        result
    }
}
