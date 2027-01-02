// SPDX-License-Identifier: AGPL-3.0-only
//! Native daily-use shell. All tunnel operations remain in the daily engine.
mod design;
mod discord;
mod discord_install;
mod discord_signer;
mod logon;
mod dialogs;
mod history;
mod launch;
mod preferences;
mod presentation;
mod restore;
mod status;
mod tray;
use crate::daily::{Engine, Failure, Resume, Snapshot, State};
use launch::{Inbox, Request};
use presentation::{Notice, can_retry, idle};
use routeleap::support;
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
const DOCTOR_RETRY: usize = 123;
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
const DOCTOR_NETWORK: usize = 154;
const MAINTENANCE: usize = 155;
const DOCTOR_TUNNEL: usize = 156;
const ROUTE_DETAIL: usize = 157;
const DOCTOR_TITLE: usize = 158;
const DISCORD_STARTUP: usize = 159;
const DISCORD_CHECK: usize = 160;
const DISCORD_NOTE: usize = 161;
const DISCORD_PROGRESS: usize = 162;
const SAVE_ONLY: usize = 163;
const DOCTOR_STATUS: usize = 164;
const WIDTH: i32 = 600;
const HEIGHT: i32 = 648;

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
    discord: discord::Coordinator,
    route_pending: RefCell<Option<(usize, bool, RouteRow)>>,
    notice: Cell<tray::Alerts>,
    icons: tray::Icons,
    hotkey: Cell<bool>,
    restoring: Cell<bool>,
    restore_job: RefCell<Option<std::thread::JoinHandle<io::Result<()>>>>,
    stop_epoch: Cell<u64>,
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
    doctor_problem: Cell<Option<CheckProblem>>,
    doctor_target: RefCell<Option<routeleap::routing::Key>>,
    doctor_action: Cell<usize>,
    doctor_run: Cell<Option<DoctorRun>>,
    doctor_job: RefCell<Option<std::thread::JoinHandle<io::Result<()>>>>,
    route_view: Cell<u64>,
    reset_wait: Cell<Option<(u64, std::time::Instant)>>,
    stats_view: Cell<u64>,
    saved_count: Cell<usize>,
    active_count: Cell<usize>,
    learning_caption: Cell<&'static str>,
    routes_caption: Cell<(&'static str, usize)>,
    route_rows: RefCell<Vec<RouteRow>>,
    scale: Cell<i32>,
    history: RefCell<history::History>,
    dark: Cell<bool>,
    tray_explained: Cell<bool>,
    hotkey_warned: Cell<bool>,
    profile_slots: RefCell<[Option<profiles::Slot>; 8]>,
    last: Cell<Option<Snapshot>>,
    active: Cell<Option<u8>>,
    filled: Cell<[bool; 8]>,
    enrollment: RefCell<Option<std::thread::JoinHandle<Result<u8, enroll::Failure>>>>,
    cancel_enrollment: std::sync::Arc<std::sync::atomic::AtomicBool>,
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
fn clicked(id: usize, source: LPARAM, displayed: Option<Snapshot>) -> usize {
    match id {
        QUIT if source == 1 => UPDATE_EXIT,
        TOGGLE => displayed.map_or(0, presentation::primary),
        _ => id,
    }
}

// Potentially reentrant operations are handled by the outer message loop, not here.
unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    unsafe {
        let app = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut App;
        if !app.is_null() {
            match msg {
                WM_HOTKEY if wp == RECOVER && (*app).hotkey.get() => {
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
                WM_COMMAND if wp & 0xffff == TOGGLE && (*app).enrollment.borrow().is_some() => {
                    // Finish may already be queued. Capture the choice before
                    // returning to the timer; never reinterpret it as Connect.
                    (*app).connect_after.set(false);
                    PostMessageW(hwnd, EVENT, WM_COMMAND as usize, SAVE_ONLY as isize);
                    return 0;
                }
                WM_COMMAND if (wp & 0xffff) == ROUTE_DETAIL
                    || (wp & 0xffff) == DOCTOR_TEXT
                    || ((wp & 0xffff) == ROUTE_SEARCH && (wp >> 16) != EN_CHANGE as usize)
                    || ((wp & 0xffff) == ROUTE_LIST && (wp >> 16) != LBN_SELCHANGE as usize) => return 0,
                WM_COMMAND if matches!(wp & 0xffff, ROUTE_REMOVE | DIAGNOSE | COVER) => {
                    let app = &*app;
                    let id = wp & 0xffff;
                    if app.route_pending.borrow().is_none() && let Some(row) = selected_route(hwnd, app)
                        && PostMessageW(hwnd, EVENT, WM_COMMAND as usize, id as _) != 0
                    {
                        app.route_pending.replace(Some((id, app.exceptions_page.get(), row)));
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
                WM_CTLCOLORSTATIC | WM_CTLCOLORBTN | WM_CTLCOLOREDIT | WM_CTLCOLORLISTBOX => {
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
            (&*app).cancel_enrollment.store(true, std::sync::atomic::Ordering::Release);
            if let Ok(mut engine) = (*app).engine.try_borrow_mut() {
                engine.shutdown();
            }
            (*app).discord.cancel();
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
                || matches!(msg, WM_DPICHANGED | WM_DISPLAYCHANGE | WM_EXITSIZEMOVE)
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
                        clicked(wp & 0xffff, lp, (*app).last.get()) as isize
                    } else if msg == WM_DROPFILES {
                        wp as isize
                    } else {
                        lp
                    },
                );
            }
            if msg == WM_COMMAND && wp == QUIT && lp == 1 {
                let wanted = (*app).engine.try_borrow().is_ok_and(|engine| engine.update_wanted());
                return if wanted { crate::first_launch::WANTED } else { crate::first_launch::IDLE } as isize;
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
        if style & WS_TABSTOP != 0 && !matches!(id, SLOTS | STARTUP | DISCORD_STARTUP | BETA | ROUTE_LIST | ROUTE_INPUT | ROUTE_SEARCH | ROUTE_DETAIL | DOCTOR_TEXT) {
            design::style_button(child);
        }
        controls.push((child, x, y, width, height));
        child
    }
}
unsafe fn layout(hwnd: HWND, app: &App) {
    unsafe {
        layout_at(hwnd, app, design::fit(hwnd, WIDTH, HEIGHT));
    }
}

unsafe fn layout_at(hwnd: HWND, app: &App, dpi: i32) {
    unsafe {
        app.scale.set(dpi);
        let fonts =
            [(16, 400), (22, 700), (27, 700), (16, 600), (14, 400)].map(|(size, weight)| {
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
                    TITLE | DOCTOR_TITLE => 1,
                    STATUS => 2,
                    PROFILES | PREFERENCES | TOGGLE | ROUTE_ACTIVE | ROUTE_EXCEPTIONS => 3,
                    VERSION | DISCORD_NOTE | DISCORD_PROGRESS | ROUTE_RESET | COVER
                    | DISCORD_CHECK | DIAGNOSE | ADD_APP | ROUTE_ADD | ROUTE_LABEL | ROUTE_LIST
                    | ROUTE_DETAIL | STATS | DETAILS | TIMING | DOCTOR_STATUS | HINT | HEALTH
                    | ROUTES | DOCTOR | LEARNING | LEARNING_SUMMARY | BETA => 4,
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
        if app.routes_page.get() {
            let list = GetDlgItem(hwnd, ROUTE_LIST as _);
            let selected = SendMessageW(list, LB_GETCURSEL, 0, 0);
            let top = SendMessageW(list, LB_GETTOPINDEX, 0, 0);
            let mut rows = app.route_rows.borrow_mut();
            let count = rows.len();
            SendMessageW(list, WM_SETREDRAW, 0, 0);
            SendMessageW(list, LB_RESETCONTENT, 0, 0);
            fill_list(list, &mut rows, dpi);
            if rows.len() == count {
                SendMessageW(list, LB_SETCURSEL, selected as usize, 0);
                SendMessageW(list, LB_SETTOPINDEX, top as usize, 0);
            }
            drop(rows);
            SendMessageW(list, WM_SETREDRAW, 1, 0);
            InvalidateRect(list, null(), 1);
            route_selection(hwnd, app);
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
        app.routes_page.set(false);
        app.doctor_page.set(false);
        if settings { refresh_preferences(hwnd, app); }
        show_page(hwnd, app, settings);
    }
}

unsafe fn show_page(hwnd: HWND, app: &App, settings: bool) {
    unsafe {
        app.route_rows.borrow_mut().clear();
        SendMessageW(GetDlgItem(hwnd, ROUTE_LIST as _), LB_RESETCONTENT, 0, 0);
        text(GetDlgItem(hwnd, ROUTE_INPUT as _), "");
        text(GetDlgItem(hwnd, ROUTE_SEARCH as _), "");
        app.exceptions_page.set(false);
        for &(child, ..) in &app.controls {
            let visible = match GetDlgCtrlID(child) as usize {
                TITLE | VERSION | SETTINGS | QUIT | HEALTH | ROUTES | DOCTOR | RECOVER => true,
                DOCTOR_NETWORK | DOCTOR_RETRY | DOCTOR_TUNNEL | DOCTOR_STATUS => false,
                UPDATE_BADGE => !settings && app.updater.borrow().available().is_some(),
                STATUS | DETAILS | TIMING | STATS | LEARNING | LEARNING_SUMMARY
                | DISCORD_PROGRESS => !settings,
                TOGGLE => !settings && !app.last.get().is_some_and(presentation::recovery),
                CURRENT => !settings && app.filled.get().contains(&true),
                DISCORD_CHECK | DISCORD_NOTE | DISCORD_STARTUP => false,
                ROUTE_LIST | ROUTE_INPUT | ROUTE_ADD | ROUTE_REMOVE | ROUTE_RESET | ROUTE_LABEL | ROUTE_REFRESH | ROUTE_SEARCH | ROUTE_ACTIVE | ROUTE_EXCEPTIONS | ADD_APP | DIAGNOSE | COVER | DOCTOR_TITLE | DOCTOR_TEXT | DOCTOR_COPY | DOCTOR_CANCEL | ROUTE_DETAIL => false,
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
        app.discord.render(hwnd, app);
        if app.enrollment.borrow().is_some() { EnableWindow(GetDlgItem(hwnd, SETTINGS as _), 0); }
        update_labels(hwnd, app);
        restore::render(hwnd, app);
        InvalidateRect(hwnd, null(), 0);
        if settings {
            SetFocus(GetDlgItem(hwnd, SETTINGS as _));
        } else {
            status::focus_home(hwnd, app);
        }
    }
}
unsafe fn message(hwnd: HWND, value: &str, flags: MESSAGEBOX_STYLE) -> i32 {
    unsafe { MessageBoxW(hwnd, wide(value).as_ptr(), w!("RouteLeap"), flags) }
}
fn route_tab_selected(tab: usize, exceptions: bool) -> bool {
    tab == if exceptions { ROUTE_EXCEPTIONS } else { ROUTE_ACTIVE }
}

unsafe fn route_page(hwnd: HWND, app: &App) {
    unsafe {
        show_route_controls(hwnd, app);
        update_routes(hwnd, app);
    }
}

unsafe fn show_route_controls(hwnd: HWND, app: &App) {
    unsafe {
        app.settings.set(true);
        app.routes_page.set(true);
        app.report.take();
        app.doctor_page.set(false);
        let exceptions = app.exceptions_page.get();
        for tab in [ROUTE_ACTIVE, ROUTE_EXCEPTIONS] {
            let child = GetDlgItem(hwnd, tab as _);
            SendMessageW(child, BM_SETCHECK, usize::from(route_tab_selected(tab, exceptions)), 0);
            InvalidateRect(child, null(), 0);
        }
        for &(child, ..) in &app.controls {
            let id = GetDlgCtrlID(child) as usize;
            let visible = matches!(id, TITLE | VERSION | SETTINGS | QUIT | HEALTH | ROUTES | DOCTOR | RECOVER | ROUTE_LIST |
                ROUTE_REMOVE | ROUTE_LABEL | ROUTE_DETAIL | ROUTE_REFRESH | ROUTE_SEARCH | ROUTE_ACTIVE | ROUTE_EXCEPTIONS | ROUTE_INPUT | ROUTE_ADD)
                || id == ADD_APP || (!exceptions && matches!(id, ROUTE_RESET | DIAGNOSE | COVER));
            ShowWindow(child, if visible { SW_SHOWNA } else { SW_HIDE });
        }
        text(GetDlgItem(hwnd, SETTINGS as _), tr("Geri", "Back"));
        let search = GetDlgItem(hwnd, ROUTE_SEARCH as _);
        SendMessageW(search, EM_LIMITTEXT, 253, 0);
        const CUE: u32 = 0x1501;
        SendMessageW(search, CUE, 1, wide(tr("Site veya uygulama ara", "Search sites or apps")).as_ptr() as isize);
        let hint = if exceptions { tr("Alan adı veya uygulama.exe", "Domain or application.exe") }
            else { tr("Yönlendirilecek alan adı", "Domain to route") };
        SendMessageW(GetDlgItem(hwnd, ROUTE_INPUT as _), CUE, 1, wide(hint).as_ptr() as isize);
        text(GetDlgItem(hwnd, ROUTE_ADD as _), if exceptions { tr("+ İstisna ekle", "+ Exclude") } else { tr("+ Site ekle", "+ Add site") });
        text(GetDlgItem(hwnd, ROUTE_REMOVE as _), tr("Kayıt işlemleri…", "Entry actions…"));
        text(GetDlgItem(hwnd, ADD_APP as _), tr("+ Uygulama ekle", "+ Add app"));
        InvalidateRect(hwnd, null(), 0);
        SetFocus(search);
    }
}

#[derive(Clone, PartialEq, Eq)]
struct RouteRow {
    key: routeleap::routing::Key,
    www: Option<routeleap::routing::Key>,
    protected: bool,
    label: String,
    detail: String,
}


impl RouteRow {
    fn same_target(&self, other: &Self) -> bool {
        self.key == other.key && self.www == other.www && self.protected == other.protected
    }

    fn matches(&self, query: &str) -> bool {
        if query.is_empty() { return true; }
        let detail = search_text(&self.detail);
        query.split_whitespace().all(|word| detail.contains(word))
    }
    fn contains(&self, key: &routeleap::routing::Key) -> bool {
        &self.key == key || self.www.as_ref() == Some(key)
    }

    // The two authorities can have different policies. Never guess which
    // one to diagnose, remove or exclude when the user selected a group.
    unsafe fn target(&self, hwnd: HWND, app: &App, button: usize) -> Option<routeleap::routing::Key> {
        let exception = app.exceptions_page.get();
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
            if !app.routes_page.get() || app.exceptions_page.get() != exception
                || app.route_rows.borrow().get(index as usize).is_none_or(|row| !row.same_target(self)) {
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

fn search_text(value: &str) -> String {
    // Lowercasing an executable name can decompose İ into i + combining dot.
    // Fold only search text; never rewrite a stored key or an application ID.
    let mut result = String::with_capacity(value.len());
    for ch in value.trim().chars().flat_map(char::to_lowercase) {
        if ch == '\u{307}' && result.ends_with('i') { continue; }
        result.push(if ch == 'ı' { 'i' } else { ch });
    }
    result
}

fn route_evidence(saved: bool, active: bool, app: bool, flow: Option<&str>) -> String {
    let preference = match (saved, active) {
        (true, true) => tr("Kayıtlı · Etkin kural", "Saved · Enabled rule"),
        (true, false) => tr("Kayıtlı tercih", "Saved preference"),
        (false, true) => tr("Geçici etkin kural", "Temporary enabled rule"),
        (false, false) => tr("Geçici kayıt", "Temporary entry"),
    };
    let observed = if app {
        tr(
            "Süreç yolu bilinmiyor · Belirsiz süreç kimliği için uygulamayı gözlemle.",
            "Process path unknown · Observe the app to check process attribution.",
        )
    } else {
        presentation::flow(flow)
    };
    format!("{preference} · {observed}")
}

fn route_rows(exceptions: bool) -> io::Result<Vec<RouteRow>> {
    let mut rows = Vec::new();
    if !exceptions {
        let snapshot = routeleap::routing::snapshot();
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
                if r.app && r.hash.is_none() {
                    return tr(
                        "Eski kayıt · Kimlik ve akış bilinmiyor",
                        "Legacy · Identity and flow unknown",
                    )
                    .to_owned();
                }
                let flow = if r.app {
                    None
                } else {
                    routeleap::routing::flow_status(&r.name)
                };
                route_evidence(r.is_saved(), r.active, r.app, flow)
            };
            let mut label = key.label();
            if route.app { label.push_str(tr("  ·  Uygulama", "  ·  App")); }
            if www.is_some() { label.push_str("  + www"); }
            if warning { label.push_str("  ⚠"); }
            let kind = if route.app { tr("Uygulama", "App") } else { tr("Alan adı", "Domain") };
            let mut detail = format!("{} · {} · {}", key.label(), kind, describe(base));
            if let Some(other) = www {
                detail.push_str(&format!("\r\n{} · {}", other.name, describe(other)));
            }
            detail.push_str(&format!("\r\n{} · {} {}", reason, tr("Son görülme", "Last seen"), seen));
            rows.push(RouteRow { key, www: alias, protected: false, label, detail });
        }
    } else {
        for (key, protected) in routeleap::routing::exceptions()? {
            let mut label = key.label();
            if key.app { label.push_str(tr("  ·  Uygulama", "  ·  App")); }
            if protected { label.push_str(tr("  ·  Korumalı", "  ·  Protected")); }
            let scope = if protected { tr("Korumalı varsayılan", "Protected default") }
                else if key.app && key.hash.is_none() { tr("Bu addaki tüm kurulumlar", "All installations with this name") }
                else { tr("Doğrudan istisna", "Direct exclusion") };
            let detail = format!("{} · {}\r\n{} · {scope}", key.label(),
                if key.app { tr("Uygulama", "App") } else { tr("Alan adı", "Domain") },
                tr("İstisna · Doğrudan bağlantı tercihi", "Exclusion · Direct connection preference"));
            rows.push(RouteRow { key, www: None, protected, label, detail });
        }
        rows.sort_by(|a, b| a.key.cmp(&b.key));
    }
    Ok(rows)
}

unsafe fn selected_route(hwnd: HWND, app: &App) -> Option<RouteRow> {
    unsafe {
        if !app.routes_page.get() { return None; }
        let index = SendMessageW(GetDlgItem(hwnd, ROUTE_LIST as _), LB_GETCURSEL, 0, 0);
        app.route_rows.borrow().get(index as usize).cloned()
    }
}

unsafe fn route_selection(hwnd: HWND, app: &App) {
    unsafe {
        if !app.routes_page.get() { return; }
        let index = SendMessageW(GetDlgItem(hwnd, ROUTE_LIST as _), LB_GETCURSEL, 0, 0);
        let rows = app.route_rows.borrow();
        let selected = rows.get(index as usize);
        let is_app = selected.is_some_and(|row| row.key.app);
        let diagnose = GetDlgItem(hwnd, DIAGNOSE as _);
        text(diagnose, if is_app { tr("Uygulamayı gözlemle", "Observe app") } else { tr("Tanıla ve onar", "Diagnose and repair") });
        for (id, enabled) in [
            (DIAGNOSE, selected.is_some()),
            (COVER, selected.is_some() && !is_app),
            (ROUTE_REMOVE, selected.is_some_and(|row| !row.protected)),
        ] {
            let control = GetDlgItem(hwnd, id as _);
            if !enabled && GetFocus() == control {
                SetFocus(GetDlgItem(
                    hwnd,
                    if rows.is_empty() {
                        ROUTE_SEARCH
                    } else {
                        ROUTE_LIST
                    } as _,
                ));
            }
            EnableWindow(control, enabled.into());
        }
        let detail = match selected {
            Some(row) => row.detail.as_str(),
            None if rows.is_empty() => tr("Kayıt bulunamadı.", "No entries found."),
            None if app.exceptions_page.get() => tr(
                "İstisnalar doğrudan bağlantı tercihleridir. Ayrıntılar için bir kayıt seç.",
                "Exclusions are direct connection preferences. Select an entry for details.",
            ),
            None => tr(
                "Kayıtlı tercih, gözlenen akış değildir. Son yolu görmek için bir kayıt seç.",
                "Saved preferences are not observed flows. Select an entry to see the last path.",
            ),
        };
        let handle = GetDlgItem(hwnd, ROUTE_DETAIL as _);
        let mut previous = vec![0; GetWindowTextLengthW(handle).max(0) as usize + 1];
        let n = GetWindowTextW(handle, previous.as_mut_ptr(), previous.len() as i32);
        if !previous[..n.max(0) as usize].iter().copied().eq(detail.encode_utf16()) { text(handle, detail); }
    }
}

// Shorten only the painted label. Search, details and actions use the full
// identity even if two long names have the same visible prefix.
unsafe fn fill_list(list: HWND, rows: &mut Vec<RouteRow>, dpi: i32) {
    use windows_sys::Win32::{Foundation::SIZE, Graphics::Gdi::{GetDC, GetTextExtentExPointW, ReleaseDC, SelectObject}};
    unsafe {
        let dc = GetDC(list);
        let old = SelectObject(dc, SendMessageW(list, WM_GETFONT, 0, 0) as _);
        let mut rect = RECT::default();
        GetClientRect(list, &mut rect);
        let width = (rect.right - 42 * dpi / 96).max(1);
        let mut label = Vec::new();
        rows.retain(|row| {
            label.clear();
            label.extend(row.label.encode_utf16());
            let mut count = 0;
            let mut size = SIZE::default();
            if GetTextExtentExPointW(dc, label.as_ptr(), label.len() as _, width, &mut count, null_mut(), &mut size) != 0
                && (count as usize) < label.len()
            {
                label.truncate(count as usize);
                if label.last().is_some_and(|c| (0xd800..=0xdbff).contains(c)) { label.pop(); }
                label.push('…' as u16);
            }
            label.push(0);
            SendMessageW(list, LB_ADDSTRING, 0, label.as_ptr() as isize) >= 0
        });
        SelectObject(dc, old);
        ReleaseDC(list, dc);
    }
}

unsafe fn display_routes(hwnd: HWND, app: &App, mut rows: Vec<RouteRow>) {
    unsafe {
        if !app.routes_page.get() { return; }
        let list = GetDlgItem(hwnd, ROUTE_LIST as _);
        let mut value = [0u16; 254];
        let len = GetWindowTextW(GetDlgItem(hwnd, ROUTE_SEARCH as _), value.as_mut_ptr(), value.len() as i32);
        let query = search_text(&String::from_utf16_lossy(&value[..len.max(0) as usize]));
        let total = rows.len();
        rows.retain(|row| row.matches(&query));
        let old = app.route_rows.borrow();
        let changed = old.len() != rows.len() || old.iter().zip(&rows)
            .any(|(a, b)| a.label != b.label || !a.same_target(b));
        if changed {
            let selected = old.get(SendMessageW(list, LB_GETCURSEL, 0, 0) as usize);
            let top = old.get(SendMessageW(list, LB_GETTOPINDEX, 0, 0) as usize);
            SendMessageW(list, WM_SETREDRAW, 0, 0);
            SendMessageW(list, LB_RESETCONTENT, 0, 0);
            fill_list(list, &mut rows, app.scale.get());
            if let Some(index) = selected.and_then(|prev| rows.iter().position(|row| prev.same_target(row))) {
                SendMessageW(list, LB_SETCURSEL, index, 0);
            }
            if let Some(index) = top.and_then(|prev| rows.iter().position(|row| prev.same_target(row))) {
                SendMessageW(list, LB_SETTOPINDEX, index, 0);
            }
            SendMessageW(list, WM_SETREDRAW, 1, 0);
            InvalidateRect(list, null(), 1);
        }
        drop(old);
        let count = rows.len();
        let caption = if query.is_empty() && count == total {
            format!("{count} {}", tr("kayıt", "entries"))
        } else {
            format!("{count} / {total} {}", tr("kayıt", "entries"))
        };
        let tab = if app.exceptions_page.get() {
            tr("İstisnalar", "Exclusions")
        } else {
            tr("Yollar", "Routes")
        };
        text(
            GetDlgItem(hwnd, ROUTE_LABEL as _),
            &format!(
                "{tab}  ·  {}  ·  {caption}",
                tr("Arama  (Ctrl+F)", "Search  (Ctrl+F)")
            ),
        );
        *app.route_rows.borrow_mut() = rows;
        route_selection(hwnd, app);
    }
}

unsafe fn update_routes(hwnd: HWND, app: &App) {
    unsafe {
        if !app.routes_page.get() { return; }
        app.route_view.set(routeleap::routing::view_id());
        match route_rows(app.exceptions_page.get()) {
            Ok(rows) => display_routes(hwnd, app, rows),
            Err(e) => {
                app.route_rows.borrow_mut().clear();
                SendMessageW(GetDlgItem(hwnd, ROUTE_LIST as _), LB_RESETCONTENT, 0, 0);
                route_selection(hwnd, app);
                text(GetDlgItem(hwnd, ROUTE_LABEL as _), tr("Liste okunamadı", "List unavailable"));
                error(hwnd, e);
            }
        }
    }
}

fn friendly(kind: io::ErrorKind) -> &'static str {
    match kind {
        io::ErrorKind::PermissionDenied => tr(
            "Erişim reddedildi. RouteLeap hizmetini ve kurulum izinlerini kontrol et.",
            "Access denied. Check the RouteLeap service and installation permissions.",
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
        io::ErrorKind::NetworkDown
        | io::ErrorKind::HostUnreachable
        | io::ErrorKind::AddrNotAvailable => tr(
            "Kullanılabilir ağ yolu bekleniyor.",
            "Waiting for an available network path.",
        ),
        _ => tr(
            "Bağlantı kesildi. Ağ ve profili kontrol edin.",
            "Connection interrupted. Check network and profile.",
        ),
    }
}
fn failure_text(kind: io::ErrorKind, failure: Failure) -> &'static str {
    match failure {
        Failure::WireSock => tr("WireSock etkin. WireSock bağlantısını kes.", "WireSock is active. Disconnect WireSock."),
        Failure::Nrpt => tr("Windows DNS politikası (NRPT) çakışıyor veya meşgul. Diğer VPN ve DNS uygulamalarını kontrol et.", "Windows DNS policy (NRPT) conflicts or is busy. Check other VPN and DNS applications."),
        Failure::Busy => friendly(io::ErrorKind::AlreadyExists),
        Failure::Protocol => tr(
            "Panel ve hizmet sürümleri farklı. Kurulum durumunu kontrol et.",
            "Panel and service versions differ. Check setup status.",
        ),
        Failure::Helper => tr(
            "RouteLeapService başlatılamadı. Kurulumu, Defender koruma geçmişini ve Kaspersky/ESET karantinasını kontrol et.",
            "The service could not start. Check setup, Defender history and Kaspersky/ESET quarantine.",
        ),
        Failure::Driver => tr(
            "WinDivert kullanılamıyor. Sürücü engelini, Defender koruma geçmişini ve Kaspersky/ESET karantinasını kontrol et.",
            "WinDivert unavailable. Check driver blocking, Defender history and Kaspersky/ESET quarantine.",
        ),
        Failure::FilterInventory => tr(
            "Windows paket filtreleri doğrulanamadı. Oturum raporunu kontrol et.",
            "Windows packet filters could not be verified. Check the session report.",
        ),
        Failure::Cleanup | Failure::RollbackUnconfirmed => tr(
            "Temizlik doğrulanamadı. İnternetimi geri getir’i veya çevrimdışı bakımı kullan.",
            "Cleanup unverified. Use Restore my internet or offline maintenance.",
        ),
        Failure::DnsReadiness => tr(
            "Yerel DNS henüz hazır değil. DNS ilkesi etkinleştirilmedi.",
            "Local DNS is not ready. DNS policy was not activated.",
        ),
        Failure::DnsActivation => tr(
            "DNS ilkesi etkinleştirilemedi veya yanıt alınamadı.",
            "DNS policy activation failed or did not respond.",
        ),
        Failure::PhysicalDns => tr(
            "Ağdaki DNS sunucularına ulaşılamadı. DNS ilkesi değiştirilmedi.",
            "No network DNS server responded. DNS policy was not changed.",
        ),
        Failure::Ipv4Required => tr(
            "Bu tünel için IPv4 bağlantısı gerekli. Normal ağ ayarları değiştirilmedi.",
            "This tunnel needs IPv4 connectivity. Network settings were not changed.",
        ),
        Failure::Access => tr(
            "Windows DNS erişimini korumak için değişiklik geri alındı. DNS yeniden yanıt verdi.",
            "Changes rolled back to protect Windows DNS access. DNS responded again.",
        ),
        Failure::HttpsAccess => tr(
            "Normal HTTPS erişimi geri alınca düzeldi. Denemeler duraklatıldı. Doktor’u aç.",
            "Normal HTTPS recovered after rollback. Retries paused. Open Doctor.",
        ),
        Failure::Uncertain => tr(
            "Normal erişimi korumak için duraklatıldı. Neden doğrulanamadı.",
            "Paused to protect normal access. Cause not confirmed.",
        ),
        Failure::Profile if kind == io::ErrorKind::PermissionDenied => tr(
            "Seçili profile erişim reddedildi. Hesap izinlerini kontrol et.",
            "Access to the selected profile was denied. Check account permissions.",
        ),
        Failure::Profile
            if matches!(
                kind,
                io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput
            ) =>
        {
            tr(
                "Seçili profil geçersiz. Bağlantıyı kes ve kayıtlı profili kontrol et.",
                "Invalid profile. Disconnect and check the saved profile.",
            )
        }
        Failure::Profile => tr(
            "Seçili profil kullanılamıyor. Bağlantıyı kes ve kayıtlı profili kontrol et.",
            "Selected profile unavailable. Disconnect and check the saved profile.",
        ),
        Failure::ServiceStopped => tr(
            "RouteLeap hizmeti durduruldu. Windows Hizmetler’de durumunu kontrol et.",
            "RouteLeap service stopped. Check its status in Windows Services.",
        ),
        Failure::Storage => tr(
            "Bağlantı tercihi kaydedilemedi. Hesap izinlerini ve boş alanı kontrol et.",
            "Could not save the connection preference. Check account permissions and disk space.",
        ),
        Failure::TunnelPort => tr("Tünel uç noktası yanıt vermedi. Ağı ve profili kontrol et.", "No tunnel endpoint reply. Check the network and profile."),
        Failure::NetworkChange => tr("Ağ değişti. Bağlantının kararlı hâle gelmesini bekle.", "Network changed. Wait for the connection to settle."),
        Failure::Other => friendly(kind),
    }
}

fn fault_guidance(snapshot: Snapshot) -> String {
    use std::fmt::Write;
    let Some(cause) = presentation::current_fault(snapshot) else { return String::new() };
    let action = |failure: Failure| support::connection_action(failure as u64, !EN.get());
    let mut steps = String::new();
    let recovery = presentation::recovery(snapshot);
    let rollback = Failure::RollbackUnconfirmed;
    let code = support::connection(cause as u64);
    if recovery && cause != rollback && snapshot.reconciliation == Some(false) {
        let _ = writeln!(steps, "{}: {code} · {}: {}", tr("İlk hata", "Original fault"),
            tr("Geri alma", "Rollback"), support::connection(rollback as u64));
        let _ = writeln!(steps, "{}: {}", tr("Önce", "First"), action(rollback));
        let _ = writeln!(steps, "{}: {}", tr("Ardından", "Then"), action(cause));
    } else {
        let _ = writeln!(steps, "{code} · {}: {}", tr("Çözüm", "Next steps"), action(cause));
    }
    if recovery && snapshot.failure == Failure::Storage && cause != Failure::Storage {
        let _ = writeln!(steps, "{}: {}", support::connection(Failure::Storage as u64), action(Failure::Storage));
    }
    steps
}

// Copy only fixed diagnostics and a real numeric OS code, never raw error text.
fn failure_diagnostics(snapshot: Snapshot, now_ms: u64) -> String {
    let fault = snapshot.last_error.map_or_else(
        || tr("yok", "none").to_owned(),
        |(generation, at, kind, failure)| {
            let age = now_ms.saturating_sub(at) / 1000;
            format!(
                "#{generation} · {age} {} · {}\n{}",
                tr("sn önce", "s ago"),
                if matches!(failure, Failure::Cleanup | Failure::RollbackUnconfirmed)
                    && snapshot.reconciliation == Some(true)
                {
                    tr("O denemede temizlik doğrulanamamıştı.", "Cleanup was unverified at the time.")
                } else {
                    failure_text(kind, failure)
                },
                support::connection_info(failure as u64, kind, snapshot.last_os_error)
            )
        },
    );
    let cleanup = match snapshot.reconciliation {
        Some(true) => tr("Temizlik doğrulandı", "Cleanup verified"),
        Some(false) => tr("Temizlik doğrulanamadı", "Cleanup unverified"),
        None => tr("Temizlik kontrol edilmedi", "Cleanup not checked"),
    };
    let mut report = format!(
        "{}: {fault}\n{}: {cleanup}",
        tr(
            "Son başarısız denemenin ilk hatası",
            "Original fault of last failed attempt"
        ),
        tr("Kurtarma kontrolü", "Recovery check")
    );
    if snapshot.reconciliation == Some(false)
        && !matches!(snapshot.last_error, Some((_, _, _, Failure::RollbackUnconfirmed)))
    {
        report.push_str(" · ");
        report.push_str(&support::connection_reference(Failure::RollbackUnconfirmed as u64));
    }
    report
}

unsafe fn error(hwnd: HWND, e: io::Error) {
    unsafe {
        message(hwnd, failure_text(e.kind(), crate::daily::classify(&e)), MB_OK | MB_ICONERROR);
    }
}
fn connection_message(e: &io::Error, failure: Failure) -> String {
    let info = support::connection_info(failure as u64, e.kind(), e.raw_os_error());
    format!("{}\n{}: {}\n{info}", failure_text(e.kind(), failure),
        tr("Çözüm", "Next steps"), support::connection_action(failure as u64, !EN.get()))
}

fn connection_alert(e: &io::Error) -> Option<String> {
    if e.kind() == io::ErrorKind::Interrupted || e.raw_os_error() == Some(1223) { return None; }
    Some(connection_message(e, crate::daily::classify(e)))
}

unsafe fn connection_error(hwnd: HWND, e: io::Error) {
    if let Some(alert) = connection_alert(&e) {
        unsafe { message(hwnd, &alert, MB_OK | MB_ICONERROR); }
    }
}
unsafe fn slot(app: &App) -> u8 {
    unsafe { (SendMessageW(app.slots, CB_GETCURSEL, 0, 0).max(0) + 1) as u8 }
}

unsafe fn render_route_buttons(hwnd: HWND, app: &App, learning: bool, saved: usize) {
    unsafe {
        let button = GetDlgItem(hwnd, LEARNING as _);
        // An auto-checkbox can toggle before the preference write fails.
        let checked = if learning { BST_CHECKED } else { BST_UNCHECKED };
        if SendMessageW(button, BM_GETCHECK, 0, 0) != checked as isize {
            SendMessageW(button, BM_SETCHECK, checked as usize, 0);
        }
        let caption = if learning {
            tr("Akıllı öğrenme: Açık", "Smart learning: On")
        } else {
            tr("Akıllı öğrenme: Kapalı", "Smart learning: Off")
        };
        if app.learning_caption.replace(caption) != caption {
            text(button, caption);
        }
        let routes = tr("Yollar", "Routes");
        if app.routes_caption.replace((routes, saved)) != (routes, saved) {
            text(GetDlgItem(hwnd, LEARNING_SUMMARY as _), &format!("{routes} · {saved}"));
        }
    }
}

fn traffic_line(saved: usize, enabled: usize, tx: u64, rx: u64) -> String {
    let label = tr("kayıtlı", "saved");
    let up = history::bytes(tx);
    let down = history::bytes(rx);
    if enabled == 0 {
        format!("{saved} {label} · {up} ↑ · {down} ↓")
    } else {
        let english = if enabled == 1 {
            "enabled rule"
        } else {
            "enabled rules"
        };
        let rules = tr("etkin kural", english);
        format!("{saved} {label} · {enabled} {rules} · {up} ↑ · {down} ↓")
    }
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
            let (saved, active) =
                routeleap::routing::snapshot()
                    .rows()
                    .fold((0, 0), |(n, active), (r, www)| {
                        (
                            n + usize::from(r.is_saved() || www.is_some_and(|w| w.is_saved())),
                            active + usize::from(r.active || www.is_some_and(|w| w.active)),
                        )
                    });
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
        let diagnostics_changed = previous.is_none_or(|s| s.last_error != snapshot.last_error
            || s.last_os_error != snapshot.last_os_error || s.reconciliation != snapshot.reconciliation
            || s.failure != snapshot.failure || presentation::current_fault(s) != presentation::current_fault(snapshot));
        if app.doctor_page.get() && app.report.borrow().is_none()
            && (doctor_changed || diagnostics_changed || previous.is_none_or(|s| s.session.health != snapshot.session.health)) {
            render_doctor(hwnd, app);
        }
        render_route_buttons(hwnd, app, routeleap::routing::learning(), app.saved_count.get());
        let changed = diagnostics_changed || previous.is_none_or(|s| s.state != snapshot.state || s.error != snapshot.error
            || s.wanted != snapshot.wanted
            || s.manually_stopped != snapshot.manually_stopped || s.retry_secs != snapshot.retry_secs
            || s.session.health != snapshot.session.health || s.checks != snapshot.checks || s.recent != snapshot.recent);
        if previous.is_none_or(|s| presentation::verified(s) != presentation::verified(snapshot)
            || presentation::recovery(s) != presentation::recovery(snapshot)) {
            InvalidateRect(hwnd, null(), 0);
            InvalidateRect(GetDlgItem(hwnd, RECOVER as _), null(), 0);
        }
        tray::sync(hwnd, app, changed);
        let now = std::time::SystemTime::now();
        let age = snapshot.last_success.and_then(|t| now.duration_since(t).ok())
            .map_or(0, |elapsed| elapsed.as_secs() / 60);
        if app.success_age.replace(age) != age || changed || previous.is_none_or(|s| s.last_success != snapshot.last_success) {
            let timing = presentation::timing(snapshot, now);
            text(GetDlgItem(hwnd, TIMING as _), &timing);
            if app.doctor_page.get() && app.report.borrow().is_none() {
                doctor_status(hwnd, app, snapshot, &timing);
            }
        }
        if previous == Some(snapshot) && !routes_changed { return; }
        let stopped = idle(snapshot.state);
        if changed || (routes_changed && snapshot.state == State::Active) {
            status::render(hwnd, snapshot, app.active.get().is_some(), app.filled.get().contains(&true));
            if app.restoring.get() { EnableWindow(app.toggle, 0); }
            if app.doctor_page.get() { doctor_actions(hwnd, app); }
        }
        if previous.is_none_or(|s| s.state != snapshot.state || can_retry(s) != can_retry(snapshot)) {
            let name = match app.active.get() {
                Some(n) => format!("{} {n}   ·   {}", tr("Yerel profil", "Local profile"), tr("Kayıtlı", "Saved")),
                None if !stopped => tr("Seçili profil bekleniyor", "Waiting for selected profile").into(),
                None => tr("Kendi profilini kullan", "Use your own profile").into(),
            };
            let current = GetDlgItem(hwnd, CURRENT as _);
            // On the first run, Connect opens the two choices exactly once.
            if !app.settings.get() {
                ShowWindow(current, if app.filled.get().contains(&true) { SW_SHOWNA } else { SW_HIDE });
            }
            text(current, &name);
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
            format!(
                "{} {} · {}",
                app.saved_count.get(),
                tr("kayıtlı yol", "saved routes"),
                tr("Tünel kapalı", "Tunnel off")
            )
        } else {
            traffic_line(app.saved_count.get(), app.active_count.get(), s.tx, s.rx)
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
        let (active, slots) = match profiles::slots() {
            Ok(profiles) => profiles,
            Err(e) => {
                if !background { error(GetParent(app.slots), e); }
                return;
            }
        };
        if background && active == app.active.get() && *app.profile_slots.borrow() == slots
            && SendMessageW(app.slots, CB_GETCOUNT, 0, 0) > 0 { return; }
        let current = if background { active.unwrap_or(current) } else { current };
        app.filled.set(slots.each_ref().map(Option::is_some));
        app.active.set(active);
        app.last.set(None);
        SendMessageW(app.slots, CB_RESETCONTENT, 0, 0);
        for n in 1..=8u8 {
            let s = format!(
                "{}  ·  {}{}",
                n,
                match &slots[usize::from(n - 1)] {
                    Some(slot) if !slot.name.is_empty() => slot.name.as_str(),
                    Some(_) => tr("Profil", "Profile"),
                    None => tr("Boş", "Empty"),
                },
                if active == Some(n) {
                    tr("  (seçili)", "  (selected)")
                } else {
                    ""
                }
            );
            SendMessageW(app.slots, CB_ADDSTRING, 0, wide(&s).as_ptr() as isize);
        }
        app.profile_slots.replace(slots);
        SendMessageW(app.slots, CB_SETCURSEL, (current - 1) as usize, 0);
    }
}

unsafe fn refresh_preferences(hwnd: HWND, app: &App) {
    unsafe {
        let startup = crate::daily::startup(None).unwrap_or(false);
        status::preferences(hwnd, startup);
        app.discord.recheck(hwnd, app, startup);
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CheckProblem { Offline, Cooldown, Gone, AppPath, Start, Interrupted, Unavailable, Unexpected }

impl CheckProblem {
    fn from_error(kind: io::ErrorKind) -> Self {
        match kind {
            io::ErrorKind::NotConnected => Self::Offline,
            io::ErrorKind::WouldBlock => Self::Cooldown,
            io::ErrorKind::InvalidInput => Self::Gone,
            io::ErrorKind::NotFound => Self::Unavailable,
            io::ErrorKind::Interrupted => Self::Interrupted,
            _ => Self::Unexpected,
        }
    }

    fn explain(self) -> &'static str {
        match self {
            Self::Offline => tr("Tünel hazır olmadığı için HTTPS denetimi başlatılamadı. Ana ekranda Bağlan’ı seçip yeniden deneyin.",
                "The tunnel is not ready, so the HTTPS check could not start. Choose Connect on the home screen and retry."),
            Self::Cooldown => tr("Yeni denetim başlatılmadı. Önceki denetim sürüyor veya bekleme süresi henüz dolmadı. Biraz bekleyip Yeniden dene’yi seçin.",
                "No new check started. The previous check is still running or its cooldown has not expired. Wait a moment and select Retry."),
            Self::Gone => tr("Seçilen kayıt değişti veya kaldırıldı. Yollar'dan güncel kaydı seçin.",
                "The selected record changed or was removed. Select the current record in Routes."),
            Self::AppPath => tr("Uygulama dosyası bilinmiyor. Yollar'dan tam .exe dosyasını ekleyin.",
                "The application file is unknown. Add the exact .exe under Routes."),
            Self::Start => tr("Denetim işi başlatılamadı. Kullanılmayan uygulamaları kapatıp yeniden deneyin.",
                "The diagnostic task could not start. Close unused apps and retry."),
            Self::Interrupted => tr("Denetim kesildi veya ağ değişti. Güncel bağlantıda yeniden deneyin.",
                "The check was interrupted or the network changed. Retry on the current connection."),
            Self::Unavailable => tr("Ağ testi ölçüm üretmedi. Başka bir test sürüyor veya uygun kontrol hedefi yok. İstisnaları kontrol edip yeniden deneyin.",
                "No network measurement. Another test is running or no control is eligible. Check exclusions and retry."),
            Self::Unexpected => tr("Denetim tamamlanamadı; kesin neden bilinmiyor. Yeniden deneyin veya oturum raporunu inceleyin.",
                "The check could not finish; the exact cause is unknown. Retry or review the session report."),
        }
    }
}

// Describe the test that was actually requested, not a later panel snapshot.
#[derive(Clone, Copy)]
struct DoctorRun {
    generation: u64,
    state: State,
    profile: bool,
}

impl DoctorRun {
    fn hint(self) -> &'static str {
        match self.state {
            State::Active => tr(
                "Yalnızca yerel denetim yapıldı. HTTPS için Tüneli sına’yı seç.",
                "Only local checks ran. Choose Check tunnel for HTTPS.",
            ),
            State::Starting | State::Waiting | State::Retrying => tr(
                "Bağlantı hazırlanıyordu. Yalnızca yerel denetim yapıldı. Hazır olunca Tüneli sına’yı seç.",
                "The connection was starting. Only local checks ran. Choose Check tunnel once connected.",
            ),
            _ if !self.profile => tr(
                "Seçili profil yok. Tünel atlandı. Ana ekranda Bağlan’ı seçerek profil oluştur veya içe aktar.",
                "No profile selected. Tunnel skipped. Choose Connect to create or import a profile.",
            ),
            _ => tr(
                "Tünel kapalıydı; yalnızca yerel denetim yapıldı. Bağlanıp Tüneli sına’yı seç.",
                "The tunnel was off; only local checks ran. Connect and choose Check tunnel.",
            ),
        }
    }
}

fn doctor_problem(app: &App) -> Option<CheckProblem> {
    if app.doctor_run.get().is_some_and(|run| run.generation != routeleap::doctor::network_checks().generation) {
        return Some(CheckProblem::Interrupted);
    }
    app.doctor_problem.get()
}

fn doctor_detail(app: &App) -> String {
    if app.doctor_job.borrow().is_some() {
        tr("Denetim sürüyor…", "Checking…").to_owned()
    } else if let Some(problem) = doctor_problem(app) {
        problem.explain().to_owned()
    } else {
        let mut msg = routeleap::doctor::message(EN.get());
        if app.doctor_action.get() == DOCTOR && let Some(run) = app.doctor_run.get() {
            msg = format!("{}\r\n\r\n{msg}", run.hint());
        }
        msg
    }
}

unsafe fn doctor_status(hwnd: HWND, app: &App, snapshot: Snapshot, timing: &str) {
    let action = presentation::action(
        snapshot,
        app.active.get().is_some(),
        app.filled.get().contains(&true),
    );
    let caption = format!(
        "{} · {}: {action}\r\n{timing}",
        presentation::title(snapshot),
        tr("Ana ekran", "Home")
    );
    unsafe {
        text(GetDlgItem(hwnd, DOCTOR_STATUS as _), &caption);
    }
}

fn with_last_fault(mut summary: String, snapshot: Snapshot, now: u64) -> String {
    let steps = fault_guidance(snapshot);
    if !steps.is_empty() {
        summary.insert_str(0, &steps.replace('\n', "\r\n"));
    }
    if snapshot.last_error.is_some() || snapshot.reconciliation == Some(false) {
        summary.push_str("\r\n\r\n");
        summary.push_str(&failure_diagnostics(snapshot, now).replace('\n', "\r\n"));
    }
    summary
}

fn doctor_snapshot(app: &App) -> Snapshot {
    app.last.get().unwrap_or_else(|| app.engine.borrow().snapshot())
}

unsafe fn render_doctor(hwnd: HWND, app: &App) {
    unsafe {
        doctor_actions(hwnd, app);
        text(GetDlgItem(hwnd, DOCTOR_COPY as _), tr("Anonim özeti kopyala", "Copy anonymous summary"));
        let now = windows_sys::Win32::System::SystemInformation::GetTickCount64();
        let snapshot = doctor_snapshot(app);
        // A previous check can suggest connecting or retrying. While cleanup
        // is unresolved show measurements, not that stale recommendation.
        let summary = if !presentation::recovery(snapshot) {
            doctor_detail(app)
        } else if app.doctor_run.get().is_some()
            && matches!(app.doctor_action.get(), DOCTOR | DOCTOR_NETWORK)
            && doctor_problem(app).is_none() && app.doctor_job.borrow().is_none()
        {
            // Keep the completed service, policy and responder readings,
            // but not DoctorRun's suggestion to connect for a tunnel check.
            routeleap::doctor::message(EN.get())
        } else {
            snapshot.checks.description(EN.get())
        };
        let detail = with_last_fault(summary, snapshot, now);
        text(GetDlgItem(hwnd, DOCTOR_TEXT as _), &detail);
    }
}


unsafe fn doctor_actions(hwnd: HWND, app: &App) {
    let diagnostics = app.report.borrow().is_none();
    let observing = routeleap::doctor::observing();
    let tunnel = app.last.get().is_some_and(|s| s.state == State::Active);
    let busy = app.doctor_job.borrow().is_some() || routeleap::doctor::checking();
    let recovery = app.last.get().is_some_and(presentation::recovery);
    for (id, show) in [(DOCTOR_CANCEL, observing), (DOCTOR_RETRY, !observing),
                       (DOCTOR_NETWORK, !observing), (DOCTOR_TUNNEL, !observing && tunnel)] {
        unsafe {
            let control = GetDlgItem(hwnd, id as _);
            let enabled = id == DOCTOR_CANCEL || !busy;
            if id == DOCTOR_RETRY {
                text(control, if recovery { tr("Denetimi yinele", "Repeat check") }
                    else { tr("Yeniden dene", "Run again") });
            }
            if GetFocus() == control && (!diagnostics || !show || !enabled) {
                SetFocus(GetDlgItem(hwnd, DOCTOR_TEXT as _));
            }
            ShowWindow(control, if diagnostics && show { SW_SHOWNA } else { SW_HIDE });
            EnableWindow(control, enabled.into());
        }
    }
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
            let visible = matches!(
                id,
                TITLE
                    | VERSION
                    | SETTINGS
                    | QUIT
                    | HEALTH
                    | ROUTES
                    | DOCTOR
                    | RECOVER
                    | DOCTOR_TITLE
                    | DOCTOR_TEXT
                    | DOCTOR_COPY
            ) || (!health && id == DOCTOR_STATUS);
            ShowWindow(child, if visible { SW_SHOWNA } else { SW_HIDE });
        }
        doctor_actions(hwnd, app);
        text(GetDlgItem(hwnd, DOCTOR_TITLE as _), if health { tr("Oturum raporu", "Session report") } else { tr("Bağlantı Doktoru", "Connection Doctor") });
        EnableWindow(GetDlgItem(hwnd, SETTINGS as _), 1);
        text(GetDlgItem(hwnd, SETTINGS as _), tr("Geri", "Back"));
        text(GetDlgItem(hwnd, DOCTOR_COPY as _), if health { tr("Raporu kopyala", "Copy report") }
            else { tr("Anonim teşhis özeti kopyala", "Copy anonymous diagnostic summary") });
        if let Some(report) = app.report.borrow().as_deref() {
            text(GetDlgItem(hwnd, DOCTOR_TEXT as _), report);
        } else {
            if let Some(snapshot) = app.last.get() {
                doctor_status(
                    hwnd,
                    app,
                    snapshot,
                    &presentation::timing(snapshot, std::time::SystemTime::now()),
                );
            } else {
                text(GetDlgItem(hwnd, DOCTOR_STATUS as _), "");
            }
            render_doctor(hwnd, app);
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
            app.doctor_problem.set(match job.join() {
                Ok(Ok(())) => None,
                Ok(Err(e)) => Some(CheckProblem::from_error(e.kind())),
                Err(_) => Some(CheckProblem::Unexpected),
            });
            if app.doctor_page.get() && app.report.borrow().is_none() { render_doctor(hwnd, app); }
        }
    }
}

unsafe fn start_doctor(hwnd: HWND, app: &App, action: usize, target: Option<routeleap::routing::Key>) {
    unsafe {
        if routeleap::doctor::observing() || app.doctor_job.borrow().is_some() || routeleap::doctor::checking() {
            doctor_page(hwnd, app, None);
            return;
        }
        let (action, target) = if action == DOCTOR_RETRY {
            (app.doctor_action.get(), app.doctor_target.borrow().clone())
        } else {
            (action, target)
        };
        let snapshot = app.engine.borrow().snapshot();
        let generation = snapshot.checks.generation;
        let run = DoctorRun { generation, state: snapshot.state, profile: app.active.get().is_some() };
        if action == DOCTOR {
            app.doctor_action.set(action);
            app.doctor_run.set(Some(run));
            app.doctor_target.replace(None);
            app.doctor_problem.set(None);
            match std::thread::Builder::new().spawn(routeleap::doctor::inspect_local) {
                Ok(job) => *app.doctor_job.borrow_mut() = Some(job),
                Err(_) => app.doctor_problem.set(Some(CheckProblem::Start)),
            }
            doctor_page(hwnd, app, None);
            return;
        }
        if action == DOCTOR_NETWORK {
            if message(hwnd, tr(
                "İki kontrol hedefine Windows DNS ve HTTPS isteği gönderilsin mi? Bu panel açıkken şimdi, bağlantı ve ağ değişiminde önce/sonra, gerekirse tekrar ve bağlantı kesilince karşılaştırılır. İçerik saklanmaz. Hayır, bu izni iptal eder.",
                "Allow Windows DNS and HTTPS tests to two controls now and before/after connection or network changes, on failure and after disconnect while this panel runs? No content is stored. No revokes this permission."
            ), MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION) != IDYES {
                routeleap::doctor::revoke_network();
                return;
            }
        } else if let Some(key) = target.as_ref().filter(|k| k.app) {
            if key.hash.is_none() {
                app.doctor_action.set(action);
                app.doctor_run.set(Some(run));
                app.doctor_target.replace(target.clone());
                app.doctor_problem.set(Some(CheckProblem::AppPath));
                doctor_page(hwnd, app, None);
                return;
            }
            let prompt = format!("{}\n{}", key.label(), tr("Uygulamayı 60 saniye gözlemle? Yalnızca geçici trafik sayaçları tutulur. İçerik kaydedilmez.", "Observe this application for 60 seconds? Only temporary traffic counters are kept. No content is recorded."));
            if message(hwnd, &prompt, MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION) != IDYES { return; }
            let index = SendMessageW(GetDlgItem(hwnd, ROUTE_LIST as _), LB_GETCURSEL, 0, 0);
            if !app.doctor_page.get() && (index < 0 || !app.route_rows.borrow().get(index as usize).is_some_and(|row| row.contains(key))) {
                app.doctor_action.set(action);
                app.doctor_run.set(Some(run));
                app.doctor_target.replace(target.clone());
                app.doctor_problem.set(Some(CheckProblem::Gone));
                doctor_page(hwnd, app, None);
                return;
            }
        }
        app.doctor_action.set(action);
        app.doctor_run.set(Some(run));
        app.doctor_target.replace(target.clone());
        if app.restoring.get() || generation != routeleap::doctor::network_checks().generation {
            app.doctor_problem.set(Some(CheckProblem::Interrupted));
            doctor_page(hwnd, app, None);
            return;
        }
        app.doctor_problem.set(None);
        match std::thread::Builder::new().spawn(move || {
            if action == DOCTOR_NETWORK { routeleap::doctor::inspect_network(generation) }
            else { routeleap::doctor::request(target, generation) }
        }) {
            Ok(job) => *app.doctor_job.borrow_mut() = Some(job),
            Err(_) => app.doctor_problem.set(Some(CheckProblem::Start)),
        }
        doctor_page(hwnd, app, None);
    }
}

fn session_report(app: &App, snapshot: Snapshot, now_ms: u64, timeline: &str) -> String {
    let s = snapshot.session;
    let [p50, p95, p99, max] = s.ipc_in_us;
    let state = presentation::title(snapshot);
    let diagnostics = failure_diagnostics(snapshot, now_ms);
    let steps = fault_guidance(snapshot);
    let profile = app.active.get().is_some();
    let saved = app.filled.get().contains(&true);
    let action = presentation::action(snapshot, profile, saved);
    let mut report = format!(
        "RouteLeap {} · {state}\n{steps}{}\n{}: {action}\n{diagnostics}\n{}: {}\n\n{} ↑ / ↓ (B): {} / {}\n{}: {}\nUDP ↑ / ↓: {} / {}\n{}: {} / {}\n{}: {} / {}\n{}: {} / {}\nIPC ↓ p50 / p95 / p99 / max (µs): {}",
        env!("CARGO_PKG_VERSION"),
        presentation::timing(snapshot, std::time::SystemTime::now()),
        tr("Ana ekran", "Home"),
        tr("Oturum nesli", "Session generation"), snapshot.generation,
        tr("Tünel", "Tunnel"), s.tx, s.rx,
        tr("Tepe akış", "Peak flows"), s.peak_flows,
        s.udp[0], s.udp[1],
        tr("MTU üstü TCP / UDP", "Oversize TCP / UDP"), s.oversize[0], s.oversize[1],
        tr("Düşen paket / IPC hatası", "Drops / IPC errors"), s.drops, s.ipc_errors,
        tr("Yeniden bağlantı / el sıkışma", "Reconnects / rehandshakes"), s.reconnects, s.rekeys,
        if max == 0 { tr("Örnek yok", "No samples").to_owned() }
        else { format!("{p50} / {p95} / {p99} / {max}") },
    );
    report.push_str("\n\n");
    report.push_str(presentation::detail(snapshot, profile, saved));
    if snapshot.last_success.is_some() {
        report.push_str(&format!("\n{}: #{}", tr("Son tünel doğrulamasının nesli", "Last tunnel proof generation"), snapshot.last_success_generation));
    }
    report.push_str(if profile { tr(
        "\n\nYerel profil: seçili ve bu Windows hesabında saklı. Sağlayıcı kayıt durumu ayrıca doğrulanmadı.",
        "\n\nLocal profile: selected and saved in this Windows account. Provider registration status has not been independently checked.",
    ) } else { tr(
        "\n\nYerel profil: seçili profil yok. Sağlayıcı kayıt durumu bilinmiyor.",
        "\n\nLocal profile: none selected. Provider registration status is unknown.",
    ) });
    app.history.borrow().describe(&mut report);
    let mut report = report.replace('\n', "\r\n");
    for info in [s.health.description(EN.get()), snapshot.checks.description(EN.get())] {
        report.push_str("\r\n\r\n");
        report.push_str(&info);
    }
    report.push_str("\r\n\r\n");
    report.push_str(timeline);
    report
}

unsafe fn copy_diagnostics(hwnd: HWND, app: &App, now_ms: u64) -> io::Result<()> {
    // Copy the displayed report unchanged. Only the shorter, anonymous Doctor
    // summary needs its own diagnostics, including after a manual stop.
    if let Some(report) = app.report.borrow().as_deref() {
        return unsafe { copy_summary(hwnd, report) };
    }
    let summary = if app.doctor_job.borrow().is_some() {
        "RouteLeap\r\nDoctor: starting".to_owned()
    } else if let Some(problem) = doctor_problem(app) {
        format!("RouteLeap {}\r\nDoctor: {problem:?}", env!("CARGO_PKG_VERSION"))
    } else {
        routeleap::doctor::summary()
    };
    let payload = with_last_fault(summary, doctor_snapshot(app), now_ms);
    unsafe { copy_summary(hwnd, &payload) }
}

unsafe fn copy_summary(hwnd: HWND, report: &str) -> io::Result<()> {
    use windows_sys::Win32::{
        Foundation::GlobalFree,
        System::{
            DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData},
            Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE},
        },
    };
    unsafe {
        let value = wide(report);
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

unsafe fn import(hwnd: HWND, app: &App, path: PathBuf, requested_connect: bool) {
    unsafe {
        let epoch = app.stop_epoch.get();
        if app.restoring.get() || app.enrollment.borrow().is_some() || !matches!(
            app.engine.borrow_mut().snapshot().state,
            State::Off | State::Failed
        ) {
            return;
        }
        let first = !app.settings.get() && app.active.get().is_none();
        let n = if first {
            match profiles::slots() {
                Ok((None, slots)) => match slots.iter().position(Option::is_none) {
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
        let previous = if first { None } else { app.profile_slots.borrow()[usize::from(n - 1)].clone() };
        let Some(choice) = dialogs::import_choice(requested_connect && first, || {
            dialogs::profile(hwnd, n, previous.as_ref())
        }) else { return };
        if app.stop_epoch.get() != epoch || app.restoring.get()
            || !idle(app.engine.borrow_mut().snapshot().state) { return; }
        if let Err(e) = profiles::import(n, &path, first, previous.as_ref(), choice.name) {
            if e.kind() == io::ErrorKind::WouldBlock {
                message(hwnd, tr("Profil listesi değişti. Yuvayı yeniden seç.", "Profiles changed. Select the slot again."), MB_OK | MB_ICONWARNING);
                refresh_profiles(app);
                refresh(hwnd, app);
            } else if e.kind() == io::ErrorKind::AlreadyExists {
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
        if choice.connect && app.stop_epoch.get() == epoch && !app.restoring.get() && app.active.get() == Some(n) {
            connect(hwnd, app);
        }
        refresh(hwnd, app);
    }
}
unsafe fn connect(hwnd: HWND, app: &App) {
    if app.restoring.get() { return; }
    unsafe {
        app.discord.cancel();
        let result = app.engine.borrow_mut().start();
        if let Err(e) = result {
            connection_error(hwnd, e);
        }
    }
}
// The hyperlink opens only the built-in terms URL and never selects a profile.
unsafe extern "system" fn profile_link(hwnd: HWND, msg: u32, _: WPARAM, _: LPARAM, data: isize) -> i32 {
    let _ = data;
    if msg == windows_sys::Win32::UI::Controls::TDN_HYPERLINK_CLICKED as u32 {
        unsafe {
            if windows_sys::Win32::UI::Shell::ShellExecuteW(
                hwnd, w!("open"), w!("https://www.cloudflare.com/application/terms/"),
                null(), null(), SW_SHOWNORMAL,
            ) as isize <= 32 {
                message(hwnd, "https://www.cloudflare.com/application/terms/", MB_OK);
            }
        }
    }
    0
}

#[derive(Debug, PartialEq, Eq)]
enum ProfileChoice { Create, Manual, Cancel }

fn profile_choice(choice: i32, epoch: u64, current_epoch: u64, restoring: bool) -> ProfileChoice {
    if epoch != current_epoch || restoring { return ProfileChoice::Cancel; }
    match choice {
        101 => ProfileChoice::Create,
        103 => ProfileChoice::Manual,
        _ => ProfileChoice::Cancel,
    }
}

fn fallback_choice(button: i32) -> i32 {
    match button {
        IDYES => 101,
        IDNO => 103,
        _ => IDCANCEL,
    }
}

// Development builds without v6 common controls still offer both paths.
unsafe fn profile_fallback(hwnd: HWND, disclosure: &str) -> i32 {
    unsafe {
        let prompt = format!("{disclosure}\n\nhttps://www.cloudflare.com/application/terms/\n\n{}",
            tr("Profil oluşturmak ve Cloudflare koşullarını kabul etmek için Evet'i, kendi .conf dosyanı kullanmak için Hayır'ı seç.",
               "Choose Yes to create a profile and accept Cloudflare's terms, or No to use your own .conf file."));
        fallback_choice(message(hwnd, &prompt, MB_YESNOCANCEL | MB_DEFBUTTON3 | MB_ICONQUESTION))
    }
}

unsafe fn profile_dialog(hwnd: HWND, capture: bool) -> Option<i32> {
    use windows_sys::Win32::{
        System::LibraryLoader::GetProcAddress,
        UI::Controls::{TASKDIALOGCONFIG, TASKDIALOG_BUTTON, TDCBF_CANCEL_BUTTON,
            TDF_CALLBACK_TIMER, TDF_ENABLE_HYPERLINKS, TDF_POSITION_RELATIVE_TO_WINDOW, TDF_USE_COMMAND_LINKS},
    };
    unsafe {
        let title = wide(tr("Nasıl bağlanmak istersin?", "How would you like to connect?"));
        let disclosure = tr(
            "RouteLeap, Cloudflare’ın resmî istemcisi değildir. Bu deneysel seçenek Cloudflare WARP’a yeni bir cihaz kaydeder. Cloudflare IP adresini, açık anahtarını ve onay zamanını görür. Özel anahtar bu bilgisayarda şifreli saklanır.",
            "RouteLeap is not an official Cloudflare client. This experimental option registers a new WARP device. Cloudflare sees your IP address, public key and consent time. Your private key stays encrypted on this PC.",
        );
        let content = wide(tr(
            "Profil oluşturduğunda Cloudflare WARP'a cihaz kaydı yapılır; IP adresin, açık anahtarın ve onay zamanın paylaşılır.",
            "Creating a profile registers a device with Cloudflare WARP and shares your IP address, public key and consent time.",
        ));
        let details = wide(disclosure);
        let show_details = wide(tr("Hangi bilgiler paylaşılır?", "What information is shared?"));
        let hide_details = wide(tr("Ayrıntıları gizle", "Hide details"));
        let terms = wide(tr(
            "Profil oluşturarak <a href=\"terms\">Cloudflare WARP koşullarını</a> kabul edersin.",
            "By creating a profile, you accept the <a href=\"terms\">Cloudflare WARP terms</a>.",
        ));
        let accept = wide(tr("Profil oluştur (Önerilen)\nRouteLeap profili hazırlar ve bağlanır.", "Create a profile (Recommended)\nRouteLeap sets up your profile and connects."));
        let manual = wide(tr("Kendi profilini kullan\nWireGuard dosyanı (.conf) seç ve bağlan.", "Use your own profile\nChoose your WireGuard file (.conf) and connect."));
        let buttons = [
            TASKDIALOG_BUTTON { nButtonID: 101, pszButtonText: accept.as_ptr() },
            TASKDIALOG_BUTTON { nButtonID: 103, pszButtonText: manual.as_ptr() },
        ];
        let config = TASKDIALOGCONFIG {
            cbSize: size_of::<TASKDIALOGCONFIG>() as u32,
            hwndParent: hwnd,
            dwFlags: TDF_USE_COMMAND_LINKS | TDF_ENABLE_HYPERLINKS | TDF_POSITION_RELATIVE_TO_WINDOW
                | if capture { TDF_CALLBACK_TIMER } else { 0 },
            dwCommonButtons: TDCBF_CANCEL_BUTTON,
            pszWindowTitle: w!("RouteLeap"),
            pszMainInstruction: title.as_ptr(),
            pszContent: content.as_ptr(),
            pszFooter: terms.as_ptr(),
            pszExpandedInformation: details.as_ptr(),
            pszCollapsedControlText: show_details.as_ptr(),
            pszExpandedControlText: hide_details.as_ptr(),
            pfCallback: Some(profile_link),
            lpCallbackData: if capture { 1 } else { 0 },
            cButtons: buttons.len() as u32,
            pButtons: buttons.as_ptr(),
            nDefaultButton: IDCANCEL,
            ..Default::default()
        };
        let mut choice = IDCANCEL;
        let module = GetModuleHandleW(w!("comctl32.dll"));
        let displayed = !module.is_null()
            && GetProcAddress(module, c"TaskDialogIndirect".as_ptr().cast()).is_some_and(|proc| {
                let dialog: unsafe extern "system" fn(*const TASKDIALOGCONFIG, *mut i32, *mut i32, *mut i32) -> i32
                    = std::mem::transmute(proc);
                dialog(&config, &mut choice, null_mut(), null_mut()) >= 0
            });
        displayed.then_some(choice)
    }
}

// Only an explicit choice can start enrollment or import.
unsafe fn first_connection(hwnd: HWND, app: &App) {
    unsafe {
        if app.restoring.get() { return; }
        let epoch = app.stop_epoch.get();
        show(hwnd);
        if app.filled.get().contains(&true) {
            page(hwnd, app, true);
            return;
        }
        page(hwnd, app, false);
        let choice = match profile_dialog(hwnd, false) {
            Some(choice) => choice,
            None => {
                if app.stop_epoch.get() != epoch || app.restoring.get() { return; }
                profile_fallback(hwnd, tr(
                    "RouteLeap, Cloudflare’ın resmî istemcisi değildir. Bu deneysel seçenek Cloudflare WARP’a yeni bir cihaz kaydeder. Cloudflare IP adresini, açık anahtarını ve onay zamanını görür. Özel anahtar bu bilgisayarda şifreli saklanır.",
                    "RouteLeap is not an official Cloudflare client. This experimental option registers a new WARP device. Cloudflare sees your IP address, public key and consent time. Your private key stays encrypted on this PC.",
                ))
            }
        };
        match profile_choice(choice, epoch, app.stop_epoch.get(), app.restoring.get()) {
            ProfileChoice::Manual => {
                if let Some(path) = choose_file(hwnd, false)
                    && app.stop_epoch.get() == epoch
                {
                    import(hwnd, app, path, true);
                }
                return;
            }
            ProfileChoice::Create => {}
            ProfileChoice::Cancel => return,
        }
        let cancel = app.cancel_enrollment.clone();
        cancel.store(false, std::sync::atomic::Ordering::Release);
        let job = std::thread::Builder::new().name("profile-enrollment".into()).spawn(move || enroll::cloudflare(&cancel));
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
        if app.cancel_enrollment.load(std::sync::atomic::Ordering::Acquire) { return; }
        let failure = match result {
            Err(enroll::Failure::Canceled) => return,
            Ok(n) if app.active.get() == Some(n) => {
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
        let epoch = app.stop_epoch.get();
        let action = if app.connect_after.get() {
            tr("Kendi .conf dosyanı seçip bağlanmak ister misin?", "Choose your own .conf file and connect instead?")
        } else {
            tr("Kendi .conf dosyanı seçmek ister misin?", "Choose your own .conf file instead?")
        };
        let prompt = format!("{failure}\n\n{action}");
        if message(hwnd, &prompt, MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING) == IDYES
            && app.stop_epoch.get() == epoch
            && let Some(path) = choose_file(hwnd, false)
            && app.stop_epoch.get() == epoch
        {
            import(hwnd, app, path, app.connect_after.get());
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
        let action = if enrolling {
            SAVE_ONLY
        } else {
            presentation::primary(snapshot)
        };
        let title = if enrolling {
            tr("Profil oluşturuluyor…", "Creating profile…").to_owned()
        } else {
            presentation::title(snapshot)
        };
        AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, wide(&title).as_ptr());
        if action != RECOVER {
            let label = if enrolling {
                tr("Bağlanmadan kaydet", "Save without connecting")
            } else {
                presentation::action(
                    snapshot,
                    app.active.get().is_some(),
                    app.filled.get().contains(&true),
                )
            };
            AppendMenuW(menu, MF_STRING, action, wide(label).as_ptr());
        }
        if enrolling {
            if !app.connect_after.get() {
                EnableMenuItem(menu, SAVE_ONLY as u32, MF_BYCOMMAND | MF_GRAYED);
            }
        } else {
            if can_retry(snapshot) && action != TRY_NOW {
                AppendMenuW(menu, MF_STRING, TRY_NOW, wide(tr("Şimdi dene", "Try now")).as_ptr());
            }
            if snapshot.wanted && action != STOP {
                AppendMenuW(
                    menu,
                    MF_STRING,
                    STOP,
                    wide(tr("Bağlantıyı kes", "Disconnect")).as_ptr(),
                );
            }
            if (snapshot.state == State::Stopping && !snapshot.wanted) || app.restoring.get() {
                EnableMenuItem(menu, action as u32, MF_BYCOMMAND | MF_GRAYED);
            }
        }
        AppendMenuW(menu, MF_STRING, RECOVER, wide(restore::label(app.hotkey.get(), true)).as_ptr());
        AppendMenuW(menu, MF_STRING, DOCTOR, wide(tr("Bağlantı Doktoru", "Connection Doctor")).as_ptr());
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
            if routing::inherited_only(key) {
                AppendMenuW(menu, MF_STRING | MF_GRAYED, 0,
                    wide(tr("Üst alan kuralından geliyor · Üst kaydı düzenle", "Inherited · Edit the parent rule")).as_ptr());
            } else {
                add(1, tr("Yalnız bu kaydı kaldır", "Remove only this entry"));
            }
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
            app.routes_page.get() && index >= 0 && app.exceptions_page.get() == exception
                && app.route_rows.borrow().get(index as usize).is_some_and(|row| !row.protected && row.contains(key))
        };
        if !selected() { return Ok(()); }
        match action {
            1 | 2 => routing::change_row(key, exception, action == 2),
            3 => {
                let (count, revision) = routing::all_matches(&key.name)?;
                let prompt = if EN.get() {
                    format!("Always use the direct path for ALL installations named {}?\n{count} saved matches and any future installations will be affected.", key.name)
                } else {
                    format!("{} adlı TÜM kurulumlar her zaman doğrudan bağlansın mı?\nKayıtlı {count} eşleşme ve gelecekteki kurulumlar etkilenecek.", key.name)
                };
                if message(hwnd, &prompt, MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION) == IDYES && selected() {
                    routing::exclude_all(&key.name, revision)?;
                }
                Ok(())
            }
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
        if !launch.background() { show(hwnd); }
        if app.enrollment.borrow().is_some() || app.restoring.get() { return; }
        match launch.request(state, app.active.get().is_some()) {
            Request::Show => return,
            Request::Ensure => {
                let source = if launch == Launch::Login { Resume::Login } else { Resume::Recovery };
                let result = app.engine.borrow_mut().ensure_connected(source);
                if launch == Launch::Login && result.is_ok() {
                    app.discord.login(hwnd, app);
                }
                if let Err(e) = result {
                    show(hwnd);
                    connection_error(hwnd, e);
                }
            }
            Request::FirstConnection => first_connection(hwnd, app),
            Request::Connect => connect(hwnd, app),
        }
        refresh(hwnd, app);
    }
}

unsafe fn manual_stop(hwnd: HWND, app: &App, emergency: bool) -> bool {
    // Don't let a queued explicit Connect or a late enrollment restart us.
    app.stop_epoch.set(app.stop_epoch.get().wrapping_add(1));
    app.inbox.take(Launch::Connect);
    app.inbox.take(Launch::Login);
    app.inbox.take(Launch::Resume);
    app.discord.cancel();
    unsafe { app.discord.render(hwnd, app); }
    app.connect_after.set(false);
    app.cancel_enrollment.store(true, std::sync::atomic::Ordering::Release);
    if emergency && !app.restoring.get() { routeleap::doctor::begin_restore(); }
    let result = app.engine.borrow_mut().stop();
    unsafe {
        if emergency {
            app.restoring.set(true);
            restore::render(hwnd, app);
            EnableWindow(app.toggle, 0);
            if crate::automatic::emergency_stop().is_err() {
                message(hwnd, tr("İşçiye acil sinyal iletilemedi. Normal durdurma ve temizlik bekleniyor.",
                    "Worker signal failed. Waiting for normal shutdown and cleanup."), MB_OK | MB_ICONWARNING);
            }
        }
        if let Err(e) = result {
            show(hwnd);
            let snapshot = app.engine.borrow().snapshot();
            let warning = if presentation::recovery(snapshot) {
                let info = support::connection_info(Failure::Storage as u64, e.kind(), e.raw_os_error());
                with_last_fault(info, snapshot, windows_sys::Win32::System::SystemInformation::GetTickCount64())
            } else {
                connection_message(&e, Failure::Storage)
            };
            message(hwnd, &warning, MB_OK | MB_ICONWARNING);
            return false;
        }
    }
    true
}

// Setup may replace a live panel without changing intent, but it may not
// bypass an earlier failed Stop. Windows session end never enters this path.
fn exit_panel(
    replacing: bool,
    snapshot: impl FnOnce() -> Snapshot,
    stop: impl FnOnce() -> bool,
) -> bool {
    if replacing {
        let view = snapshot();
        if !view.manually_stopped || view.failure != Failure::Storage {
            return true;
        }
    }
    stop()
}

unsafe fn queued_command(hwnd: HWND, app: &App, id: usize) -> bool {
    unsafe {
        if matches!(id, ROUTE_REMOVE | DIAGNOSE | COVER) {
            let Some((action, exceptions, row)) = app.route_pending.take() else { return false };
            if action != id || exceptions != app.exceptions_page.get()
                || selected_route(hwnd, app).is_none_or(|current| !current.same_target(&row))
            { return false; }
        }
        command(hwnd, app, id)
    }
}

unsafe fn route_key(hwnd: HWND, app: &App, key: usize, ctrl: bool) -> bool {
    if !app.routes_page.get() { return false; }
    unsafe {
        let search = GetDlgItem(hwnd, ROUTE_SEARCH as _);
        if ctrl && key == usize::from(b'F') {
            SetFocus(search);
            SendMessageW(search, windows_sys::Win32::UI::Controls::EM_SETSEL, 0, -1);
            return true;
        }
        if GetFocus() != search { return false; }
        if key == VK_ESCAPE as usize && GetWindowTextLengthW(search) > 0 {
            text(search, "");
            return true;
        }
        if key != VK_RETURN as usize { return false; }
        let list = GetDlgItem(hwnd, ROUTE_LIST as _);
        if SendMessageW(list, LB_GETCOUNT, 0, 0) > 0 {
            if SendMessageW(list, LB_GETCURSEL, 0, 0) < 0 {
                SendMessageW(list, LB_SETCURSEL, 0, 0);
            }
            route_selection(hwnd, app);
            SetFocus(list);
        }
        true
    }
}

unsafe fn command(hwnd: HWND, app: &App, id: usize) -> bool {
    unsafe {
        // A dialog or a queued command can outlive the state that enabled it.
        if app.restoring.get() && matches!(id, TOGGLE | DISCORD_STARTUP | DISCORD_CHECK | TRY_NOW | IMPORT | SELECT | DELETE | MAINTENANCE | DOCTOR_NETWORK | DOCTOR_TUNNEL) {
            return false;
        }
        if matches!(id, SELECT | DELETE) && !idle(app.engine.borrow_mut().snapshot().state) {
            return false;
        }
        if app.enrollment.borrow().is_some()
            && !matches!(id, QUIT | UPDATE_EXIT | SHOW | DOCTOR | DOCTOR_RETRY | DOCTOR_NETWORK | DOCTOR_COPY | SETTINGS) {
            if id == SAVE_ONLY && !app.cancel_enrollment.load(std::sync::atomic::Ordering::Acquire) {
                app.connect_after.set(false);
                text(app.toggle, tr("Yalnızca kaydedilecek", "Saving only"));
                EnableWindow(app.toggle, 0);
            } else if matches!(id, STOP | RECOVER) {
                manual_stop(hwnd, app, id == RECOVER);
                text(app.toggle, tr("Kayıt iptal ediliyor…", "Cancelling registration…"));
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
            DOCTOR | DOCTOR_RETRY | DOCTOR_NETWORK | DOCTOR_TUNNEL => {
                if id == DOCTOR { show(hwnd); }
                start_doctor(hwnd, app, id, None);
                return false;
            }
            DOCTOR_CANCEL => {
                if !app.doctor_page.get() || app.report.borrow().is_some() { return false; }
                routeleap::doctor::cancel_observation();
                refresh(hwnd, app);
                return false;
            }
            ROUTE_LIST => {
                route_selection(hwnd, app);
                return false;
            }
            DOCTOR_COPY => {
                let now = windows_sys::Win32::System::SystemInformation::GetTickCount64();
                let result = copy_diagnostics(hwnd, app, now);
                text(GetDlgItem(hwnd, DOCTOR_COPY as _), if result.is_ok() {
                    tr("Kopyalandı · Tekrar kopyala", "Copied · Copy again")
                } else { tr("Pano kullanılamıyor · Yeniden dene", "Clipboard unavailable · Retry") });
                return false;
            }
            ADD_APP => {
                if !app.routes_page.get() { return false; }
                let exception = app.exceptions_page.get();
                if let Some(path) = choose_app(hwnd) {
                    if !app.routes_page.get() || app.exceptions_page.get() != exception { return false; }
                    match routeleap::routing::add_app(&path, exception) {
                        Ok(()) => update_routes(hwnd, app),
                        Err(e) => error(hwnd, e),
                    }
                }
                return false;
            }
            DIAGNOSE | COVER => {
                if !app.routes_page.get() || app.exceptions_page.get() { return false; }
                let selected = selected_route(hwnd, app);
                if let Some(row) = selected {
                    let Some(key) = row.target(hwnd, app, id) else { return false };
                    let name = &key.name;
                    if id == DIAGNOSE {
                        start_doctor(hwnd, app, id, Some(key));
                    } else if key.app {
                        message(hwnd, tr("Alt alan adları yalnızca siteler için kapsanabilir.", "Subdomains apply only to sites."), MB_OK | MB_ICONINFORMATION);
                    } else if message(hwnd, tr("Bu sitenin tüm alt alan adları da kapsansın mı?", "Include all subdomains of this site?"), MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION) == IDYES {
                        if app.exceptions_page.get() || selected_route(hwnd, app).is_none_or(|current| !current.same_target(&row)) { return false; }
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
                if !app.routes_page.get() || route_tab_selected(id, app.exceptions_page.get()) { return false; }
                app.route_rows.borrow_mut().clear();
                SendMessageW(GetDlgItem(hwnd, ROUTE_LIST as _), LB_RESETCONTENT, 0, 0);
                app.exceptions_page.set(id == ROUTE_EXCEPTIONS);
                text(GetDlgItem(hwnd, ROUTE_SEARCH as _), "");
                text(GetDlgItem(hwnd, ROUTE_INPUT as _), "");
                route_page(hwnd, app);
                return false;
            }
            ROUTE_SEARCH => {
                if app.routes_page.get() { update_routes(hwnd, app); }
                return false;
            }
            ROUTE_REFRESH => {
                if !app.routes_page.get() { return false; }
                routeleap::routing::request_sample();
                update_routes(hwnd, app);
                return false;
            }
            ROUTE_ADD => {
                if !app.routes_page.get() { return false; }
                let input = GetDlgItem(hwnd, ROUTE_INPUT as _);
                let mut value = [0u16; 254];
                let len = GetWindowTextW(input, value.as_mut_ptr(), value.len() as i32);
                let name = String::from_utf16_lossy(&value[..len as usize]);
                let name = name.trim();
                let is_app = name.to_ascii_lowercase().ends_with(".exe");
                let result = if app.exceptions_page.get() {
                    if is_app {
                        match routeleap::routing::all_matches(name) {
                            Ok((count, revision)) => {
                                let prompt = if EN.get() {
                                    format!("Always use the direct path for ALL installations named {name}?\n{count} saved matches and any future installations will be affected.")
                                } else {
                                    format!("{name} adlı TÜM kurulumlar her zaman doğrudan bağlansın mı?\nKayıtlı {count} eşleşme ve gelecekteki kurulumlar etkilenecek.")
                                };
                                if message(hwnd, &prompt, MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION) != IDYES
                                    || !app.routes_page.get() || !app.exceptions_page.get() { return false; }
                                routeleap::routing::exclude_all(name, revision)
                            }
                            Err(e) => Err(e),
                        }
                    } else { routeleap::routing::exclude_site(name) }
                } else {
                    routeleap::routing::add_site(name)
                };
                match result {
                    Ok(()) => { text(input, ""); update_routes(hwnd, app); }
                    Err(e) if e.get_ref().is_some_and(|cause| cause.is::<routeleap::routing::SiteExcluded>()) => {
                        message(hwnd, tr(
                            "Bu alan adı doğrudan bağlantı istisnası kapsamında. İstisnalar’da alan adını ve üst alanı kontrol et. Korumalı istisnalar kaldırılamaz.",
                            "A direct connection exclusion covers this domain. Check the domain and its parent under Exclusions. Protected exclusions cannot be removed.",
                        ), MB_OK | MB_ICONINFORMATION);
                    }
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
                let selected = selected_route(hwnd, app);
                if let Some(row) = selected {
                    let Some(key) = row.target(hwnd, app, id) else { return false };
                    if row.protected {
                        message(hwnd, tr("Bu varsayılan istisna korumalıdır.", "This default exclusion is protected."), MB_OK | MB_ICONINFORMATION);
                    } else if let Err(e) = row_actions(hwnd, app, &key) {
                        if !key.app && !app.exceptions_page.get() && routeleap::routing::inherited_only(&key) {
                            message(hwnd, tr("Kural üst alan adından geliyor. Üst kaydı düzenle veya bu alan adını istisnalara ekle.",
                                "This rule is inherited. Edit the parent rule or exclude this domain."), MB_OK | MB_ICONINFORMATION);
                        } else if e.kind() == io::ErrorKind::PermissionDenied {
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
                if !app.routes_page.get() || app.exceptions_page.get() { return false; }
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
                    if !app.routes_page.get() || app.exceptions_page.get() { return false; }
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
                let epoch = app.stop_epoch.get();
                if let Some(path) = choose_file(hwnd, false)
                    && app.stop_epoch.get() == epoch
                {
                    import(hwnd, app, path, false);
                }
                return false;
            }
            UPDATE | UPDATE_BADGE | BETA => {
                if id == BETA {
                    let enabled = SendMessageW(GetDlgItem(hwnd, BETA as _), BM_GETCHECK, 0, 0) == BST_CHECKED as isize;
                    app.updater.borrow_mut().set_beta(enabled);
                } else {
                    let offer = app.updater.borrow_mut().review();
                    if let Some(offer) = offer
                        && let Some(download) =
                            offer.confirm(|version, beta| dialogs::update(hwnd, version, beta))
                    {
                        app.updater.borrow_mut().install(download);
                    }
                }
                update_labels(hwnd, app);
                return false;
            }
            SETTINGS | CURRENT => {
                if app.enrollment.borrow().is_some() && !app.doctor_page.get() { return false; }
                page(hwnd, app, !app.settings.get());
                return false;
            }
            THEME | LANGUAGE => {
                if id == THEME {
                    app.dark.set(!app.dark.get());
                } else {
                    EN.set(!EN.get());
                    app.last.set(None);
                    labels(hwnd);
                    page(hwnd, app, true);
                }
                preferences::theme(hwnd, app);
                preferences::save(hwnd, app);
                SetFocus(GetDlgItem(hwnd, id as _));
            }
            HEALTH => {
                routeleap::routing::request_sample();
                let snapshot = app.engine.borrow().snapshot();
                let now = windows_sys::Win32::System::SystemInformation::GetTickCount64();
                let report = session_report(app, snapshot, now, &crate::daily::timeline(EN.get()));
                show(hwnd);
                doctor_page(hwnd, app, Some(report));
                return false;
            }
            MAINTENANCE => {
                if let Err(e) = crate::maintenance::open() {
                    let cancelled = e.kind() == io::ErrorKind::Interrupted || e.raw_os_error() == Some(1223);
                    let help = if cancelled {
                        tr("Yönetici onayı iptal edildi. Değişiklik yapılmadı.", "Administrator approval cancelled. Nothing changed.")
                    } else {
                        tr("Çevrimdışı bakım aracı bulunamadı veya doğrulanamadı. Doğrulanmış RouteLeap kurucusunu açıp Onar / kaldır’ı seç.",
                            "Offline maintenance is missing or could not be verified. Open a verified RouteLeap installer and choose Repair / remove.")
                    };
                    message(hwnd, help, MB_OK | if cancelled { MB_ICONINFORMATION } else { MB_ICONWARNING });
                }
                return false;
            }
            RECOVER | STOP => {
                manual_stop(hwnd, app, id == RECOVER);
            }
            SHOW => show(hwnd),
            QUIT | UPDATE_EXIT => {
                if exit_panel(
                    id == UPDATE_EXIT,
                    || app.engine.borrow().snapshot(),
                    || manual_stop(hwnd, app, false),
                ) {
                    return true;
                }
            }
            TRY_NOW => {
                let mut engine = app.engine.borrow_mut();
                if can_retry(engine.snapshot()) { engine.try_now(); }
            }
            TOGGLE => {
                if presentation::primary(app.engine.borrow().snapshot()) == TOGGLE {
                    if app.active.get().is_none() {
                        first_connection(hwnd, app);
                    } else {
                        connect(hwnd, app);
                    }
                }
            }
            IMPORT => {
                let epoch = app.stop_epoch.get();
                if let Some(path) = choose_file(hwnd, false)
                    && app.stop_epoch.get() == epoch
                {
                    import(hwnd, app, path, false);
                }
            }
            SELECT => {
                if let Err(e) = profiles::select(slot(app)) {
                    error(hwnd, e);
                }
            }
            DELETE => {
                let n = slot(app);
                let selected = app.profile_slots.borrow()[usize::from(n - 1)].clone();
                if let Some(profile) = selected {
                    let label = dialogs::slot_label(n, &profile.name);
                    let prompt = format!("{label}\n\n{}", tr("Bu profil silinsin mi?", "Delete this profile?"));
                    if message(hwnd, &prompt, MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) == IDYES
                        && let Err(e) = profiles::remove(&profile)
                    {
                        if e.kind() == io::ErrorKind::WouldBlock {
                            message(hwnd, tr("Profil listesi değişti. Yuvayı yeniden seç.", "Profiles changed. Select the slot again."), MB_OK | MB_ICONWARNING);
                        } else {
                            error(hwnd, e);
                        }
                    }
                }
            }
            DISCORD_STARTUP | DISCORD_CHECK => {
                if app.settings.get() && !app.routes_page.get() && !app.doctor_page.get() {
                    app.discord.command(hwnd, app, id);
                }
                return false;
            }
            STARTUP => {
                let result = crate::daily::startup(None).and_then(|enabled| crate::daily::startup(Some(!enabled)));
                refresh_preferences(hwnd, app);
                if let Err(e) = result { error(hwnd, e); }
            }
            SAVE_ONLY => return false, // Registration completed after the click.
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
    Resume,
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
unsafe fn hotkey_warning(hwnd: HWND, app: &App) {
    if app.hotkey_warned.get() { return; }
    unsafe {
        show(hwnd);
        if message(hwnd, tr(
            "Ctrl+Alt+F10 kaydedilemedi. Acil durdurma için panel veya tepsiden “İnternetimi geri getir”i seç.",
            "Ctrl+Alt+F10 could not be registered. For an emergency stop, choose “Restore my internet” in the panel or tray menu.",
        ), MB_OK | MB_ICONWARNING) == IDOK {
            app.hotkey_warned.set(true);
            preferences::save(hwnd, app);
        }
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
            Status::Installing => tr("Güncelleme indiriliyor ve doğrulanıyor…", "Downloading and verifying update…"),
            Status::Cancelled => tr("Yönetici onayı iptal edildi · Sürümü gör", "Admin approval cancelled · View version"),
            Status::Failed => match updater.error() {
                Some(io::ErrorKind::PermissionDenied) => tr("İzin verilmedi · Tekrar kontrol et", "Permission denied · Check again"),
                Some(io::ErrorKind::TimedOut) => tr("Zaman aşımı · Tekrar kontrol et", "Timed out · Check again"),
                Some(io::ErrorKind::InvalidData) => tr("Doğrulanamadı · Tekrar kontrol et", "Not verified · Check again"),
                _ => tr("Güncelleme hatası · Tekrar kontrol et", "Update failed · Check again"),
            },
            Status::Idle | Status::Available => tr("Güncellemeleri kontrol et", "Check for updates"),
        };
        if let Some(version) = version.filter(|_| state == Status::Available) {
            text(button, &format!("{} · v{version}", tr("Sürüm bilgileri", "Version details")));
        } else {
            text(button, caption);
        }
        text(badge, match state {
            Status::Cancelled => tr("İptal edildi", "Cancelled"),
            Status::Failed => tr("Tekrar kontrol et", "Check again"),
            _ => tr("Güncelleme var", "Update available"),
        });
        let visible = version.is_some() && !busy && !app.settings.get() && !app.routes_page.get() && !app.doctor_page.get();
        if !visible && GetFocus() == badge { SetFocus(app.toggle); }
        ShowWindow(badge, if visible { SW_SHOWNA } else { SW_HIDE });
        EnableWindow(button, (!busy && state != Status::Disabled).into());
        EnableWindow(beta, (!busy && state != Status::Disabled).into());
        SendMessageW(beta, BM_SETCHECK, if updater.beta() { BST_CHECKED } else { BST_UNCHECKED } as usize, 0);
    }
}

unsafe fn labels(hwnd: HWND) {
    for (id, label) in [
        (ROUTES, tr("Yollar", "Routes")),
        (DOCTOR, tr("Bağlantı Doktoru", "Connection Doctor")),
        (DOCTOR_COPY, tr("Anonim teşhis özeti kopyala", "Copy anonymous diagnostic summary")),
        (DOCTOR_CANCEL, tr("Gözlemi iptal et", "Cancel observation")),
        (DOCTOR_NETWORK, tr("Ağ testi…", "Network test…")),
        (DOCTOR_TUNNEL, tr("Tüneli sına", "Check tunnel")),
        (MAINTENANCE, tr("Onar / kaldır…", "Repair / remove…")),
        (ADD_APP, tr("+ Uygulama (.exe) ekle", "+ Add application (.exe)")),
        (DIAGNOSE, tr("Tanıla ve Onar", "Diagnose and repair")),
        (COVER, tr("Alt alan adlarını da kapsa", "Include subdomains")),
        (ROUTE_LABEL, tr("Yolları ve akışları ara", "Search routes and flows")),
        (ROUTE_ACTIVE, tr("Yol kuralları", "Route rules")),
        (ROUTE_EXCEPTIONS, tr("İstisnalar", "Exclusions")),
        (ROUTE_ADD, tr("Ekle", "Add")),
        (ROUTE_REMOVE, tr("Doğrudan / kaldır", "Direct / remove")),
        (ROUTE_REFRESH, tr("Yenile", "Refresh")),
        (ROUTE_RESET, tr("Öğrenilenleri sil", "Reset learned")),
        (FILTERS, tr("Gelişmiş filtreler", "Advanced filters")),
        (LANGUAGE, tr("&English", "&Türkçe")),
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
        (DISCORD_STARTUP, tr("Discord’u bağlantı hazır olunca aç", "Open Discord when the connection is ready")),
        (DISCORD_CHECK, tr("Tekrar kontrol et", "Check again")),
        (STARTUP, tr("Windows ile başlat", "Start with Windows")),
        (BETA, tr("Betaları dahil et", "Include beta releases")),
    ] {
        unsafe {
            text(GetDlgItem(hwnd, id as i32), label);
        }
    }
}

unsafe fn create_view(hwnd: HWND, icon: HICON, inbox: Inbox, prefs: profiles::PanelPreferences) -> App {
    unsafe {
        EN.set(prefs.english);
        let mut app = App {
            engine: RefCell::new(Engine::default()),
            inbox,
            discord: discord::Coordinator::new(prefs.discord_startup),
            route_pending: RefCell::default(),
            notice: Cell::default(),
            icons: tray::Icons::new(icon),
            hotkey: Cell::new(false),
            restoring: Cell::new(false),
            restore_job: RefCell::default(),
            stop_epoch: Cell::new(0),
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
            doctor_problem: Cell::new(None),
            doctor_target: RefCell::default(),
            doctor_action: Cell::new(DOCTOR),
            doctor_run: Cell::default(),
            doctor_job: RefCell::default(),
            route_view: Cell::new(0),
            reset_wait: Cell::new(None),
            stats_view: Cell::new(u64::MAX),
            saved_count: Cell::new(0),
            active_count: Cell::new(0),
            learning_caption: Cell::default(),
            routes_caption: Cell::default(),
            route_rows: RefCell::default(),
            scale: Cell::new(96),
            history: RefCell::default(),
            dark: Cell::new(prefs.dark),
            tray_explained: Cell::new(prefs.tray_explained),
            hotkey_warned: Cell::new(prefs.hotkey_warned),
            profile_slots: RefCell::default(),
            last: Cell::new(None),
            active: Cell::new(None),
            filled: Cell::new([false; 8]),
            enrollment: RefCell::default(),
            cancel_enrollment: Default::default(),
            connect_after: Cell::new(false),
            emergency_pending: Cell::new(false),
        };
        let button = w!("BUTTON");
        let label = w!("STATIC");
        let tab = WS_TABSTOP;
        let center = 1; // SS_CENTER
        control(hwnd, &mut app, label, "RouteLeap", 0, TITLE, [65, 8, 170, 28]);
        control(hwnd, &mut app, label, concat!("v", env!("CARGO_PKG_VERSION")), 0, VERSION, [66, 36, 150, 21]);
        control(hwnd, &mut app, button, "", tab, UPDATE_BADGE, [242, 12, 196, 40]);
        control(hwnd, &mut app, button, "", tab, SETTINGS, [448, 12, 132, 40]);
        app.toggle = status::create(hwnd, &mut app.controls);
        control(hwnd, &mut app, button, "", tab, CURRENT, [80, 378, 440, 38]);
        control(hwnd, &mut app, button, "", tab | BS_AUTOCHECKBOX as u32 | BS_PUSHLIKE as u32, LEARNING, [56, 421, 250, 42]);
        control(hwnd, &mut app, button, "", tab, LEARNING_SUMMARY, [310, 421, 234, 42]);
        app.stats = control(hwnd, &mut app, label, "", center, STATS, [36, 470, 528, 22]);
        control(hwnd, &mut app, label, "", center, DISCORD_PROGRESS, [40, 495, 520, 41]);
        control(hwnd, &mut app, label, "", 0, PROFILES, [40, 78, 510, 24]);
        app.slots = control(hwnd, &mut app, w!("COMBOBOX"), "", tab | CBS_DROPDOWNLIST as u32 | WS_VSCROLL, SLOTS, [40, 115, 298, 240]);
        control(hwnd, &mut app, button, "", tab, SELECT, [348, 106, 100, 40]);
        control(hwnd, &mut app, button, "", tab, DELETE, [456, 106, 104, 40]);
        control(hwnd, &mut app, button, "", tab, IMPORT, [40, 153, 520, 40]);
        control(hwnd, &mut app, label, "", 0, HINT, [40, 201, 520, 43]);
        control(hwnd, &mut app, label, "", 0, PREFERENCES, [40, 283, 230, 26]);
        control(hwnd, &mut app, button, "", tab, MAINTENANCE, [358, 273, 202, 38]);
        let checkbox = tab | BS_AUTOCHECKBOX as u32;
        control(hwnd, &mut app, button, "", checkbox, STARTUP, [40, 314, 250, 26]);
        control(hwnd, &mut app, button, "", checkbox, BETA, [313, 314, 247, 26]);
        control(hwnd, &mut app, button, "", checkbox, DISCORD_STARTUP, [40, 349, 350, 27]);
        control(hwnd, &mut app, button, "", tab, DISCORD_CHECK, [391, 344, 169, 37]);
        control(hwnd, &mut app, label, "", 0, DISCORD_NOTE, [40, 381, 520, 54]);
        control(hwnd, &mut app, button, "", tab, UPDATE, [40, 440, 520, 40]);
        control(hwnd, &mut app, button, "", tab, THEME, [40, 488, 130, 42]);
        control(hwnd, &mut app, button, "", tab, LANGUAGE, [177, 488, 140, 42]);
        control(hwnd, &mut app, button, "", tab, FILTERS, [324, 488, 236, 42]);
        let route_tab = tab | BS_RADIOBUTTON as u32 | BS_PUSHLIKE as u32;
        control(hwnd, &mut app, button, "", route_tab | WS_GROUP, ROUTE_ACTIVE, [36, 73, 260, 38]);
        control(hwnd, &mut app, button, "", route_tab, ROUTE_EXCEPTIONS, [304, 73, 260, 38]);
        control(hwnd, &mut app, label, "", 0, ROUTE_LABEL, [40, 113, 520, 21]);
        control(hwnd, &mut app, w!("EDIT"), "", tab | WS_GROUP | WS_BORDER | ES_AUTOHSCROLL as u32, ROUTE_SEARCH, [40, 139, 268, 29]);
        control(hwnd, &mut app, button, "", tab, ROUTE_REFRESH, [312, 135, 84, 37]);
        control(hwnd, &mut app, button, "", tab, ROUTE_RESET, [399, 135, 165, 37]);
        control(hwnd, &mut app, w!("LISTBOX"), "", tab | WS_BORDER | WS_VSCROLL | LBS_NOINTEGRALHEIGHT as u32 | LBS_NOTIFY as u32, ROUTE_LIST, [40, 177, 520, 193]);
        let read_only = tab | WS_VSCROLL | ES_MULTILINE as u32 | ES_READONLY as u32 | ES_AUTOVSCROLL as u32;
        control(hwnd, &mut app, w!("EDIT"), "", read_only, ROUTE_DETAIL, [40, 375, 520, 51]);
        control(hwnd, &mut app, button, "", tab, ROUTE_REMOVE, [36, 430, 154, 39]);
        control(hwnd, &mut app, button, "", tab, DIAGNOSE, [192, 430, 184, 39]);
        control(hwnd, &mut app, button, "", tab, COVER, [378, 430, 186, 39]);
        let input = control(hwnd, &mut app, w!("EDIT"), "", tab | WS_BORDER | ES_AUTOHSCROLL as u32, ROUTE_INPUT, [40, 491, 220, 31]);
        SendMessageW(input, EM_LIMITTEXT, 253, 0);
        control(hwnd, &mut app, button, "", tab, ROUTE_ADD, [264, 486, 144, 41]);
        control(hwnd, &mut app, button, "", tab, ADD_APP, [410, 486, 154, 41]);
        control(hwnd, &mut app, label, "", 0, DOCTOR_TITLE, [40, 79, 520, 32]);
        control(hwnd, &mut app, label, "", 0, DOCTOR_STATUS, [40, 114, 520, 44]);
        control(hwnd, &mut app, w!("EDIT"), "", read_only, DOCTOR_TEXT, [40, 160, 520, 275]);
        control(hwnd, &mut app, button, "", tab, DOCTOR_COPY, [36, 440, 293, 41]);
        control(hwnd, &mut app, button, "", tab, DOCTOR_RETRY, [332, 440, 232, 41]);
        control(hwnd, &mut app, button, "", tab, DOCTOR_CANCEL, [332, 440, 232, 41]);
        control(hwnd, &mut app, button, "", tab, DOCTOR_NETWORK, [36, 486, 258, 41]);
        control(hwnd, &mut app, button, "", tab, DOCTOR_TUNNEL, [298, 486, 266, 41]);
        control(hwnd, &mut app, button, "", tab, HEALTH, [16, 592, 146, 42]);
        control(hwnd, &mut app, button, "", tab, ROUTES, [166, 592, 126, 42]);
        control(hwnd, &mut app, button, "", tab, DOCTOR, [296, 592, 182, 42]);
        control(hwnd, &mut app, button, "", tab, QUIT, [482, 592, 102, 42]);
        labels(hwnd);
        app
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
        let mut app = create_view(hwnd, icon, inbox, profiles::PanelPreferences::load());
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, (&mut app as *mut App) as isize);
        preferences::theme(hwnd, &app);
        // Prove that the window can dispatch a posted message, not just that
        // CreateProcess succeeded. Defer all mutable state and network work.
        let timer = SetTimer(hwnd, 1, 1000, None);
        let first_launch = std::env::args_os().nth(1).is_some_and(|v| v.to_string_lossy().starts_with("--first-launch="));
        let mut resume_update = false;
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
                resume_update = crate::first_launch::panel_ready()?;
            }
            Ok(())
        })();
        if let Err(error) = ready {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            DestroyWindow(hwnd);
            return Err(error);
        }
        DragAcceptFiles(hwnd, 1);
        load_profiles(&app, launch.background());
        let active = app.active.get();
        if let Some(n) = active {
            SendMessageW(app.slots, CB_SETCURSEL, (n - 1) as usize, 0);
        }
        layout(hwnd, &app);
        page(hwnd, &app, false);
        refresh(hwnd, &app);
        if !launch.background() || !app.tray.get() {
            ShowWindow(hwnd, SW_SHOW);
            status::focus_home(hwnd, &app);
        }
        // panel_ready has authenticated setup and received its commit. Do not
        // start a worker while the candidate can still be rolled back.
        if resume_update {
            let result = app.engine.borrow_mut().ensure_connected(Resume::Update);
            if let Err(e) = result { error(hwnd, e); }
            refresh(hwnd, &app);
        } else if !first_launch && launch != Launch::Panel {
            dispatch(hwnd, &app, launch);
        }
        let mut foreground = IsWindowVisible(hwnd) != 0 && IsIconic(hwnd) == 0 && GetForegroundWindow() == hwnd;
        routeleap::routing::set_foreground(foreground);
        // Session 0 cannot receive the interactive desktop's hotkeys.
        let hotkey = RegisterHotKey(hwnd, RECOVER as i32, MOD_CONTROL | MOD_ALT | MOD_NOREPEAT, VK_F10.into()) != 0;
        app.hotkey.set(hotkey);
        restore::render(hwnd, &app);
        if !hotkey { hotkey_warning(hwnd, &app); }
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
                let hotkey_stop = hotkey && msg.hwnd == hwnd && msg.message == WM_HOTKEY && msg.wParam == RECOVER;
                if app.emergency_pending.replace(false) || hotkey_stop {
                    command(hwnd, &app, RECOVER);
                    if hotkey_stop { continue; }
                }
                if msg.hwnd == hwnd && msg.message == discord::CHECKED {
                    app.discord.tick(hwnd, &app);
                    continue;
                }
                if msg.hwnd == hwnd && msg.message == EVENT {
                    let event = msg.wParam as u32;
                    if event == WM_CLOSE {
                        preferences::close(hwnd, &app);
                    } else if event == WM_TIMER {
                        for request in [Launch::Panel, Launch::Connect, Launch::Resume, Launch::Login] {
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
                        restore::poll(hwnd, &app);
                        app.discord.tick(hwnd, &app);
                        let snapshot = app.engine.borrow_mut().snapshot();
                        app.history.borrow_mut().update(snapshot);
                        let upkeep = maintenance.elapsed().as_secs() >= 10;
                        let changed = app.last.get().is_none_or(|previous|
                            previous.state != snapshot.state || previous.error != snapshot.error || previous.failure != snapshot.failure
                                || previous.retry_secs != snapshot.retry_secs || previous.manually_stopped != snapshot.manually_stopped
                                || previous.generation != snapshot.generation || previous.session.health != snapshot.session.health
                                || previous.wanted != snapshot.wanted || previous.checks != snapshot.checks
                                || previous.reconciliation != snapshot.reconciliation
                                || previous.recent != snapshot.recent || (previous.outage_secs < 60 && snapshot.outage_secs >= 60));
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
                    } else if matches!(event, WM_DPICHANGED | WM_EXITSIZEMOVE | WM_DISPLAYCHANGE) {
                        layout(hwnd, &app);
                    } else if event == app.taskbar && event != 0 {
                        tray::sync(hwnd, &app, true);
                    } else if event == WM_DROPFILES {
                        let drop = msg.lParam as HDROP;
                        let len = DragQueryFileW(drop, 0, null_mut(), 0);
                        let selected = if (1..32768).contains(&len) && DragQueryFileW(drop, u32::MAX, null_mut(), 0) == 1 {
                            let mut path = vec![0u16; len as usize + 1];
                            (DragQueryFileW(drop, 0, path.as_mut_ptr(), len + 1) == len)
                                .then(|| PathBuf::from(std::ffi::OsString::from_wide(&path[..len as usize])))
                        } else { None };
                        DragFinish(drop);
                        if let Some(path) = selected { import(hwnd, &app, path, false); }
                    } else {
                        let id = if event == WM_COMMAND {
                            msg.lParam as usize
                        } else if event == TRAY {
                            match msg.lParam as u32 {
                                WM_LBUTTONUP
                                | WM_LBUTTONDBLCLK
                                | windows_sys::Win32::UI::Shell::NIN_BALLOONUSERCLICK => SHOW,
                                WM_RBUTTONUP | WM_CONTEXTMENU => tray_menu(hwnd, &app),
                                _ => 0,
                            }
                        } else {
                            0
                        };
                        if id != 0 && queued_command(hwnd, &app, id) {
                            break Ok(());
                        }
                    }
                } else if msg.message == WM_KEYDOWN && route_key(hwnd, &app, msg.wParam,
                    windows_sys::Win32::UI::Input::KeyboardAndMouse::GetKeyState(0x11) < 0) {
                    continue;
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
                    && GetDlgCtrlID(GetFocus()) as usize != ROUTE_DETAIL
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
        app.discord.cancel();
        if hotkey { UnregisterHotKey(hwnd, RECOVER as i32); }
        if timer != 0 {
            KillTimer(hwnd, 1);
        }
        app.cancel_enrollment.store(true, std::sync::atomic::Ordering::Release);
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
