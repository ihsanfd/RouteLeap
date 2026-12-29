// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use windows_sys::Win32::UI::Shell::{NIF_INFO, NIIF_INFO, NIIF_WARNING};

fn copy(target: &mut [u16], value: &str) {
    let size = target.len() - 1;
    for (unit, value) in target[..size].iter_mut().zip(value.encode_utf16()) {
        *unit = value;
    }
}

unsafe fn send(hwnd: HWND, app: &App, op: u32, notice: Notice) -> bool {
    let mut data: NOTIFYICONDATAW = unsafe { zeroed() };
    data.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
    data.hWnd = hwnd;
    data.uID = 1;
    if op != NIM_DELETE {
        data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        data.uCallbackMessage = TRAY;
        data.hIcon = app.icon;
        if let Some(snapshot) = app.last.get() {
            let title = presentation::title(snapshot);
            let detail = presentation::detail(snapshot, app.active.get().is_some(), app.filled.get().contains(&true));
            copy(&mut data.szTip, &format!("RouteLeap · {title}\n{detail}"));
            if notice != Notice::Quiet {
                data.uFlags |= NIF_INFO;
                data.dwInfoFlags = if notice == Notice::Recovered { NIIF_INFO } else { NIIF_WARNING };
                copy(&mut data.szInfoTitle, &format!("RouteLeap · {title}"));
                copy(&mut data.szInfo, match notice {
                    Notice::Recovered => tr("Tünel yeniden doğrulandı.", "Tunnel verified again."),
                    Notice::Outage => tr("Bağlantı bir dakikadır yok. Otomatik denemeler sürüyor.", "Offline for at least a minute. Automatic retries continue."),
                    _ => detail,
                });
            }
        } else if app.enrollment.borrow().is_some() {
            copy(&mut data.szTip, tr("RouteLeap · Profil oluşturuluyor…", "RouteLeap · Creating profile…"));
        } else {
            copy(&mut data.szTip, "RouteLeap");
        }
    }
    unsafe { Shell_NotifyIconW(op, &data) != 0 }
}

// TaskbarCreated is advisory: Explorer can silently lose icons too. Check
// MODIFY periodically, re-add a missing icon, and never strand a hidden panel.
pub(super) unsafe fn sync(hwnd: HWND, app: &App, probe: bool) {
    let previous = app.notice.get();
    let next = app.last.get().map_or(previous, |s| previous.next(s));
    let notice = if previous == next { Notice::Quiet } else { next };
    if notice == Notice::Quiet {
        app.notice.set(next);
        if !probe { return; }
    }
    unsafe {
        let present = (app.tray.get() && send(hwnd, app, NIM_MODIFY, notice))
            || send(hwnd, app, NIM_ADD, notice)
            || (!app.tray.get() && send(hwnd, app, NIM_MODIFY, notice));
        app.tray.set(present);
        if present { app.notice.set(next); }
        // Focus Assist may suppress a balloon. An actionable startup failure
        // must still be visible without stealing focus or reopening on ticks.
        let startup_error = notice == Notice::Action && app.last.get().is_some_and(|s| s.last_success.is_none());
        if (!present || startup_error) && IsWindowVisible(hwnd) == 0 {
            ShowWindow(hwnd, SW_SHOWNOACTIVATE);
        }
    }
}

pub(super) unsafe fn remove(hwnd: HWND, app: &App) {
    unsafe { send(hwnd, app, NIM_DELETE, Notice::Quiet); }
}
