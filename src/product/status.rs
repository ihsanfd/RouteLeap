// SPDX-License-Identifier: AGPL-3.0-only
use super::*;

pub(super) unsafe fn create(hwnd: HWND, controls: &mut Vec<Control>) -> HWND {
    unsafe {
        let label = w!("STATIC");
        let center = 1; // SS_CENTER
        add_control(hwnd, controls, label, "", center, STATUS, [32, 217, 536, 37]);
        add_control(hwnd, controls, label, "", center, DETAILS, [40, 255, 520, 40]);
        add_control(hwnd, controls, label, "", center, TIMING, [32, 297, 536, 22]);
        let toggle = add_control(hwnd, controls, w!("BUTTON"), "", WS_TABSTOP, TOGGLE, [98, 326, 404, 50]);
        add_control(hwnd, controls, w!("BUTTON"), "", WS_TABSTOP, RECOVER, [76, 548, 448, 36]);
        toggle
    }
}

pub(super) unsafe fn preferences(hwnd: HWND, startup: bool) {
    unsafe {
        SendMessageW(GetDlgItem(hwnd, STARTUP as _), BM_SETCHECK,
            if startup { BST_CHECKED } else { BST_UNCHECKED } as usize, 0);
    }
}

// Recovery stays in the tab order on every page. If cleanup failed it is
// the primary action; never offer a second, misleading Connect button.
pub(super) unsafe fn focus_home(hwnd: HWND, app: &App) {
    unsafe {
        let recovery = app.restoring.get()
            || app.last.get().is_some_and(presentation::recovery)
            || windows_sys::Win32::UI::Input::KeyboardAndMouse::IsWindowEnabled(app.toggle) == 0;
        SetFocus(if recovery {
            GetDlgItem(hwnd, RECOVER as _)
        } else {
            app.toggle
        });
    }
}

pub(super) unsafe fn render(hwnd: HWND, snapshot: Snapshot, profile: bool, saved: bool) {
    unsafe {
        text(GetDlgItem(hwnd, STATUS as _), &presentation::title(snapshot));
        text(GetDlgItem(hwnd, DETAILS as _), presentation::detail(snapshot, profile, saved));
        let toggle = GetDlgItem(hwnd, TOGGLE as _);
        text(toggle, presentation::action(snapshot, profile, saved));
        let recovery = presentation::recovery(snapshot);
        let enabled = !recovery && (snapshot.state != State::Stopping || snapshot.wanted);
        if !enabled && GetFocus() == toggle {
            SetFocus(GetDlgItem(hwnd, RECOVER as _));
        }
        EnableWindow(toggle, enabled.into());
        if GetWindowLongW(GetDlgItem(hwnd, STATUS as _), GWL_STYLE) as u32 & WS_VISIBLE != 0 {
            ShowWindow(toggle, if recovery { SW_HIDE } else { SW_SHOWNA });
        }
    }
}
