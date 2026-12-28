// SPDX-License-Identifier: AGPL-3.0-only
use super::*;

pub(super) unsafe fn create(hwnd: HWND, controls: &mut Vec<Control>) -> HWND {
    unsafe {
        let label = w!("STATIC");
        let center = 1; // SS_CENTER
        add_control(hwnd, controls, label, "", center, STATUS, [22, 199, 408, 35]);
        add_control(hwnd, controls, label, "", center, DETAILS, [26, 235, 400, 40]);
        add_control(hwnd, controls, label, "", center, TIMING, [22, 276, 408, 21]);
        let toggle = add_control(hwnd, controls, w!("BUTTON"), "", WS_TABSTOP, TOGGLE, [64, 300, 324, 48]);
        add_control(hwnd, controls, w!("BUTTON"), "", WS_TABSTOP, TRY_NOW, [268, 300, 144, 48]);
        toggle
    }
}

pub(super) unsafe fn preferences(hwnd: HWND, startup: bool) {
    unsafe {
        SendMessageW(GetDlgItem(hwnd, STARTUP as _), BM_SETCHECK,
            if startup { BST_CHECKED } else { BST_UNCHECKED } as usize, 0);
    }
}

pub(super) unsafe fn actions(hwnd: HWND, scale: i32, retry: bool) {
    unsafe {
        let (x, width) = if retry { (40, 222) } else { (64, 324) };
        MoveWindow(GetDlgItem(hwnd, TOGGLE as _), x * scale / 96, 300 * scale / 96,
            width * scale / 96, 48 * scale / 96, 1);
        let button = GetDlgItem(hwnd, TRY_NOW as _);
        if !retry && GetFocus() == button { SetFocus(GetDlgItem(hwnd, TOGGLE as _)); }
        ShowWindow(button, if retry { SW_SHOWNA } else { SW_HIDE });
    }
}

pub(super) unsafe fn render(hwnd: HWND, snapshot: Snapshot, profile: bool, saved: bool, internet: &str) {
    unsafe {
        text(GetDlgItem(hwnd, STATUS as _), &presentation::title(snapshot));
        text(GetDlgItem(hwnd, DETAILS as _), presentation::detail(snapshot, profile, saved, internet));
        let toggle = GetDlgItem(hwnd, TOGGLE as _);
        text(toggle, presentation::action(snapshot.state, profile, saved));
        EnableWindow(toggle, (snapshot.state != State::Stopping).into());
        text(GetDlgItem(hwnd, TRY_NOW as _), tr("Şimdi dene", "Try now"));
    }
}
