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
        add_control(hwnd, controls, w!("BUTTON"), "", WS_TABSTOP, TRY_NOW, [373, 326, 162, 50]);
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

pub(super) unsafe fn actions(hwnd: HWND, scale: i32, retry: bool) {
    unsafe {
        let (x, width) = if retry { (65, 300) } else { (98, 404) };
        MoveWindow(GetDlgItem(hwnd, TOGGLE as _), x * scale / 96, 326 * scale / 96,
            width * scale / 96, 50 * scale / 96, 1);
        let button = GetDlgItem(hwnd, TRY_NOW as _);
        if !retry && GetFocus() == button { SetFocus(GetDlgItem(hwnd, TOGGLE as _)); }
        ShowWindow(button, if retry { SW_SHOWNA } else { SW_HIDE });
    }
}

pub(super) unsafe fn render(hwnd: HWND, snapshot: Snapshot, profile: bool, saved: bool) {
    unsafe {
        text(GetDlgItem(hwnd, STATUS as _), &presentation::title(snapshot));
        text(GetDlgItem(hwnd, DETAILS as _), presentation::detail(snapshot, profile, saved));
        let toggle = GetDlgItem(hwnd, TOGGLE as _);
        text(toggle, presentation::action(snapshot, profile, saved));
        EnableWindow(toggle, (snapshot.state != State::Stopping || snapshot.wanted).into());
        text(GetDlgItem(hwnd, TRY_NOW as _), tr("Şimdi dene", "Try now"));
    }
}
