// SPDX-License-Identifier: AGPL-3.0-only
use super::*;

pub(super) unsafe fn theme(hwnd: HWND, app: &App) {
    unsafe {
        // ComCtl32 v6 otherwise paints black checkbox text on the dark card.
        let theme = if app.dark.get() { w!("") } else { null() };
        for id in [STARTUP, DISCORD_STARTUP, BETA] {
            windows_sys::Win32::UI::Controls::SetWindowTheme(GetDlgItem(hwnd, id as i32), theme, theme);
        }
        theme_label(hwnd, app.dark.get());
        InvalidateRect(hwnd, null(), 1);
        for (child, ..) in &app.controls {
            InvalidateRect(*child, null(), 1);
        }
    }
}

unsafe fn theme_label(hwnd: HWND, dark: bool) {
    let label = if dark { tr("&Açık tema", "&Light theme") } else { tr("&Koyu tema", "&Dark theme") };
    unsafe { text(GetDlgItem(hwnd, THEME as _), label); }
}

pub(super) fn persist(app: &App, discord_startup: Option<bool>) -> io::Result<()> {
    profiles::PanelPreferences {
        english: EN.get(),
        dark: app.dark.get(),
        tray_explained: app.tray_explained.get(),
        hotkey_warned: app.hotkey_warned.get(),
        ..Default::default()
    }
    .save(discord_startup)
}

pub(super) unsafe fn save(hwnd: HWND, app: &App) {
    if persist(app, None).is_err() {
        unsafe { message(hwnd, tr(
            "Görünüm tercihleri kaydedilemedi. Değişiklik yalnızca bu oturum için geçerli.",
            "Could not save display preferences. The change applies only to this session.",
        ), MB_OK | MB_ICONWARNING); }
    }
}

// The explanation pumps messages. Probe again before hiding: Explorer may
// have restarted or lost our icon while the prompt was on screen.
fn can_hide(explained: bool, mut probe: impl FnMut() -> bool, explain: impl FnOnce() -> bool) -> bool {
    probe() && (explained || (explain() && probe()))
}

pub(super) unsafe fn close(hwnd: HWND, app: &App) {
    unsafe {
        let explained = app.tray_explained.get();
        let epoch = app.stop_epoch.get();
        let hide = can_hide(explained, || {
            tray::sync(hwnd, app, true);
            app.tray.get()
        }, || message(hwnd, tr(
            "X yalnızca pencereyi gizler. RouteLeap sistem tepsisinde çalışmaya devam eder. Paneli açmak için simgeye tıkla. Tamamen kapatmak için simgeye sağ tıklayıp Çıkış’ı seç.",
            "X only hides the window. RouteLeap keeps running in the system tray. Click its icon to reopen the panel. To exit completely, right-click the icon and choose Quit.",
        ), MB_OKCANCEL | MB_ICONINFORMATION) == IDOK);
        if !app.tray.get() {
            show(hwnd);
            message(hwnd, tr(
                "Tepsi simgesi oluşturulamadı. Panel açık kalacak. Tamamen kapatmak için Çıkış’ı seç.",
                "The tray icon is unavailable. The panel will stay open. Choose Quit to exit completely.",
            ), MB_OK | MB_ICONWARNING);
        } else if hide && app.stop_epoch.get() == epoch {
            ShowWindow(hwnd, SW_HIDE);
            if !explained {
                app.tray_explained.set(true);
                save(hwnd, app);
            }
        }
    }
}
