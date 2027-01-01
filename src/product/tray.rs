// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use windows_sys::Win32::UI::Shell::{NIF_INFO, NIIF_INFO, NIIF_WARNING};
use std::time::{Duration, Instant};

#[derive(Default, Clone, Copy)]
pub(super) struct Alerts {
    stage: Notice,
    last: Option<Instant>,
}

impl Alerts {
    fn advance(&mut self, snapshot: Snapshot, now: Instant) -> Notice {
        let next = self.stage.next(snapshot);
        if next == self.stage {
            return Notice::Quiet;
        }
        if next != Notice::Quiet
            && self
                .last
                .is_some_and(|at| now.duration_since(at) < Duration::from_secs(60))
        {
            // Reconsider a persistent fault on the upkeep tick. Don't replay
            // short-lived problems or a stale recovery after the cooldown.
            if next == Notice::Recovered {
                self.stage = Notice::Quiet;
            }
            return Notice::Quiet;
        }
        self.stage = next;
        if next != Notice::Quiet {
            self.last = Some(now);
        }
        next
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Badge {
    Idle,
    Working,
    Verified,
    Attention,
}

fn badge(snapshot: Snapshot) -> Badge {
    match snapshot.state {
        State::Off => Badge::Idle,
        State::Active if presentation::verified(snapshot) => Badge::Verified,
        State::Active | State::Blocked | State::Failed => Badge::Attention,
        State::Waiting | State::Retrying if snapshot.retry_secs.is_none() => Badge::Attention,
        _ => Badge::Working,
    }
}

// Composite once per window, not on countdown ticks. Keep the product icon
// recognizable, including on taskbars that hide the tooltip by default.
#[derive(Default)]
pub(super) struct Icons {
    working: HICON,
    verified: HICON,
    attention: HICON,
}

impl Icons {
    pub(super) unsafe fn new(brand: HICON) -> Self {
        use windows_sys::Win32::Graphics::Gdi::{
            BITMAPINFO, BITMAPINFOHEADER, CreateCompatibleDC, CreateDIBSection, DIB_RGB_COLORS,
            DeleteDC, GdiFlush, SelectObject,
        };
        unsafe {
            let dc = CreateCompatibleDC(null_mut());
            if dc.is_null() {
                return Self::default();
            }
            let info = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: 32,
                    biHeight: -32,
                    biPlanes: 1,
                    biBitCount: 32,
                    ..Default::default()
                },
                ..Default::default()
            };
            let mut bits = null_mut();
            let bmp = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
            if bmp.is_null() {
                DeleteDC(dc);
                return Self::default();
            }
            let old = SelectObject(dc, bmp);
            std::ptr::write_bytes(bits.cast::<u32>(), 0, 32 * 32);
            let drawn = DrawIconEx(dc, 0, 0, brand, 32, 32, 0, null_mut(), DI_NORMAL) != 0
                && GdiFlush() != 0;
            SelectObject(dc, old);
            DeleteDC(dc);
            let mut icons = Self::default();
            if drawn {
                let pixels = std::slice::from_raw_parts_mut(bits.cast::<u32>(), 32 * 32);
                for (slot, color) in [
                    (&mut icons.working, 0xff2268ba_u32),
                    (&mut icons.verified, 0xff087b50),
                    (&mut icons.attention, 0xffc52c21),
                ] {
                    for y in -8i32..=8 {
                        for x in -8i32..=8 {
                            let d = x * x + y * y;
                            if d > 64 {
                                continue;
                            }
                            let symbol = match color {
                                0xff2268ba => x.abs() <= 4 && y.abs() <= 1,
                                0xff087b50 => {
                                    (-5..=4).contains(&x) && (y - 3 + (x + 2).abs()).abs() <= 1
                                }
                                _ => {
                                    x.abs() <= 1 && ((-5..=1).contains(&y) || (3..=5).contains(&y))
                                }
                            };
                            pixels[((23 + y) * 32 + 23 + x) as usize] =
                                if symbol || d > 49 { 0xffffffff } else { color };
                        }
                    }
                    *slot = CreateIcon(
                        null_mut(),
                        32,
                        32,
                        1,
                        32,
                        [0; 128].as_ptr(),
                        pixels.as_ptr().cast(),
                    );
                }
            }
            DeleteObject(bmp);
            icons
        }
    }

    fn select(&self, state: Badge, brand: HICON) -> HICON {
        let icon = match state {
            Badge::Idle => brand,
            Badge::Working => self.working,
            Badge::Verified => self.verified,
            Badge::Attention => self.attention,
        };
        if icon.is_null() { brand } else { icon }
    }
}

impl Drop for Icons {
    fn drop(&mut self) {
        for icon in [self.working, self.verified, self.attention] {
            if !icon.is_null() {
                unsafe {
                    DestroyIcon(icon);
                }
            }
        }
    }
}

fn copy(target: &mut [u16], value: &str) {
    let size = target.len() - 1;
    for (unit, value) in target[..size].iter_mut().zip(value.encode_utf16()) {
        *unit = value;
    }
}

pub(super) fn payload(hwnd: HWND, app: &App, op: u32, notice: Notice) -> NOTIFYICONDATAW {
    let mut data: NOTIFYICONDATAW = unsafe { zeroed() };
    data.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
    data.hWnd = hwnd;
    data.uID = 1;
    if op != NIM_DELETE {
        data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        data.uCallbackMessage = TRAY;
        data.hIcon = app.icon;
        if let Some(snapshot) = app.last.get() {
            data.hIcon = app.icons.select(badge(snapshot), app.icon);
            let title = presentation::title(snapshot);
            let detail = presentation::detail(snapshot, app.active.get().is_some(), app.filled.get().contains(&true));
            copy(&mut data.szTip, &format!("RouteLeap · {title}\n{detail}"));
            if notice != Notice::Quiet {
                data.uFlags |= NIF_INFO;
                data.dwInfoFlags = if notice == Notice::Recovered { NIIF_INFO } else { NIIF_WARNING };
                copy(&mut data.szInfoTitle, &format!("RouteLeap · {title}"));
                copy(&mut data.szInfo, match notice {
                    Notice::Recovered => tr("Tünel yeniden doğrulandı.", "Tunnel verified again."),
                    Notice::Outage => tr("Bir dakikadır tünel doğrulanmadı. Bağlantı bekleniyor.", "No tunnel verification for a minute. Waiting for a connection."),
                    _ => detail,
                });
            }
        } else if app.enrollment.borrow().is_some() {
            data.hIcon = app.icons.select(Badge::Working, app.icon);
            copy(&mut data.szTip, tr("RouteLeap · Profil oluşturuluyor…", "RouteLeap · Creating profile…"));
        } else {
            copy(&mut data.szTip, "RouteLeap");
        }
    }
    data
}

// TaskbarCreated is advisory: Explorer can silently lose icons too. Check
// MODIFY periodically, re-add a missing icon, and never strand a hidden panel.
pub(super) unsafe fn sync(hwnd: HWND, app: &App, probe: bool) {
    let mut alerts = app.notice.get();
    let notice = app
        .last
        .get()
        .map_or(Notice::Quiet, |s| alerts.advance(s, Instant::now()));
    app.notice.set(alerts);
    if notice == Notice::Quiet && !probe {
        return;
    }
    unsafe {
        let data = payload(hwnd, app, NIM_MODIFY, notice);
        let present = (app.tray.get() && Shell_NotifyIconW(NIM_MODIFY, &data) != 0)
            || Shell_NotifyIconW(NIM_ADD, &data) != 0
            || (!app.tray.get() && Shell_NotifyIconW(NIM_MODIFY, &data) != 0);
        app.tray.set(present);
        // Focus Assist can suppress the balloon even after a prior successful
        // session. Reveal the actionable view once, without stealing focus.
        let critical = matches!(notice, Notice::Action | Notice::Cleanup);
        if (!present || critical) && IsWindowVisible(hwnd) == 0 {
            if critical && app.settings.get() {
                page(hwnd, app, false);
            }
            ShowWindow(hwnd, SW_SHOWNOACTIVATE);
        }
    }
}

pub(super) unsafe fn remove(hwnd: HWND, app: &App) {
    unsafe {
        Shell_NotifyIconW(NIM_DELETE, &payload(hwnd, app, NIM_DELETE, Notice::Quiet));
    }
}
