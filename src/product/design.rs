// SPDX-License-Identifier: AGPL-3.0-only
//! Native controls retain their real text, keyboard handling and UI Automation roles.
use super::*;
use windows_sys::Win32::{
    Foundation::SIZE,
    Graphics::{Gdi::*, GdiPlus::*},
    UI::{
        Controls::WM_MOUSELEAVE,
        Input::KeyboardAndMouse::{IsWindowEnabled, TME_LEAVE, TRACKMOUSEEVENT, TrackMouseEvent},
        Shell::{DefSubclassProc, SetWindowSubclass},
    },
};

pub(super) struct Graphics(usize);
impl Graphics {
    pub fn start() -> io::Result<Self> {
        let mut token = 0;
        let input = GdiplusStartupInput {
            GdiplusVersion: 1,
            ..Default::default()
        };
        if unsafe { GdiplusStartup(&mut token, &input, null_mut()) } != 0 {
            return Err(io::Error::other("Windows graphics unavailable"));
        }
        Result::Ok(Self(token))
    }
}
impl Drop for Graphics {
    fn drop(&mut self) {
        unsafe {
            GdiplusShutdown(self.0);
        }
    }
}

pub(super) fn fit_scale(dpi: i32, w: i32, h: i32, available_w: i32, available_h: i32) -> i32 {
    dpi.min((available_h - 8) * 96 / h).min((available_w - 8) * 96 / w).max(48)
}

pub(super) unsafe fn fit(hwnd: HWND, w: i32, h: i32) -> i32 {
    unsafe {
        let dpi = GetDpiForWindow(hwnd).max(96);
        let mut border = RECT::default();
        AdjustWindowRectExForDpi(&mut border, GetWindowLongW(hwnd, GWL_STYLE) as _, 0, 0, dpi);
        let (bw, bh) = (border.right - border.left, border.bottom - border.top);
        let mut info = MONITORINFO {
            cbSize: size_of::<MONITORINFO>() as _,
            ..Default::default()
        };
        if GetMonitorInfoW(MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST), &mut info) == 0 {
            SystemParametersInfoW(
                SPI_GETWORKAREA,
                0,
                (&mut info.rcWork as *mut RECT).cast(),
                0,
            );
        }
        let r = info.rcWork;
        let scale = fit_scale(dpi as i32, w, h, r.right - r.left - bw, r.bottom - r.top - bh);
        let (width, height) = (w * scale / 96 + bw, h * scale / 96 + bh);
        let mut current = RECT::default();
        GetWindowRect(hwnd, &mut current);
        let (x, y) = if IsWindowVisible(hwnd) == 0 {
            (
                (r.left + r.right - width) / 2,
                (r.top + r.bottom - height) / 2,
            )
        } else {
            (
                current.left.min(r.right - width).max(r.left),
                current.top.min(r.bottom - height).max(r.top),
            )
        };
        SetWindowPos(
            hwnd,
            null_mut(),
            x,
            y,
            width,
            height,
            SWP_NOZORDER | SWP_NOACTIVATE,
        );
        scale
    }
}

struct Palette {
    bg: u32,
    surface: u32,
    ink: u32,
    muted: u32,
    tint: u32,
    accent: u32,
    edge: u32,
}
impl Palette {
    fn get(dark: bool) -> Self {
        if dark {
            Self {
                bg: 0x101e27,
                surface: 0x1c303a,
                ink: 0xf5fafc,
                muted: 0xb6cbd3,
                tint: 0x294854,
                accent: 0x83ebcf,
                edge: 0x41636e,
            }
        } else {
            Self {
                bg: 0xf4f7fa,
                surface: 0xffffff,
                ink: 0x112f3e,
                muted: 0x476071,
                tint: 0xe3f5ef,
                accent: 0x006c59,
                edge: 0xd6e4e9,
            }
        }
    }
}
fn color(rgb: u32) -> u32 {
    rgb.swap_bytes() >> 8
}
fn card(id: usize) -> bool {
    !matches!(id, TITLE | VERSION | SETTINGS | UPDATE_BADGE | RECOVER | HEALTH | ROUTES | DOCTOR | QUIT)
}

pub(super) unsafe fn colors(app: &App, dc: HDC, child: HWND) -> LRESULT {
    unsafe {
        let p = Palette::get(app.dark.get());
        let id = GetDlgCtrlID(child) as usize;
        let bg = color(if card(id) { p.surface } else { p.bg });
        SetDCBrushColor(dc, bg);
        SetBkColor(dc, bg);
        SetTextColor(
            dc,
            color(if matches!(id, VERSION | HINT | DETAILS | TIMING | STATS | ROUTE_DETAIL | ROUTE_LABEL | DISCORD_NOTE) {
                p.muted
            } else {
                p.ink
            }),
        );
        GetStockObject(DC_BRUSH) as isize
    }
}

struct Canvas(*mut GpGraphics);
impl Drop for Canvas {
    fn drop(&mut self) {
        unsafe {
            GdipDeleteGraphics(self.0);
        }
    }
}
impl Canvas {
    unsafe fn new(dc: HDC, scale: i32) -> Self {
        unsafe {
            let mut g = null_mut();
            GdipCreateFromHDC(dc, &mut g);
            GdipSetPageUnit(g, UnitPixel);
            GdipSetSmoothingMode(g, SmoothingModeAntiAlias);
            let s = scale as f32 / 96.;
            GdipScaleWorldTransform(g, s, s, MatrixOrderPrepend);
            Self(g)
        }
    }
    fn fill(&self, rgb: u32, draw: impl FnOnce(*mut GpBrush)) {
        unsafe {
            let mut brush = null_mut();
            if GdipCreateSolidFill(0xff000000 | rgb, &mut brush) == 0 {
                draw(brush.cast());
                GdipDeleteBrush(brush.cast());
            }
        }
    }
    fn line(&self, rgb: u32, width: f32, draw: impl FnOnce(*mut GpPen)) {
        unsafe {
            let mut pen = null_mut();
            if GdipCreatePen1(0xff000000 | rgb, width, UnitPixel, &mut pen) == 0 {
                GdipSetPenLineCap197819(pen, LineCapRound, LineCapRound, DashCapRound);
                draw(pen);
                GdipDeletePen(pen);
            }
        }
    }
    fn pill(&self, [x, y, w, h]: [i32; 4], radius: i32, rgb: u32) {
        unsafe {
            let mut path = null_mut();
            if GdipCreatePath(FillModeAlternate, &mut path) != 0 {
                return;
            }
            let d = radius * 2;
            for (a, b, start) in [
                (x, y, 180.),
                (x + w - d, y, 270.),
                (x + w - d, y + h - d, 0.),
                (x, y + h - d, 90.),
            ] {
                GdipAddPathArcI(path, a, b, d, d, start, 90.);
            }
            GdipClosePathFigure(path);
            self.fill(rgb, |brush| {
                GdipFillPath(self.0, brush, path);
            });
            GdipDeletePath(path);
        }
    }
    fn oval(&self, x: i32, y: i32, w: i32, h: i32, rgb: u32) {
        self.fill(rgb, |brush| unsafe {
            GdipFillEllipseI(self.0, brush, x, y, w, h);
        });
    }
    fn brain(&self, x: i32, y: i32, rgb: u32) {
        // Original line-only SVG; coordinates are rendered directly with GDI+.
        const SVG: &str = r#"<svg viewBox="0 0 20 20">
<line x1="10" y1="2" x2="10" y2="18"/>
<line x1="10" y1="3" x2="7" y2="2"/>
<line x1="7" y1="2" x2="4" y2="4"/>
<line x1="4" y1="4" x2="3" y2="7"/>
<line x1="3" y1="7" x2="2" y2="10"/>
<line x1="2" y1="10" x2="4" y2="13"/>
<line x1="4" y1="13" x2="4" y2="16"/>
<line x1="4" y1="16" x2="7" y2="18"/>
<line x1="7" y1="18" x2="10" y2="17"/>
<line x1="10" y1="3" x2="13" y2="2"/>
<line x1="13" y1="2" x2="16" y2="4"/>
<line x1="16" y1="4" x2="17" y2="7"/>
<line x1="17" y1="7" x2="18" y2="10"/>
<line x1="18" y1="10" x2="16" y2="13"/>
<line x1="16" y1="13" x2="16" y2="16"/>
<line x1="16" y1="16" x2="13" y2="18"/>
<line x1="13" y1="18" x2="10" y2="17"/>
<line x1="3" y1="8" x2="6" y2="8"/>
<line x1="6" y1="8" x2="7" y2="6"/>
<line x1="17" y1="8" x2="14" y2="8"/>
<line x1="14" y1="8" x2="13" y2="6"/>
<line x1="4" y1="13" x2="7" y2="12"/>
<line x1="16" y1="13" x2="13" y2="12"/>
</svg>"#;
        self.line(rgb, 1.5, |pen| {
            for line in SVG.lines().filter(|line| line.starts_with("<line ")) {
                let mut values = line.split('"').skip(1).step_by(2).filter_map(|n| n.parse::<i32>().ok());
                if let (Some(x1), Some(y1), Some(x2), Some(y2)) = (values.next(), values.next(), values.next(), values.next()) {
                    unsafe { GdipDrawLineI(self.0, pen, x + x1, y + y1, x + x2, y + y2); }
                }
            }
        });
    }
    // Two mirrored curves form each petal, in the same logical units as the pond.
    fn petal(&self, dx: i32, dy: i32, width: i32, rgb: u32) {
        let (x, y) = (226, 167);
        let (nx, ny) = (-dy * width / 32, dx * width / 32);
        let (cx, cy) = (x + dx / 2, y + dy / 2);
        unsafe {
            let mut path = null_mut();
            if GdipCreatePath(FillModeAlternate, &mut path) != 0 {
                return;
            }
            GdipAddPathBezierI(path, x, y, cx + nx, cy + ny, cx + nx, cy + ny, x + dx, y + dy);
            GdipAddPathBezierI(path, x + dx, y + dy, cx - nx, cy - ny, cx - nx, cy - ny, x, y);
            self.fill(rgb, |brush| { GdipFillPath(self.0, brush, path); });
            GdipDeletePath(path);
        }
    }
    fn pond(&self, dark: bool, active: bool) {
        let [sky, cloud, far, near, lake, ripple] = if dark {
            [0x203c52, 0x36556b, 0x29606b, 0x15746d, 0x245360, 0x7fbfba]
        } else {
            [0xdbf4f3, 0xfaffff, 0xa7e1ce, 0x60c2aa, 0xabe3da, 0xe2fff7]
        };
        self.pill([32, 76, 388, 119], 16, sky);
        self.oval(315, 89, 40, 40, if dark { 0xffefbe } else { 0xffd17d });
        if dark {
            self.oval(325, 85, 34, 34, sky);
        }
        for (x, y, w) in [(68, 111, 55), (121, 96, 33), (287, 122, 31), (347, 108, 44)] {
            self.pill([x, y, w, 6], 3, cloud);
            self.oval(x + w / 3, y - 5, 13, 10, cloud);
        }
        for (x, y, w, h, rgb) in [
            (33, 132, 116, 45, far),
            (100, 144, 108, 37, far),
            (265, 127, 130, 54, far),
            (322, 135, 98, 52, near),
            (32, 149, 141, 39, near),
        ] {
            self.oval(x, y, w, h, rgb);
        }
        self.pill([32, 163, 388, 32], 16, lake);
        self.fill(lake, |b| unsafe {
            GdipFillRectangleI(self.0, b, 32, 162, 388, 17);
        });
        for (x, y, w) in [
            (53, 176, 38),
            (112, 182, 45),
            (147, 170, 20),
            (247, 185, 44),
            (310, 173, 49),
            (373, 181, 24),
        ] {
            self.pill([x, y, w, 3], 1, ripple);
        }
        self.oval(174, 163, 104, 19, 0x369f80);
        self.oval(174, 159, 104, 18, 0x71d58b);
        self.oval(200, 163, 52, 7, 0x49b986);
        for side in [-1, 1] {
            self.petal(side * 23, -29, 11, 0xee86a5);
        }
        self.petal(0, -40, 12, 0xffbad0);
        for side in [-1, 1] {
            self.petal(side * 35, -14, 10, 0xffadc3);
            self.petal(side * 13, -23, 11, 0xffe6ec);
        }
        self.petal(0, -17, 15, 0xfff9ec);
        self.oval(220, 158, 12, 7, if active { 0xffad35 } else { 0xffd16b });
    }
}

unsafe fn buffer(hwnd: HWND, supplied: HDC, draw: impl FnOnce(HDC, RECT)) {
    unsafe {
        let mut ps = PAINTSTRUCT::default();
        let dc = if supplied.is_null() {
            BeginPaint(hwnd, &mut ps)
        } else {
            supplied
        };
        let mut r = RECT::default();
        GetClientRect(hwnd, &mut r);
        if !dc.is_null() && r.right > 0 && r.bottom > 0 {
            let mem = CreateCompatibleDC(dc);
            let bitmap = CreateCompatibleBitmap(dc, r.right, r.bottom);
            if !mem.is_null() && !bitmap.is_null() {
                let old = SelectObject(mem, bitmap);
                draw(mem, r);
                BitBlt(dc, 0, 0, r.right, r.bottom, mem, 0, 0, SRCCOPY);
                SelectObject(mem, old);
            } else {
                draw(dc, r);
            }
            if !bitmap.is_null() {
                DeleteObject(bitmap);
            }
            if !mem.is_null() {
                DeleteDC(mem);
            }
        }
        if supplied.is_null() {
            EndPaint(hwnd, &ps);
        }
    }
}
unsafe fn clear(dc: HDC, r: RECT, rgb: u32) {
    unsafe {
        SetDCBrushColor(dc, color(rgb));
        FillRect(dc, &r, GetStockObject(DC_BRUSH));
    }
}
pub(super) unsafe fn paint(hwnd: HWND, app: &App, dc: HDC) {
    unsafe {
        buffer(hwnd, dc, |dc, r| {
            let dark = app.dark.get();
            let p = Palette::get(dark);
            clear(dc, r, p.bg);
            let c = Canvas::new(dc, app.scale.get());
            if dark {
                c.pill([19, 13, 40, 40], 10, 0xf7fffc);
            }
            if app.routes_page.get() || app.doctor_page.get() {
                c.pill([20, 64, WIDTH - 40, HEIGHT - 169], 20, p.surface);
                if app.routes_page.get() {
                    c.fill(p.edge, |brush| {
                        GdipFillRectangleI(c.0, brush, 40, 473, WIDTH - 80, 1);
                    });
                }
            } else if app.settings.get() {
                c.pill([20, 64, WIDTH - 40, 190], 20, p.surface);
                c.pill([20, 264, WIDTH - 40, 279], 20, p.surface);
            } else {
                c.pill([20, 64, WIDTH - 40, HEIGHT - 169], 24, p.surface);
                // Fit the original illustration without stretching the flower.
                let mut saved = 0;
                GdipSaveGraphics(c.0, &mut saved);
                GdipTranslateWorldTransform(c.0, 28.8, -14.0, MatrixOrderPrepend);
                GdipScaleWorldTransform(c.0, 1.20, 1.20, MatrixOrderPrepend);
                c.pond(dark, app.last.get().is_some_and(presentation::verified));
                GdipRestoreGraphics(c.0, saved);
            }
            c.fill(p.edge, |brush| {
                GdipFillRectangleI(c.0, brush, 24, HEIGHT - 64, WIDTH - 48, 1);
            });
            drop(c);
            let unit = |n: i32| (n * app.scale.get() + 48) / 96;
            DrawIconEx(dc, unit(21), unit(15), app.icon, unit(36), unit(36), 0, null_mut(), DI_NORMAL);
        });
    }
}

pub(super) unsafe fn style_button(hwnd: HWND) {
    unsafe {
        SetWindowSubclass(hwnd, Some(button), 1, 0);
    }
}
unsafe extern "system" fn button(
    hwnd: HWND,
    msg: u32,
    wp: WPARAM,
    lp: LPARAM,
    id: usize,
    hot: usize,
) -> LRESULT {
    unsafe {
        if (msg == WM_MOUSEMOVE && hot == 0) || msg == WM_MOUSELEAVE {
            if msg == WM_MOUSEMOVE {
                let mut t = TRACKMOUSEEVENT {
                    cbSize: size_of::<TRACKMOUSEEVENT>() as _,
                    dwFlags: TME_LEAVE,
                    hwndTrack: hwnd,
                    dwHoverTime: 0,
                };
                TrackMouseEvent(&mut t);
            }
            SetWindowSubclass(hwnd, Some(button), id, usize::from(msg == WM_MOUSEMOVE));
            InvalidateRect(hwnd, null(), 0);
        }
        if msg == WM_ERASEBKGND {
            return 1;
        }
        if matches!(msg, WM_PAINT | WM_PRINTCLIENT) {
            let app = GetWindowLongPtrW(GetParent(hwnd), GWLP_USERDATA) as *const App;
            if !app.is_null() {
                buffer(
                    hwnd,
                    if msg == WM_PAINT { null_mut() } else { wp as _ },
                    |dc, r| draw_button(hwnd, &*app, dc, r, hot != 0),
                );
                return 0;
            }
        }
        let result = DefSubclassProc(hwnd, msg, wp, lp);
        if matches!(
            msg,
            WM_SETFOCUS
                | WM_KILLFOCUS
                | WM_ENABLE
                | BM_SETSTATE
                | BM_SETCHECK
                | WM_SETTEXT
                | WM_LBUTTONDOWN
                | WM_LBUTTONUP
        ) {
            InvalidateRect(hwnd, null(), 0);
        }
        result
    }
}
unsafe fn draw_button(hwnd: HWND, app: &App, dc: HDC, mut rect: RECT, hot: bool) {
    unsafe {
        let id = GetDlgCtrlID(hwnd) as usize;
        let p = Palette::get(app.dark.get());
        let enabled = IsWindowEnabled(hwnd) != 0;
        let down = SendMessageW(hwnd, BM_GETSTATE, 0, 0) & BST_PUSHED as isize != 0;
        let focused = GetFocus() == hwnd;
        let base = if card(id) { p.surface } else { p.bg };
        let (bg, ink) = if !enabled {
            (base, p.muted)
        } else if matches!(id, ROUTE_ACTIVE | ROUTE_EXCEPTIONS) {
            // Hover and keyboard focus must not imitate a selected tab.
            if route_tab_selected(id, app.exceptions_page.get()) {
                if app.dark.get() { (p.accent, p.bg) } else { (p.accent, p.surface) }
            } else {
                (if hot || down { p.edge } else { p.bg }, p.ink)
            }
        } else if id == TOGGLE
            || (id == RECOVER && app.last.get().is_some_and(presentation::recovery))
        {
            (
                if down {
                    0x00584d
                } else if hot {
                    0x006855
                } else {
                    0x087b65
                },
                0xffffff,
            )
        } else if id == LEARNING && SendMessageW(hwnd, BM_GETCHECK, 0, 0) == BST_CHECKED as isize {
            (p.tint, p.accent)
        } else if id == DELETE {
            (if hot { 0xfbdeda } else { 0xffefed }, 0x9e302b)
        } else if down || hot || matches!(id, IMPORT | SELECT | ROUTE_ADD | DOCTOR_CANCEL) {
            (p.tint, p.accent)
        } else if matches!(id, QUIT | CURRENT | HEALTH) {
            (base, p.muted)
        } else if card(id) {
            (p.bg, p.ink)
        } else {
            (p.surface, p.ink)
        };
        clear(dc, rect, base);
        let scale = app.scale.get();
        let w = (rect.right * 96 + scale / 2) / scale;
        let h = (rect.bottom * 96 + scale / 2) / scale;
        let mut label = [0u16; 128];
        let n = GetWindowTextW(hwnd, label.as_mut_ptr(), label.len() as _);
        let old = SelectObject(dc, SendMessageW(hwnd, WM_GETFONT, 0, 0) as _);
        let mut size = SIZE::default();
        GetTextExtentPoint32W(dc, label.as_ptr(), n, &mut size);
        {
            let c = Canvas::new(dc, scale);
            let radius = if id == TOGGLE { 15 } else { 10 };
            if focused {
                let outline = if matches!(id, ROUTE_ACTIVE | ROUTE_EXCEPTIONS) { p.muted } else { p.accent };
                c.pill([0, 0, w, h], radius + 2, outline);
                c.pill([2, 2, w - 4, h - 4], radius, base);
            }
            c.pill([3, 3, w - 6, h - 6], radius - 1, bg);
            let center = h / 2;
            if id == TOGGLE {
                let x = (w - size.cx * 96 / scale) / 2 - 13;
                c.line(ink, 1.8, |pen| {
                    GdipDrawArcI(c.0, pen, x - 7, center - 7, 14, 14, -53., 286.);
                    GdipDrawLineI(c.0, pen, x, center - 9, x, center - 1);
                });
                rect.left += 24 * scale / 96;
            } else if id == LEARNING {
                c.brain(10, center - 10, ink);
                rect.left += 20 * scale / 96;
            } else if matches!(id, CURRENT | SETTINGS) {
                let back = id == SETTINGS && app.settings.get();
                let x = if back { 17 } else { w - 18 };
                let dir = if back { -4 } else { 4 };
                c.line(ink, 1.6, |pen| {
                    GdipDrawLineI(c.0, pen, x, center - 4, x + dir, center);
                    GdipDrawLineI(c.0, pen, x, center + 4, x + dir, center);
                });
                if id == SETTINGS {
                    rect.left += if back { 12 } else { -12 } * scale / 96;
                }
            }
        }
        SetBkMode(dc, TRANSPARENT as i32);
        SetTextColor(dc, color(ink));
        DrawTextW(
            dc,
            label.as_ptr(),
            n,
            &mut rect,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE |
                if matches!(id, THEME | LANGUAGE) { 0 } else { DT_NOPREFIX },
        );
        SelectObject(dc, old);
    }
}
