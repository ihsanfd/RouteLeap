// SPDX-License-Identifier: AGPL-3.0-only
//! Native setup window. No operation starts until a button is chosen.
use crate::brand;
use std::{
    io,
    mem::zeroed,
    ptr::{null, null_mut},
};
use windows_sys::{
    Win32::{
        Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM},
        Graphics::Gdi::{
            CreateFontW, DC_BRUSH, DT_CENTER, DT_SINGLELINE, DT_VCENTER, DeleteObject,
            DrawFocusRect, DrawTextW, FillRect, GetStockObject, HDC, HFONT, SelectObject,
            SetBkColor, SetBkMode, SetDCBrushColor, SetTextColor, TRANSPARENT, UpdateWindow,
        },
        System::LibraryLoader::GetModuleHandleW,
        UI::{
            Controls::{BST_CHECKED, BST_UNCHECKED, DRAWITEMSTRUCT, ODS_DISABLED, ODS_FOCUS},
            HiDpi::{
                DPI_AWARENESS_CONTEXT_SYSTEM_AWARE, GetDpiForSystem, SetProcessDpiAwarenessContext,
            },
            Input::KeyboardAndMouse::{EnableWindow, GetFocus, SetFocus, VK_ESCAPE, VK_RETURN},
            WindowsAndMessaging::*,
        },
    },
    core::w,
};

const CLASS: *const u16 = w!("RouteLeapSetupWindow");
const INSTALL: usize = 101;
const REMOVE: usize = 102;
const DESKTOP: usize = 103;
const STARTUP: usize = 104;
const CANCEL: usize = IDCANCEL as usize;
const TITLE: usize = 106;
const HEADING: usize = 107;
const DETAILS: usize = 108;
const INSTALL_DONE: u32 = WM_APP + 1;

pub(super) enum Choice {
    Cancel,
    Remove { erase: bool },
    Install { desktop: bool, startup: bool },
}

pub(super) fn finished() -> io::Result<bool> {
    use windows_sys::Win32::UI::Controls::{
        TASKDIALOG_BUTTON, TASKDIALOGCONFIG, TDCBF_CLOSE_BUTTON, TaskDialogIndirect,
    };
    let launch = TASKDIALOG_BUTTON { nButtonID: 101, pszButtonText: w!("RouteLeap’i başlat") };
    let dialog = TASKDIALOGCONFIG {
        cbSize: size_of::<TASKDIALOGCONFIG>() as u32,
        pszWindowTitle: w!("RouteLeap"),
        pszMainInstruction: w!("Bitti"),
        pszContent: w!("RouteLeap kullanıma hazır."),
        dwCommonButtons: TDCBF_CLOSE_BUTTON,
        cButtons: 1,
        pButtons: &launch,
        ..Default::default()
    };
    let mut choice = 0;
    crate::paths::hr(unsafe { TaskDialogIndirect(&dialog, &mut choice, null_mut(), null_mut()) })?;
    Ok(choice == 101)
}

/// None cancels the entire operation. The verification checkbox starts unchecked.
fn confirm_removal(parent: HWND) -> io::Result<Option<bool>> {
    use windows_sys::Win32::UI::Controls::{
        TASKDIALOG_BUTTON, TASKDIALOGCONFIG, TDCBF_CANCEL_BUTTON, TaskDialogIndirect,
    };
    let remove = TASKDIALOG_BUTTON { nButtonID: 101, pszButtonText: w!("Kaldır") };
    let dialog = TASKDIALOGCONFIG {
        cbSize: size_of::<TASKDIALOGCONFIG>() as u32,
        pszWindowTitle: w!("RouteLeap"),
        hwndParent: parent,
        pszMainInstruction: w!("RouteLeap kaldırılsın mı?"),
        pszContent: w!("RouteLeap açıksa otomatik kapatılır. Bağlantı kesilir; hizmet, kısayollar ve Windows başlangıç kaydı kaldırılır.\n\nProfillerin ve ayarların korunur. Aşağıdaki kutuyu işaretlersen bu hesaptaki profiller, kurallar, eski deneme verileri ve kurulum yedekleri kalıcı olarak silinir. Özgün dosyaların ve sağlayıcı hesabın etkilenmez."),
        pszVerificationText: w!("Profillerimi, ayarlarımı ve yedekleri de sil"),
        dwCommonButtons: TDCBF_CANCEL_BUTTON,
        nDefaultButton: IDCANCEL,
        cButtons: 1,
        pButtons: &remove,
        ..Default::default()
    };
    let mut choice = IDCANCEL;
    let mut checked = 0;
    crate::paths::hr(unsafe {
        TaskDialogIndirect(&dialog, &mut choice, null_mut(), &mut checked)
    })?;
    Ok((choice == 101).then_some(checked != 0))
}

struct State {
    choice: Choice,
    icon: HICON,
    dpi: i32,
    working: bool,
    installation: Option<std::sync::mpsc::Receiver<io::Result<()>>>,
    result: Option<io::Result<()>>,
}

unsafe extern "system" fn window_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    unsafe {
        let state = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut State;
        match msg {
            WM_ERASEBKGND => {
                let dc = wp as HDC;
                let brush = GetStockObject(DC_BRUSH);
                SetDCBrushColor(dc, 0xFAF7F5);
                let mut rect = RECT::default();
                GetClientRect(hwnd, &mut rect);
                FillRect(dc, &rect, brush);
                if !state.is_null() {
                    let dpi = (*state).dpi;
                    let size = 32 * dpi / 96;
                    DrawIconEx(dc, 40 * dpi / 96, 29 * dpi / 96, (*state).icon,
                               size, size, 0, null_mut(), DI_NORMAL);
                }
                return 1;
            }
            WM_CTLCOLORSTATIC | WM_CTLCOLORBTN => {
                let dc = wp as HDC;
                SetBkColor(dc, 0xFAF7F5);
                SetTextColor(dc, 0x352A16);
                SetDCBrushColor(dc, 0xFAF7F5);
                return GetStockObject(DC_BRUSH) as isize;
            }
            WM_DRAWITEM => {
                let item = &*(lp as *const DRAWITEMSTRUCT);
                if item.CtlID as usize == INSTALL {
                    let brush = GetStockObject(DC_BRUSH);
                    SetDCBrushColor(
                        item.hDC,
                        if item.itemState & ODS_DISABLED != 0 {
                            0x999999
                        } else {
                            0x687F08
                        },
                    );
                    FillRect(item.hDC, &item.rcItem, brush);
                    SetBkMode(item.hDC, TRANSPARENT as i32);
                    SetTextColor(item.hDC, 0xFFFFFF);
                    let mut rect = item.rcItem;
                    let mut label = [0u16; 64];
                    let len = GetWindowTextW(item.hwndItem, label.as_mut_ptr(), label.len() as i32);
                    let font = SendMessageW(item.hwndItem, WM_GETFONT, 0, 0) as HFONT;
                    let old = SelectObject(item.hDC, font);
                    DrawTextW(
                        item.hDC,
                        label.as_ptr(),
                        len,
                        &mut rect,
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                    );
                    SelectObject(item.hDC, old);
                    if item.itemState & ODS_FOCUS != 0 {
                        rect.left += 4;
                        rect.top += 4;
                        rect.right -= 4;
                        rect.bottom -= 4;
                        DrawFocusRect(item.hDC, &rect);
                    }
                    return 1;
                }
            }
            WM_COMMAND if !state.is_null() && !(*state).working => match wp & 0xffff {
                action @ (INSTALL | REMOVE) => {
                    (*state).working = true;
                    let remove = if action == REMOVE {
                        match confirm_removal(hwnd) {
                            Ok(Some(erase)) => {
                                (*state).choice = Choice::Remove { erase };
                                Some(erase)
                            }
                            Ok(None) => {
                                (*state).working = false;
                                return 0;
                            }
                            Err(error) => {
                                (*state).result = Some(Err(error));
                                DestroyWindow(hwnd);
                                return 0;
                            }
                        }
                    } else {
                        (*state).choice = Choice::Install {
                            desktop: SendMessageW(GetDlgItem(hwnd, DESKTOP as i32), BM_GETCHECK, 0, 0)
                                == BST_CHECKED as isize,
                            startup: SendMessageW(GetDlgItem(hwnd, STARTUP as i32), BM_GETCHECK, 0, 0)
                                == BST_CHECKED as isize,
                        };
                        None
                    };
                    let (sender, receiver) = std::sync::mpsc::channel();
                    (*state).installation = Some(receiver);
                    for id in [INSTALL, REMOVE, DESKTOP, STARTUP, CANCEL] {
                        let child = GetDlgItem(hwnd, id as i32);
                        if !child.is_null() {
                            EnableWindow(child, 0);
                        }
                    }
                    for id in [DESKTOP, STARTUP, 0] {
                        ShowWindow(GetDlgItem(hwnd, id as i32), SW_HIDE);
                    }
                    let (heading, details) = if remove.is_some() {
                        (w!("RouteLeap kaldırılıyor"), w!("RouteLeap kapatılıyor, geçici ağ kuralları temizleniyor.\r\nArdından hizmet ve uygulama dosyaları kaldırılacak."))
                    } else {
                        (w!("Kurulum sürüyor"), w!("RouteLeap hazırlanıyor. Lütfen bekleyin."))
                    };
                    SetWindowTextW(GetDlgItem(hwnd, HEADING as i32), heading);
                    SetWindowTextW(GetDlgItem(hwnd, DETAILS as i32), details);
                    UpdateWindow(hwnd);
                    let window = hwnd as isize;
                    if let Err(error) = std::thread::Builder::new().spawn(move || {
                        let result = match remove {
                            Some(erase) => super::files::remove(erase),
                            None => super::files::install(),
                        };
                        let _ = sender.send(result);
                        PostMessageW(window as HWND, INSTALL_DONE, 0, 0);
                    }) {
                        (*state).result = Some(Err(error));
                        DestroyWindow(hwnd);
                    }
                    return 0;
                }
                CANCEL => {
                    DestroyWindow(hwnd);
                    return 0;
                }
                _ => {}
            },
            INSTALL_DONE if !state.is_null() => {
                (*state).result = Some(match (*state).installation.take() {
                    Some(receiver) => receiver.recv().unwrap_or_else(|_| Err(io::Error::other("Kurulum işlemi sonlandırıldı"))),
                    None => Err(io::Error::other("Kurulum sonucu bulunamadı")),
                });
                (*state).working = false;
                DestroyWindow(hwnd);
                return 0;
            }
            WM_CLOSE => {
                if state.is_null() || !(*state).working {
                    DestroyWindow(hwnd);
                }
                return 0;
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                return 0;
            }
            _ => {}
        }
        DefWindowProcW(hwnd, msg, wp, lp)
    }
}


pub(super) fn show(installed: bool, desktop: bool, startup: bool) -> io::Result<Choice> {
    unsafe {
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_SYSTEM_AWARE);
        let mut dpi = GetDpiForSystem().max(96) as i32;
        let instance = GetModuleHandleW(null());
        let icon = brand::make_icon();
        if icon.is_null() {
            return Err(io::Error::last_os_error());
        }
        let class = WNDCLASSW {
            lpfnWndProc: Some(window_proc),
            hInstance: instance,
            hIcon: icon,
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            lpszClassName: CLASS,
            ..zeroed()
        };
        if RegisterClassW(&class) == 0 {
            let error = io::Error::last_os_error();
            DestroyIcon(icon);
            return Err(error);
        }
        let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
        let mut work = RECT::default();
        if SystemParametersInfoW(SPI_GETWORKAREA, 0, (&mut work as *mut RECT).cast(), 0) != 0 {
            let mut borders = RECT::default();
            AdjustWindowRectEx(&mut borders, style, 0, 0);
            let width = work.right - work.left - (borders.right - borders.left);
            let height = work.bottom - work.top - (borders.bottom - borders.top);
            dpi = dpi.min(width * 96 / 580).min(height * 96 / 410).max(72);
        }
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: 580 * dpi / 96,
            bottom: 410 * dpi / 96,
        };
        AdjustWindowRectEx(&mut rect, style, 0, 0);
        let hwnd = CreateWindowExW(
            0,
            CLASS,
            w!("RouteLeap Kurulumu"),
            style,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            rect.right - rect.left,
            rect.bottom - rect.top,
            null_mut(),
            null_mut(),
            instance,
            null(),
        );
        if hwnd.is_null() {
            let error = io::Error::last_os_error();
            UnregisterClassW(CLASS, instance);
            DestroyIcon(icon);
            return Err(error);
        }
        let fonts = [(15, 400), (25, 650), (21, 700)].map(|(size, weight)| {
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
        let mut state = State {
            choice: Choice::Cancel,
            icon,
            dpi,
            working: false,
            installation: None,
            result: None,
        };
        let result = (|| -> io::Result<()> {
            if fonts.iter().any(|font| font.is_null()) {
                return Err(io::Error::last_os_error());
            }
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, &mut state as *mut State as isize);
            let control = |class, label, style: u32, id: usize, (x, y, w, h): (i32, i32, i32, i32), font: HFONT| {
                let child = CreateWindowExW(
                    0, class, label, WS_CHILD | WS_VISIBLE | style,
                    x * dpi / 96, y * dpi / 96, w * dpi / 96, h * dpi / 96,
                    hwnd, id as _, GetModuleHandleW(null()), null(),
                );
                if child.is_null() {
                    return Err(io::Error::last_os_error());
                }
                SendMessageW(child, WM_SETFONT, font as usize, 1);
                Ok(child)
            };
            control(
                w!("STATIC"),
                w!("RouteLeap"),
                0,
                TITLE,
                (83, 26, 350, 38),
                fonts[1],
            )?;
            control(
                w!("STATIC"),
                if installed {
                    w!("Güncelle veya onar")
                } else {
                    w!("RouteLeap’i kur")
                },
                0,
                HEADING,
                (40, 87, 500, 39),
                fonts[1],
            )?;
            control(
                w!("STATIC"),
                if installed {
                    w!(
                        "Kurulum konumu: Program Files\\RouteLeap\r\nRouteLeap açıksa işlemden önce otomatik kapatılır."
                    )
                } else {
                    w!(
                        "Kurulum konumu: Program Files\\RouteLeap\r\nKurulum bu bilgisayardaki tüm kullanıcılar içindir."
                    )
                },
                0,
                DETAILS,
                (40, 134, 500, 48),
                fonts[0],
            )?;
            let desk = control(
                w!("BUTTON"),
                w!("Masaüstü kısayolu oluştur"),
                BS_AUTOCHECKBOX as u32 | WS_TABSTOP,
                DESKTOP,
                (40, 206, 480, 28),
                fonts[0],
            )?;
            let start = control(
                w!("BUTTON"),
                w!("Windows ile başlat (önerilen)"),
                BS_AUTOCHECKBOX as u32 | WS_TABSTOP,
                STARTUP,
                (40, 241, 480, 28),
                fonts[0],
            )?;
            SendMessageW(
                desk,
                BM_SETCHECK,
                if desktop { BST_CHECKED } else { BST_UNCHECKED } as usize,
                0,
            );
            SendMessageW(
                start,
                BM_SETCHECK,
                if startup { BST_CHECKED } else { BST_UNCHECKED } as usize,
                0,
            );
            control(
                w!("STATIC"),
                w!("Etkin profil varsa oturum açıldığında bağlantı başlatılır."),
                0,
                0,
                (63, 274, 480, 24),
                fonts[0],
            )?;
            control(
                w!("BUTTON"),
                if installed {
                    w!("Güncelle")
                } else {
                    w!("Kur")
                },
                BS_OWNERDRAW as u32 | WS_TABSTOP,
                INSTALL,
                (340, 340, 200, 44),
                fonts[0],
            )?;
            control(
                w!("BUTTON"),
                w!("İptal"),
                WS_TABSTOP,
                CANCEL,
                (236, 340, 92, 44),
                fonts[0],
            )?;
            if installed {
                control(
                    w!("BUTTON"),
                    w!("Kaldır…"),
                    WS_TABSTOP,
                    REMOVE,
                    (40, 340, 100, 44),
                    fonts[0],
                )?;
            }
            ShowWindow(hwnd, SW_SHOW);
            SetFocus(desk);
            UpdateWindow(hwnd);
            let mut msg: MSG = zeroed();
            loop {
                let status = GetMessageW(&mut msg, null_mut(), 0, 0);
                if status == -1 {
                    return Err(io::Error::last_os_error());
                }
                if status == 0 {
                    break;
                }
                if msg.message == WM_KEYDOWN && msg.wParam == VK_ESCAPE as usize {
                    if !state.working {
                        DestroyWindow(hwnd);
                    }
                } else if msg.message == WM_KEYDOWN && msg.wParam == VK_RETURN as usize {
                    if msg.lParam & (1 << 30) == 0 {
                        SendMessageW(GetFocus(), BM_CLICK, 0, 0);
                    }
                } else if IsDialogMessageW(hwnd, &msg) == 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
            Ok(())
        })();
        if IsWindow(hwnd) != 0 {
            DestroyWindow(hwnd);
        }
        for font in fonts {
            if !font.is_null() {
                DeleteObject(font);
            }
        }
        UnregisterClassW(CLASS, instance);
        DestroyIcon(icon);
        result?;
        if let Some(installation) = state.result {
            installation?;
        }
        Ok(state.choice)
    }
}
