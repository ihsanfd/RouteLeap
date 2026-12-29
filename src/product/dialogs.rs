// SPDX-License-Identifier: AGPL-3.0-only
//! Native modal dialogs: Tab, mnemonics, Escape and a non-destructive default.
use super::*;

const SAVE: i32 = 160;
const CONNECT: i32 = 161;
const DOWNLOAD: i32 = 162;
const NAME: i32 = 163;

pub(super) fn slot_label(n: u8, name: &str) -> String {
    let mut label = format!("{} {n}", tr("Yuva", "Slot"));
    if !name.is_empty() {
        label.push_str(" · ");
        label.push_str(name);
    }
    label
}

pub(super) struct Import {
    pub name: String,
    pub connect: bool,
}

pub(super) fn import_choice(
    requested_connect: bool,
    choose: impl FnOnce() -> (i32, String),
) -> Option<Import> {
    let (choice, name) = if requested_connect { (CONNECT, String::new()) } else { choose() };
    matches!(choice, SAVE | CONNECT).then_some(Import { name, connect: choice == CONNECT })
}

pub(super) unsafe fn profile(hwnd: HWND, n: u8, previous: Option<&profiles::Slot>) -> (i32, String) {
    let label = slot_label(n, previous.map_or("", |slot| slot.name.as_str()));
    let action = if previous.is_some() {
        tr("Kaydetmek bu profili değiştirir. Eski profil silinir.",
            "Saving will replace this profile. The old profile will be deleted.")
    } else {
        tr("Profil yalnızca bu Windows hesabında saklanır.",
            "The profile stays in this Windows account.")
    };
    let choice = tr("Kaydet: Bağlanmadan bu profili seç.", "Save: Select this profile without connecting.");
    unsafe { prompt(hwnd, format!("{label}\r\n{action}\r\n{choice}"), true) }
}

pub(super) unsafe fn update(hwnd: HWND, version: &str, beta: bool) -> bool {
    let channel = if beta { "Beta" } else { tr("Kararlı", "Stable") };
    let body = format!("{}: v{}\r\n{}: v{version} ({channel})\r\n\r\n{}",
        tr("Kurulu sürüm", "Installed version"), env!("CARGO_PKG_VERSION"),
        tr("Yeni sürüm", "New version"), tr(
            "İndir ve kur seçilene kadar kurucu indirilmez. İmza ve dosya özeti doğrulandıktan sonra Windows yönetici onayı ister. Güncelleme sırasında bağlantı kesilebilir.",
            "Setup is downloaded only if you choose Download and install. After the signature and file hash are verified, Windows will ask for administrator approval. The connection may be interrupted during the update.",
        ));
    unsafe { prompt(hwnd, body, false).0 == DOWNLOAD }
}

// Standard DLGTEMPLATE with no menu, default dialog class, empty caption and
// DS_SETFONT. Windows maps the coordinates using this dialog's actual font.
#[repr(C, align(4))]
struct Template {
    style: u32,
    extended: u32,
    count: u16,
    bounds: [i16; 4],
    menu_class_title: [u16; 3],
    points: u16,
    font: [u16; 9],
}

struct Prompt {
    body: String,
    profile: bool,
    name: String,
}

fn template() -> Template {
    Template {
        style: WS_POPUP | WS_CAPTION | WS_SYSMENU | (DS_MODALFRAME | DS_CENTER | DS_SETFONT) as u32,
        extended: 0,
        count: 0,
        bounds: [0, 0, 264, 130],
        menu_class_title: [0; 3],
        points: 9,
        font: (*b"Segoe UI\0").map(u16::from),
    }
}

unsafe fn prompt(hwnd: HWND, body: String, profile: bool) -> (i32, String) {
    let template = template();
    let mut state = Prompt { body, profile, name: String::new() };
    let result = unsafe {
        DialogBoxIndirectParamW(GetModuleHandleW(null()), (&raw const template).cast(), hwnd,
            Some(dialog), (&raw mut state) as LPARAM)
    };
    if result == -1 {
        unsafe { message(hwnd, tr("Pencere açılamadı. İşlem iptal edildi.",
            "Could not open the dialog. The action was cancelled."), MB_OK | MB_ICONWARNING); }
    }
    (result as i32, state.name)
}

unsafe fn populate(hwnd: HWND, state: &Prompt) -> bool {
    unsafe {
        text(hwnd, "RouteLeap");
        let font = SendMessageW(hwnd, WM_GETFONT, 0, 0);
        let add = |id: i32, class, label: &str, style, [x, y, width, height]: [i32; 4]| {
            let mut rect = RECT { left: x, top: y, right: x + width, bottom: y + height };
            if MapDialogRect(hwnd, &mut rect) == 0 { return false; }
            let child = CreateWindowExW(0, class, wide(label).as_ptr(), WS_CHILD | WS_VISIBLE | style,
                rect.left, rect.top, rect.right - rect.left, rect.bottom - rect.top,
                hwnd, id as _, GetModuleHandleW(null()), null());
            if child.is_null() { return false; }
            SendMessageW(child, WM_SETFONT, font as usize, 1);
            true
        };
        if !add(0, w!("STATIC"), &state.body, 0, [10, 8, 244, if state.profile { 52 } else { 88 }]) {
            return false;
        }
        if state.profile {
            if !add(0, w!("STATIC"), tr("Yerel &ad (isteğe bağlı)", "Local &name (optional)"), 0, [10, 62, 244, 12])
                || !add(NAME, w!("EDIT"), "", WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL as u32, [10, 75, 244, 16])
                || !add(SAVE, w!("BUTTON"), tr("&Kaydet", "&Save"), WS_TABSTOP, [10, 101, 61, 19])
                || !add(CONNECT, w!("BUTTON"), tr("Kaydet ve &bağlan", "Save and connec&t"), WS_TABSTOP, [76, 101, 106, 19])
            { return false; }
            SendDlgItemMessageW(hwnd, NAME, EM_LIMITTEXT, profiles::NAME_LIMIT, 0);
        } else if !add(DOWNLOAD, w!("BUTTON"), tr("&İndir ve kur", "&Download and install"), WS_TABSTOP, [58, 101, 124, 19]) {
            return false;
        }
        add(IDCANCEL, w!("BUTTON"), tr("İ&ptal", "&Cancel"), WS_TABSTOP | BS_DEFPUSHBUTTON as u32, [187, 101, 67, 19])
    }
}

unsafe extern "system" fn dialog(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> isize {
    unsafe {
        match msg {
            WM_INITDIALOG => {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, lp);
                if populate(hwnd, &*(lp as *const Prompt)) {
                    SetFocus(GetDlgItem(hwnd, IDCANCEL));
                } else {
                    EndDialog(hwnd, -1);
                }
                0
            }
            WM_COMMAND => {
                let id = (wp & 0xffff) as i32;
                let state = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut Prompt;
                if state.is_null() { return 0; }
                match id {
                    SAVE | CONNECT if (*state).profile => {
                        let mut buf = [0u16; profiles::NAME_LIMIT + 1];
                        let len = GetDlgItemTextW(hwnd, NAME, buf.as_mut_ptr(), buf.len() as i32);
                        let name = String::from_utf16_lossy(&buf[..len as usize]);
                        let name = name.trim();
                        if !profiles::valid_name(name) {
                            message(hwnd, tr("Ad için harf, rakam, boşluk, kesme işareti, - veya _ kullan.",
                                "Use letters, digits, spaces, apostrophes, - or _ for the name."), MB_OK | MB_ICONWARNING);
                            SetFocus(GetDlgItem(hwnd, NAME));
                            return 1;
                        }
                        (*state).name = name.to_owned();
                    }
                    DOWNLOAD if !(*state).profile => {}
                    IDCANCEL => {}
                    _ => return 0,
                }
                EndDialog(hwnd, id as isize);
                1
            }
            _ => 0,
        }
    }
}
