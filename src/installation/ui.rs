// SPDX-License-Identifier: AGPL-3.0-only
//! Native setup window. No operation starts until a button is chosen.
use super::{Action, Report, Request, Shortcut, View, cache, files};
use crate::{brand, paths::wide};
use std::ffi::OsStr;
use std::{
    io,
    mem::zeroed,
    ptr::{null, null_mut},
};
use windows_sys::{
    Win32::{
        Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM},
        Graphics::Gdi::{
            COLOR_BTNFACE, CreateFontW, DC_BRUSH, DT_CENTER, DT_SINGLELINE, DT_VCENTER, DeleteObject,
            DrawFocusRect, DrawTextW, FillRect, GetStockObject, HDC, HFONT, SelectObject,
            SetBkColor, SetBkMode, SetDCBrushColor, SetTextColor, TRANSPARENT, UpdateWindow,
            GetMonitorInfoW, MonitorFromWindow, MONITORINFO, MONITOR_DEFAULTTONEAREST, InvalidateRect,
        },
        System::LibraryLoader::GetModuleHandleW,
        UI::{
            Controls::{BST_CHECKED, BST_UNCHECKED, DRAWITEMSTRUCT, EM_SETSEL, ODS_DISABLED, ODS_FOCUS},
            HiDpi::{
                DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, GetDpiForSystem, GetDpiForWindow,
                AdjustWindowRectExForDpi, SetProcessDpiAwarenessContext,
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
const RESTORE: usize = 109;
const HINT: usize = 110;
const INSTALL_DONE: u32 = WM_APP + 1;
const WIDTH: i32 = 620;
const HEIGHT: i32 = 432;

fn text(s: &str) -> Vec<u16> { wide(OsStr::new(s)) }


fn turkish() -> bool {
    super::turkish()
}

fn tr<'a>(tr: &'a str, en: &'a str) -> &'a str {
    if turkish() { tr } else { en }
}

fn action_label(action: Action) -> &'static str {
    match action {
        Action::Install => tr("Kur", "Install"),
        Action::Repair => tr("Onar", "Repair"),
        Action::Update => tr("Güncelle", "Update"),
        Action::Recover => tr("İşlemi kurtar", "Recover transaction"),
        Action::Remove => tr("Kaldır", "Uninstall"),
        Action::Restore => tr("İnternetimi geri getir", "Restore my internet"),
    }
}

fn status(state: files::State) -> &'static str {
    use files::State::*;
    match state {
        Absent => tr("Uygulama kurulu değil.", "The application is not installed."),
        Trusted => tr("Kurulum doğrulandı.", "Installation verified."),
        Partial => tr("Dosyalar eksik. Onarım bu paketi yükler.", "Files missing. Repair installs this package."),
        ServiceMissing => tr("Hizmet eksik. Onarım bu paketi yükler.", "Service missing. Repair installs this package."),
        Interrupted => tr("Yarım işlem var. Önce kurtarın.", "Interrupted operation. Recover it first."),
        ServiceConflict => tr("Hizmet yolu veya sahibi farklı. Hizmete dokunulmadı.", "Service path or owner mismatch. Service left untouched."),
        Modified => tr("Yönetilen dosya değişmiş. Özgün paketi doğrulayın.", "Managed file modified. Check the original package."),
        Untrusted => tr("Envanter veya izinler doğrulanamadı. Dosyalar korundu.", "Inventory or permissions unverified. Files preserved."),
    }
}

fn details(view: View) -> String {
    let p = view.probe;
    if p.state == files::State::Untrusted {
        return tr("Kurulum doğrulanamadı. Dosyalara dokunulmaz.\r\nAğ kurtarma yalnız RouteLeap’in geçici kurallarını denetler.\r\nOnarım için doğrulanmış çevrimdışı kurucuyu kullanın.",
            "Installation unverified. Files will be preserved.\r\nRecovery checks only RouteLeap temporary rules.\r\nFor repair, use the verified offline installer.").into();
    }
    let present = |yes| if yes { tr("var", "present") } else { tr("yok", "absent") };
    let service = if p.state == files::State::ServiceConflict {
        tr("çakışma", "conflict")
    } else { present(p.service) };
    let data = view.data.map(present).unwrap_or(tr("bilinmiyor", "unknown"));
    let shortcut = match p.shortcut {
        Shortcut::Missing => tr("yok", "missing"),
        Shortcut::Owned => tr("doğrulandı", "verified"),
        Shortcut::Changed => tr("değişmiş, korunur", "changed, kept"),
    };
    let installed = p.version.unwrap_or("—");
    let package = env!("CARGO_PKG_VERSION");
    let summary = match p.state {
        files::State::Trusted if !p.current && p.version == Some(package) =>
            tr("Aynı sürümün farklı paketi kurulu.", "A different build of this version is installed."),
        files::State::Absent if p.shortcut == Shortcut::Changed =>
            tr("Başlat kısayolu başka bir öğeye ait. Kurulum durduruldu.", "Start shortcut belongs to another item. Installation blocked."),
        state => status(state),
    };
    let count = if p.version.is_some() { format!("{}/{}", p.present, p.expected) } else { "—".into() };
    if turkish() {
        format!("{summary}\r\nKurulu: {installed} • Paket: {package} • Dosya: {count} • Hizmet: {service}\r\nBaşlat: {shortcut} • Hesap verisi: {data} • Yedek: {}\r\nProgram Files\\RouteLeap • Açık panel kapatılır.", p.backups)
    } else {
        format!("{summary}\r\nInstalled: {installed} • Package: {package} • Files: {count} • Service: {service}\r\nStart: {shortcut} • Account data: {data} • Backups: {}\r\nProgram Files\\RouteLeap • Setup closes the panel.", p.backups)
    }
}

pub(super) fn cleanup(report: &Report) -> &'static str {
    match report.cleanup {
        cache::Cleanup::Done => "",
        cache::Cleanup::Reboot => tr("\nEski bakım aracı yeniden başlatmada silinecek.",
            "\nThe previous maintenance image will be deleted at restart."),
        cache::Cleanup::Retained | cache::Cleanup::Pending(_) => tr("\nBir bakım dosyasının silindiği doğrulanamadı. Tanınmayan dosyaları elle silmeyin.",
            "\nRemoval of one maintenance file was not confirmed. Do not manually delete unrecognized files."),
    }
}

pub(super) fn finished(launch: bool, report: &Report) -> io::Result<bool> {
    use windows_sys::Win32::UI::Controls::{
        TASKDIALOG_BUTTON, TASKDIALOGCONFIG, TDCBF_CLOSE_BUTTON, TaskDialogIndirect,
    };
    let button = text(tr("RouteLeap’i başlat", "Launch RouteLeap"));
    let heading = text(tr("İşlem tamamlandı", "Setup complete"));
    let mut body = if files::inactive_repair() {
        tr("Dosyalar onarıldı. Hizmet durdurulmuş durumda bırakıldı; panel açılmadı.",
            "Files repaired. The service was left stopped and the panel was not launched.")
    } else { tr("RouteLeap kullanıma hazır.", "RouteLeap is ready.") }.to_owned();
    body.push_str(cleanup(report));
    let body = text(&body);
    let button = TASKDIALOG_BUTTON { nButtonID: 101, pszButtonText: button.as_ptr() };
    let dialog = TASKDIALOGCONFIG {
        cbSize: size_of::<TASKDIALOGCONFIG>() as u32,
        pszWindowTitle: w!("RouteLeap"),
        pszMainInstruction: heading.as_ptr(),
        pszContent: body.as_ptr(),
        dwCommonButtons: TDCBF_CLOSE_BUTTON,
        cButtons: u32::from(launch),
        pButtons: if launch { &button } else { null() },
        ..Default::default()
    };
    let mut choice = 0;
    crate::paths::hr(unsafe { TaskDialogIndirect(&dialog, &mut choice, null_mut(), null_mut()) })?;
    Ok(launch && choice == 101)
}

// Cancel stays the default. Only the explicit full-removal command erases data.
fn confirmed(remove: bool, choice: i32) -> Option<bool> {
    match choice {
        101 => Some(false),
        102 if remove => Some(true),
        _ => None,
    }
}

fn confirm(parent: HWND, action: Action) -> io::Result<Option<bool>> {
    let managed = action == Action::Remove && routeleap::tunnel::profiles::PanelPreferences::load().discord_startup;
    confirmation(parent, action, managed, None, 0)
}

fn confirmation(parent: HWND, action: Action, managed_discord: bool,
    callback: windows_sys::Win32::UI::Controls::PFTASKDIALOGCALLBACK, data: isize,
) -> io::Result<Option<bool>> {
    use windows_sys::Win32::UI::Controls::{
        TASKDIALOG_BUTTON, TASKDIALOGCONFIG, TDCBF_CANCEL_BUTTON, TaskDialogIndirect,
    };
    let remove = action == Action::Remove;
    let button = text(if remove {
        tr("Profilleri ve ayarları koruyarak kaldır", "Uninstall and keep profiles and settings")
    } else { action_label(action) });
    let erase = text(tr("Tamamen kaldır", "Remove completely"));
    let heading = text(if remove {
        tr("RouteLeap kaldırılsın mı?", "Uninstall RouteLeap?")
    } else { tr("Bağlantı ve yeniden denemeler durdurulsun mu?", "Stop the connection and retries?") });
    let body = text(if remove {
        tr("Panel kapatılır. Uygulama, hizmet, geçici kurallar, doğrulanan kısayollar ve bu hesabın başlangıç kaydı kaldırılır.\n\nTamamen kaldır seçeneği bu hesabın kayıtlı profillerini, ayarlarını, yollarını ve doğrulanan kurulum yedeklerini de kalıcı olarak siler. Özgün dosyalarınıza, diğer hesaplara ve yabancı öğelere dokunulmaz.",
            "Setup closes the panel and removes the app, service, temporary rules, verified shortcuts and this account’s sign-in entry.\n\nRemove completely also permanently deletes this account’s saved profiles, settings, routes and verified installation backups. Original imports, other accounts and unrelated items are not changed.")
    } else {
        tr(
            "Yalnız doğrulanan panel kapatılır. Durdur kararı kaydedilir ve yalnız RouteLeap’in geçici kuralları temizlenir. Yönetici izni gerekir. Ağ sıfırlanmaz. İnternet erişimi sınanmaz.",
            "Close only a verified panel, save Stop and clear only RouteLeap temporary rules. Administrator permission is required. No network reset or internet access test.",
        )
    });
    let discord = managed_discord.then(|| text(tr(
        "Discord’un kendi açılışını geri almak için Discord → Kullanıcı Ayarları → Windows Ayarları → Discord’u Aç seçeneğini aç.",
        "To restore independent startup, enable Open Discord in Discord → User Settings → Windows Settings.")));
    let buttons = [
        TASKDIALOG_BUTTON { nButtonID: 101, pszButtonText: button.as_ptr() },
        TASKDIALOG_BUTTON { nButtonID: 102, pszButtonText: erase.as_ptr() },
    ];
    let dialog = TASKDIALOGCONFIG {
        cbSize: size_of::<TASKDIALOGCONFIG>() as u32,
        pszWindowTitle: w!("RouteLeap"),
        hwndParent: parent,
        pszMainInstruction: heading.as_ptr(),
        pszContent: body.as_ptr(),
        pszFooter: discord.as_ref().map_or(null(), |v| v.as_ptr()),
        dwFlags: if remove { windows_sys::Win32::UI::Controls::TDF_USE_COMMAND_LINKS } else { 0 },
        dwCommonButtons: TDCBF_CANCEL_BUTTON,
        nDefaultButton: IDCANCEL,
        cButtons: if remove { 2 } else { 1 },
        pButtons: buttons.as_ptr(),
        pfCallback: callback,
        lpCallbackData: data,
        ..Default::default()
    };
    let mut choice = IDCANCEL;
    crate::paths::hr(unsafe { TaskDialogIndirect(&dialog, &mut choice, null_mut(), null_mut()) })?;
    Ok(confirmed(remove, choice))
}

fn counts(report: &Report) -> String {
    let c = report.counts;
    let mut lines = format!("{}: {}   •   {}: {}",
        tr("Kaldırılan dosya", "Files removed"), c.files, tr("Hizmet", "Services removed"), c.services);
    for (label, removed, kept) in [
        (tr("Kısayol", "Shortcuts"), c.shortcuts, c.retained_shortcuts),
        (tr("Yedek", "Backups"), c.backups, c.retained_backups),
        (tr("Profil deposu", "Profile stores"), c.profiles, c.retained_profiles),
        (tr("Diğer yerel öğeler", "Other local items"), c.data, c.retained_data),
    ] {
        use std::fmt::Write;
        write!(lines, "\n{label}: {removed} {}", tr("silindi", "removed")).unwrap();
        if report.data_done {
            write!(lines, ", {kept} {}", tr("korundu", "kept")).unwrap();
        }
    }
    if c.desktop_unverified {
        lines.push_str(tr("\nMasaüstü kısayolu doğrulanamadı. Doğrulanmayan öğeler korundu.",
            "\nDesktop shortcut could not be verified. Unverified items were kept."));
    }
    if report.data_done {
        lines.push_str(&format!("\n{}: {}", tr("Bunların içinde tanınmayan öğeler", "Unrecognized items among those kept"), c.foreign));
    } else {
        lines.push_str(tr("\nKalan tüm öğeler sayılmadı.", "\nRemaining items were not fully counted."));
    }
    lines
}

pub(super) fn removed(report: &Report) -> String {
    let heading = if report.fully_removed() {
        tr("Kaldırma doğrulandı.", "Removal verified.")
    } else {
        tr("Uygulama kaldırıldı. Korunan veya doğrulanamayan öğeler var.",
            "Application removed. Some items were kept or could not be verified.")
    };
    let mut result = format!("{heading}\n\n{}", counts(report));
    if report.machine_done && report.registration_clear && report.data_done {
        result.push_str(tr("\nHizmet, program dosyaları ve Windows kayıtları kaldırıldı.",
            "\nService, program files and Windows registrations are clear."));
    }
    match report.counts.network {
        files::Network::Clear => result.push_str(tr("\nGeçici DNS kuralları, paket işçisi ve RouteLeap sürücüsü temiz.",
            "\nNo temporary DNS rules, packet worker or driver from this installation remain.")),
        files::Network::DriverUnknown => result.push_str(tr("\nDNS kuralları ve işçi temiz. Sürücü durumu doğrulanamadı. Ortak sürücülere dokunulmadı.",
            "\nDNS rules and worker are clear. Driver state not verified. Shared drivers were not changed.")),
        _ => result.push_str(tr("\nAğ temizliği doğrulanamadı.", "\nNetwork cleanup not verified.")),
    }
    if !report.updates_clear {
        result.push_str(tr("\nDoğrulanamayan güncelleme öğeleri korundu.", "\nUnverified update items were kept."));
    }
    if !report.user_clear {
        result.push_str(tr("\nBu hesabın yerel klasörü veya kısayol kaydı korundu.",
            "\nThis account’s local folder or shortcut receipt was kept."));
    }
    result.push_str(cleanup(report));
    result
}

pub(super) fn cancelled(e: &io::Error) -> bool {
    e.raw_os_error() == Some(1223) || e.kind() == io::ErrorKind::Interrupted
}

pub(super) fn reason(e: &io::Error) -> &'static str {
    use io::ErrorKind::*;
    if let Some(issue) = files::RecoveryIssue::from_error(e) {
        return match issue {
            files::RecoveryIssue::OfflineSetup => tr(
                "0.4.2 bakım dosyası eksik. Özgün RouteLeap-0.4.2-Setup.exe dosyasını doğrulanmış güncel kurucunun yanına koyun. Eski dosyayı çalıştırmayın. Güncel kurucuyu açıp İşlemi kurtar’ı seçin.",
                "The 0.4.2 maintenance image is missing. Place the original RouteLeap-0.4.2-Setup.exe beside the verified current installer. Do not run the old file. Open the current installer and select Recover transaction.",
            ),
            files::RecoveryIssue::MatchingSetup => tr(
                "Kurulum tamamlandı ancak Windows bakım kaydı veya dosyası eksik. İşlemi yapan doğrulanmış çevrimdışı kurucunun aynısını açıp İşlemi kurtar’ı seçin.",
                "Installation committed, but the Windows maintenance registration or image is missing. Open the exact verified offline installer used for this installation and select Recover transaction.",
            ),
            files::RecoveryIssue::RegistrationConflict => tr(
                "Windows bakım kaydı işlemle eşleşmiyor. Mevcut kayıt ve kurtarma günlüğü korundu. Dosyaları silmeyin. Yöneticiniz doğru kurulumu ve kaydı doğruladıktan sonra İşlemi kurtar’ı yeniden seçin.",
                "The Windows maintenance registration conflicts with this transaction. The registration and recovery record were kept. Do not delete files. Have an administrator verify the installation and registration before retrying Recover transaction.",
            ),
            files::RecoveryIssue::EmptyTransaction => tr(
                "Boş Program Files\\RouteLeap.transaction klasörünün sahipliği doğrulanamadı. Klasör korundu. Kurucuyu kapatın; yöneticiniz klasörün boş olduğunu doğrulayıp başka bir ad verdikten sonra yeniden deneyin.",
                "Ownership of the empty Program Files\\RouteLeap.transaction folder is unknown. It was kept. Close setup and ask an administrator to verify it is empty and rename it before retrying.",
            ),
            files::RecoveryIssue::MissingMaintenance => tr(
                "Geri alma tamamlandı ancak önceki bakım kaydı veya dosyası eksik. Doğrulanmış çevrimdışı kurucuyu yeniden açıp Onar veya Güncelle’yi seçin.",
                "Rollback completed, but the previous maintenance registration or image is missing. Reopen the verified offline installer and select Repair or Update.",
            ),
        };
    }
    if cancelled(e) { return tr("İşlem iptal edildi.", "Operation cancelled."); }
    match (e.raw_os_error(), e.kind()) {
        (Some(1062), _) => tr("Hizmet durdurulmuş. Güncellemeden önce hizmet durumunu denetleyin.", "Service stopped. Check the service before updating."),
        (Some(32 | 33 | 1053 | 1061 | 1072 | 1224), _) | (_, ResourceBusy | TimedOut | WouldBlock) =>
            tr("Uygulama veya hizmet meşgul. Açık iletişim kutularını kapatıp işlemin bitmesini bekleyin.", "Application or service busy. Close open dialogs and wait for the operation to finish."),
        (Some(112), _) => tr("Yeterli disk alanı yok. Sistem diskinde yer açın.", "Insufficient disk space. Free space on the system drive."),
        (_, PermissionDenied) => tr("Erişim reddedildi. Etkin hesabı ve yönetici iznini denetleyin.", "Access denied. Check the interactive account and administrator permissions."),
        (_, AlreadyExists) => tr("Başka bir işlem veya sahipliği farklı bir öğe var. Kurulumu kapatıp durumu yeniden denetleyin.", "Another operation or unrelated item conflicts. Close setup and check again."),
        (_, InvalidData) => tr("Dosya, kurulum kaydı veya sahiplik doğrulanamadı. Güvenilir çevrimdışı kurucuyu açın.", "File, receipt or ownership could not be verified. Open the trusted offline installer."),
        (_, NotFound) => tr("Gerekli öğe eksik. Doğrulanmış çevrimdışı kurucuda kurulum durumuna bakın.", "Required item missing. Check installation status in the verified offline installer."),
        _ => tr("İşlem tamamlanamadı. Kurucuyu yeniden açıp durumu denetleyin.", "Operation incomplete. Reopen setup and review the current state."),
    }
}

#[derive(Debug)]
pub(super) struct Failure(String);
impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(&self.0) }
}
impl std::error::Error for Failure {}

const FAILURE_CLASS: *const u16 = w!("RouteLeapSetupFailure");
const FAILURE_EDIT: usize = 201;
const FAILURE_COPY: usize = 202;

unsafe extern "system" fn failure_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    unsafe {
        if msg == WM_COMMAND && wp & 0xffff == FAILURE_COPY {
            let edit = GetDlgItem(hwnd, FAILURE_EDIT as _);
            SendMessageW(edit, EM_SETSEL, 0, -1);
            SendMessageW(edit, WM_COPY, 0, 0);
            SetFocus(edit);
            return 0;
        }
        if msg == WM_CLOSE || (msg == WM_COMMAND && matches!((wp & 0xffff) as i32, IDOK | IDCANCEL)) {
            DestroyWindow(hwnd);
            return 0;
        }
        if msg == WM_NCDESTROY {
            let font = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as HFONT;
            if !font.is_null() { DeleteObject(font); }
        }
        DefWindowProcW(hwnd, msg, wp, lp)
    }
}

// A scrollable, selectable edit keeps both codes and guide links accessible.
unsafe fn failure_window(message: &str) -> io::Result<HWND> {
    unsafe {
        let instance = GetModuleHandleW(null());
        static REGISTERED: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| unsafe {
            let class = WNDCLASSW {
                lpfnWndProc: Some(failure_proc), hInstance: GetModuleHandleW(null()),
                lpszClassName: FAILURE_CLASS, hbrBackground: (COLOR_BTNFACE + 1) as _,
                hCursor: LoadCursorW(null_mut(), IDC_ARROW),
                ..zeroed()
            };
            RegisterClassW(&class) != 0
        });
        if !*REGISTERED { return Err(io::Error::last_os_error()); }
        let dpi = GetDpiForSystem().max(96) as i32;
        let mut work = RECT::default();
        if SystemParametersInfoW(SPI_GETWORKAREA, 0, (&mut work as *mut RECT).cast(), 0) == 0 {
            return Err(io::Error::last_os_error());
        }
        let scale = |v: i32| v * dpi / 96;
        let width = scale(640).min(work.right - work.left);
        let height = scale(480).min(work.bottom - work.top);
        let hwnd = CreateWindowExW(WS_EX_DLGMODALFRAME, FAILURE_CLASS, w!("RouteLeap"),
            WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU,
            work.left + (work.right - work.left - width) / 2,
            work.top + (work.bottom - work.top - height) / 2, width, height,
            null_mut(), null_mut(), instance, null());
        if hwnd.is_null() { return Err(io::Error::last_os_error()); }
        let mut client = RECT::default();
        GetClientRect(hwnd, &mut client);
        // Keep the buttons and several lines of advice visible even when
        // the work area is smaller than the requested high-DPI dialog.
        let dpi = dpi.min(client.right * 96 / 400).min(client.bottom * 96 / 260).max(1);
        let scale = |v: i32| v * dpi / 96;
        let margin = scale(16);
        let hint_height = scale(36);
        let button_height = scale(32);
        let edit_top = margin + hint_height;
        let button_top = client.bottom - margin - button_height;
        let hint = text(tr("Metni seçip Ctrl+C ile kopyalayabilirsiniz.",
            "Select the text and press Ctrl+C to copy."));
        let content = text(&message.replace('\n', "\r\n"));
        let label = CreateWindowExW(0, w!("STATIC"), hint.as_ptr(), WS_CHILD | WS_VISIBLE,
            margin, margin, client.right - 2 * margin, hint_height,
            hwnd, null_mut(), instance, null());
        let edit = CreateWindowExW(WS_EX_CLIENTEDGE, w!("EDIT"), content.as_ptr(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | ES_MULTILINE as u32
                | ES_READONLY as u32 | ES_AUTOVSCROLL as u32,
            margin, edit_top, client.right - 2 * margin, button_top - margin - edit_top,
            hwnd, FAILURE_EDIT as _, instance, null());
        let copy = CreateWindowExW(0, w!("BUTTON"), text(tr("Tümünü kopyala", "Copy all")).as_ptr(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP, margin, button_top, scale(160), button_height,
            hwnd, FAILURE_COPY as _, instance, null());
        let close = CreateWindowExW(0, w!("BUTTON"), text(tr("Kapat", "Close")).as_ptr(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
            client.right - margin - scale(100), button_top, scale(100), button_height,
            hwnd, IDOK as _, instance, null());
        if label.is_null() || edit.is_null() || copy.is_null() || close.is_null() {
            let error = io::Error::last_os_error();
            DestroyWindow(hwnd);
            return Err(error);
        }
        let font = CreateFontW(-scale(15), 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, w!("Segoe UI"));
        if !font.is_null() {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, font as isize);
            for child in [label, edit, copy, close] {
                SendMessageW(child, WM_SETFONT, font as usize, 0);
            }
        }
        Ok(hwnd)
    }
}

pub(super) fn show_failure(message: &str) -> io::Result<()> {
    unsafe {
        let hwnd = failure_window(message)?;
        ShowWindow(hwnd, SW_SHOW);
        SetFocus(GetDlgItem(hwnd, FAILURE_EDIT as i32));
        let mut msg = MSG::default();
        while IsWindow(hwnd) != 0 {
            let result = GetMessageW(&mut msg, null_mut(), 0, 0);
            if result == -1 {
                let error = io::Error::last_os_error();
                DestroyWindow(hwnd);
                return Err(error);
            }
            if result == 0 {
                DestroyWindow(hwnd);
                PostQuitMessage(msg.wParam as i32);
                break;
            }
            if IsDialogMessageW(hwnd, &msg) == 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        Ok(())
    }
}

pub(super) fn failure(e: &io::Error, action: Action, report: &Report) -> Failure {
    let mut summary = if report.counts.network == files::Network::Checking {
        if e.kind() == io::ErrorKind::WouldBlock {
            tr("Kurulumun sürücüsü hâlâ kullanımda. Ortak sürücüler durdurulmadı. Kullanan uygulamaları kapatın ve önce İnternetimi geri getir’i seçin.",
                "This installation’s driver is still in use. Shared drivers were not stopped. Close the applications using it and select Restore my internet first.").to_owned()
        } else {
            format!("{}\n{}", tr("Paket işçisi veya geçici DNS kurallarının temizliği doğrulanamadı. İnternetimi geri getir’i seçin.",
                "Could not verify packet worker or temporary DNS cleanup. Select Restore my internet."), reason(e))
        }
    } else if files::RecoveryIssue::from_error(e).is_some() {
        reason(e).to_owned()
    } else if files::recovery_completed() {
        tr("Yarım işlem kurtarıldı. Yeni istek uygulanmadı. Kurucuyu yeniden açıp işlemi tekrar seçin.",
            "Interrupted transaction recovered. The new request was not performed. Reopen setup and select it again.").to_owned()
    } else {
        format!("{}: {}\n{}", action_label(action), report.phase, reason(e))
    };
    if let Some(version) = files::recovered_version() {
        summary.push_str(&format!("\n{}: {version}", tr("Doğrulanan kurtarılmış sürüm", "Verified recovered version")));
    }
    let recovered = files::recovery_completed() && files::RecoveryIssue::from_error(e).is_none();
    if (!cancelled(e) && !recovered) || report.progress.original.is_some() {
        use routeleap::support::setup_info;
        if let Some((step, kind, os)) = report.progress.original {
            summary.push_str(tr(
                "\nÖnce geri alma sorununu çözün. Yeni kurulum başlatmayın; kurucuda İşlemi kurtar seçeneğine bakın.",
                "\nResolve rollback first. Do not start another installation; check setup for Recover transaction.",
            ));
            if kind == io::ErrorKind::Interrupted || os == Some(1223) {
                summary.push_str(tr("\nİlk işlem iptal edildi.", "\nOriginal operation cancelled."));
            } else {
                summary.push_str(tr("\n\nİlk hata\n", "\n\nOriginal error\n"));
                summary.push_str(&setup_info(step, kind, os, turkish()));
            }
            summary.push_str(tr("\n\nGeri alma hatası", "\n\nRollback error"));
        }
        summary.push('\n');
        summary.push_str(&setup_info(report.progress.step, e.kind(), e.raw_os_error(), turkish()));
    }
    if action == Action::Restore {
        summary.push('\n');
        summary.push_str(if report.stopped { tr("Durdur kaydedildi.", "Stop saved.") }
            else { tr("Durdurma kararı doğrulanamadı; yeniden bağlantı mümkün.", "Stop not confirmed; reconnection is possible.") });
        summary.push('\n');
        summary.push_str(if report.restored { tr("Geçici kurallar temizlendi.", "Temporary rules cleared.") }
            else { tr("Yerel temizlik doğrulanamadı.", "Local cleanup not confirmed.") });
        summary.push_str(tr(" İnternet sınanmadı.", " Internet access not tested."));
    } else if action == Action::Remove && !files::recovery_completed() {
        summary.push_str(&format!("\n\n{}", counts(report)));
        if report.machine_done {
            summary.push_str(tr("\nUygulama kaldırıldı. Kalan adımlar için Kaldır’ı yeniden seçin.",
                "\nApplication removed. Select Uninstall again for remaining steps."));
        }
    } else if report.machine_done {
        summary.push_str(tr("\nUygulama dosyaları kuruldu. Kalan adımlar için Onar’ı seçin.",
            "\nApplication files installed. Select Repair for remaining steps."));
    }
    summary.push_str(cleanup(report));
    Failure(summary)
}

struct State {
    view: View,
    maintenance: bool,
    icon: HICON,
    dpi: i32,
    fonts: [HFONT; 3],
    working: bool,
    installation: Option<std::sync::mpsc::Receiver<io::Result<(Request, Report)>>>,
    result: Option<io::Result<(Request, Report)>>,
}

fn fitted_dpi(dpi: i32, work: RECT, borders: RECT) -> i32 {
    let width = work.right - work.left - (borders.right - borders.left);
    let height = work.bottom - work.top - (borders.bottom - borders.top);
    dpi.min(width * 96 / WIDTH).min(height * 96 / HEIGHT).max(1)
}

unsafe fn make_fonts(dpi: i32) -> [HFONT; 3] {
    unsafe {
        [(15, 400), (25, 650), (21, 700)].map(|(size, weight)| {
            CreateFontW(-size * dpi / 96, 0, 0, 0, weight, 0, 0, 0, 1, 0, 0, 5, 0, w!("Segoe UI"))
        })
    }
}

unsafe fn fit_window(hwnd: HWND, state: &mut State) {
    unsafe {
        let mut monitor: MONITORINFO = zeroed();
        monitor.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
        if GetMonitorInfoW(MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST), &mut monitor) == 0 {
            return;
        }
        let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
        let mut borders = RECT::default();
        let current_dpi = GetDpiForWindow(hwnd).max(96);
        AdjustWindowRectExForDpi(&mut borders, style, 0, 0, current_dpi);
        let dpi = fitted_dpi(current_dpi as i32, monitor.rcWork, borders);
        if dpi != state.dpi {
            let fonts = make_fonts(dpi);
            if fonts.iter().all(|f| !f.is_null()) {
                for (id, x, y, w, h, font) in [
                    (TITLE, 83, 26, 350, 38, 1), (HEADING, 40, 67, 540, 32, 2),
                    (DETAILS, 40, 104, 550, 84, 0), (DESKTOP, 40, 194, 540, 26, 0),
                    (STARTUP, 40, 224, 540, 26, 0), (HINT, 40, 254, 540, 54, 0),
                    (RESTORE, 40, 314, 245, 38, 0), (REMOVE, 40, 374, 135, 42, 0),
                    (CANCEL, 244, 374, 112, 42, 0), (INSTALL, 374, 374, 206, 42, 0),
                ] {
                    let child = GetDlgItem(hwnd, id as i32);
                    if !child.is_null() {
                        MoveWindow(child, x * dpi / 96, y * dpi / 96, w * dpi / 96, h * dpi / 96, 1);
                        SendMessageW(child, WM_SETFONT, fonts[font] as usize, 1);
                    }
                }
                for font in state.fonts { DeleteObject(font); }
                state.fonts = fonts;
                state.dpi = dpi;
            } else {
                for font in fonts { if !font.is_null() { DeleteObject(font); } }
            }
        }
        let dpi = state.dpi;
        let width = WIDTH * dpi / 96 + borders.right - borders.left;
        let height = HEIGHT * dpi / 96 + borders.bottom - borders.top;
        let mut current = RECT::default();
        GetWindowRect(hwnd, &mut current);
        let work = monitor.rcWork;
        let x = current.left.max(work.left).min((work.right - width).max(work.left));
        let y = current.top.max(work.top).min((work.bottom - height).max(work.top));
        SetWindowPos(hwnd, null_mut(), x, y, width, height, SWP_NOZORDER | SWP_NOACTIVATE);
        InvalidateRect(hwnd, null(), 1);
    }
}

unsafe extern "system" fn window_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    unsafe {
        let state = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut State;
        match msg {
            WM_DPICHANGED | WM_EXITSIZEMOVE | WM_DISPLAYCHANGE if !state.is_null() => {
                if msg == WM_DPICHANGED {
                    let r = &*(lp as *const RECT);
                    SetWindowPos(hwnd, null_mut(), r.left, r.top, r.right - r.left, r.bottom - r.top,
                        SWP_NOZORDER | SWP_NOACTIVATE);
                }
                fit_window(hwnd, &mut *state);
                return 0;
            }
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
                id @ (INSTALL | REMOVE | RESTORE) => {
                    let view = (*state).view;
                    let maintenance = (*state).maintenance;
                    let Some(action) = (match id {
                        INSTALL => view.primary(),
                        REMOVE if view.removable() => Some(Action::Remove),
                        RESTORE => Some(Action::Restore),
                        _ => None,
                    }) else { return 0 };
                    (*state).working = true;
                    let mut request = Request::new(action);
                    if matches!(action, Action::Remove | Action::Restore) {
                        match confirm(hwnd, action) {
                            Ok(Some(erase)) => request.erase = erase,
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
                    }
                    request.desktop = SendMessageW(GetDlgItem(hwnd, DESKTOP as i32), BM_GETCHECK, 0, 0)
                        == BST_CHECKED as isize;
                    request.startup = SendMessageW(GetDlgItem(hwnd, STARTUP as i32), BM_GETCHECK, 0, 0)
                        == BST_CHECKED as isize;
                    let (sender, receiver) = std::sync::mpsc::channel();
                    (*state).installation = Some(receiver);
                    for id in [INSTALL, REMOVE, RESTORE, DESKTOP, STARTUP, CANCEL] {
                        let child = GetDlgItem(hwnd, id as i32);
                        if !child.is_null() {
                            EnableWindow(child, 0);
                        }
                    }
                    for id in [DESKTOP, STARTUP, HINT] {
                        ShowWindow(GetDlgItem(hwnd, id as i32), SW_HIDE);
                    }
                    SetWindowTextW(GetDlgItem(hwnd, HEADING as i32), text(action_label(action)).as_ptr());
                    SetWindowTextW(GetDlgItem(hwnd, DETAILS as i32),
                        text(tr("İşlem sürüyor. Lütfen bekleyin.", "Working. Please wait.")).as_ptr());
                    UpdateWindow(hwnd);
                    let window = hwnd as isize;
                    if let Err(error) = std::thread::Builder::new().spawn(move || {
                        let result = super::execute(request, Some(view), maintenance).map(|r| (request, r));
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


pub(super) fn show(view: View, maintenance: bool) -> io::Result<Option<(Request, Report)>> {
    unsafe {
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let dpi = GetDpiForSystem().max(96) as i32;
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
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: WIDTH * dpi / 96,
            bottom: HEIGHT * dpi / 96,
        };
        AdjustWindowRectEx(&mut rect, style, 0, 0);
        let hwnd = CreateWindowExW(
            0,
            CLASS,
            text(tr("RouteLeap Kurulum ve Bakım", "RouteLeap Setup and Maintenance")).as_ptr(),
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
        let fonts = make_fonts(dpi);
        let mut state = State {
            view,
            maintenance,
            icon,
            dpi,
            fonts,
            working: false,
            installation: None,
            result: None,
        };
        let result = (|| -> io::Result<()> {
            if fonts.iter().any(|font| font.is_null()) {
                return Err(io::Error::last_os_error());
            }
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, &mut state as *mut State as isize);
            let focus = controls(hwnd, view, maintenance, dpi, fonts)?;
            fit_window(hwnd, &mut state);
            ShowWindow(hwnd, SW_SHOW);
            SetFocus(focus);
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
        for font in state.fonts {
            if !font.is_null() {
                DeleteObject(font);
            }
        }
        UnregisterClassW(CLASS, instance);
        DestroyIcon(icon);
        result?;
        state.result.transpose()
    }
}

unsafe fn controls(hwnd: HWND, view: View, maintenance: bool, dpi: i32, fonts: [HFONT; 3]) -> io::Result<HWND> {
    unsafe {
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
            let primary = view.primary();
            let heading = if maintenance || view.probe.state != files::State::Absent {
                tr("Çevrimdışı bakım", "Offline maintenance")
            } else { tr("RouteLeap’i kur", "Install RouteLeap") };
            control(w!("STATIC"), text(heading).as_ptr(), 0, HEADING, (40, 67, 540, 32), fonts[2])?;
            control(w!("STATIC"), text(&details(view)).as_ptr(), 0, DETAILS, (40, 104, 550, 84), fonts[0])?;
            let desk = control(w!("BUTTON"), text(match view.desktop {
                Some(Shortcut::Changed) => tr("Değişmiş masaüstü kısayolu korunur", "Changed desktop shortcut will be kept"),
                None => tr("Masaüstü denetlenemedi", "Desktop unavailable"),
                _ => tr("Masaüstü kısayolu oluştur", "Create a desktop shortcut"),
            }).as_ptr(), BS_AUTOCHECKBOX as u32 | WS_TABSTOP, DESKTOP, (40, 194, 540, 26), fonts[0])?;
            let start = control(w!("BUTTON"), text(if view.startup.is_some() {
                tr("Windows ile paneli aç", "Open the panel when I sign in to Windows")
            } else { tr("Başlangıç kaydı okunamadı", "Sign-in entry unavailable") }).as_ptr(),
                BS_AUTOCHECKBOX as u32 | WS_TABSTOP, STARTUP, (40, 224, 540, 26), fonts[0])?;
            let selectable = primary.is_some_and(|a| a != Action::Recover);
            let can_desktop = selectable && matches!(view.desktop, Some(Shortcut::Missing | Shortcut::Owned));
            EnableWindow(desk, i32::from(can_desktop));
            EnableWindow(start, i32::from(selectable && view.startup.is_some()));
            SendMessageW(desk, BM_SETCHECK, if view.desktop == Some(Shortcut::Owned) {
                BST_CHECKED
            } else { BST_UNCHECKED } as usize, 0);
            SendMessageW(start, BM_SETCHECK, if view.startup == Some(true) {
                BST_CHECKED
            } else { BST_UNCHECKED } as usize, 0);
            control(w!("STATIC"), text(tr(
                "Panelde Bağlan’ı seç. Windows ile açılış son Bağlan kararını sürdürür.\r\nElle durdurduysan oturum açmak veya güncellemek bağlantıyı başlatmaz.",
                "Choose Connect in the panel. Sign-in resumes your last Connect choice.\r\nAfter a manual stop, signing in or updating won’t reconnect."
            )).as_ptr(), 0, HINT, (40, 254, 540, 54), fonts[0])?;
            let restore = control(w!("BUTTON"), text(action_label(Action::Restore)).as_ptr(),
                WS_TABSTOP, RESTORE, (40, 314, 245, 38), fonts[0])?;
            if view.removable() {
                control(w!("BUTTON"), text(tr("Kaldır…", "Uninstall…")).as_ptr(),
                    WS_TABSTOP, REMOVE, (40, 374, 135, 42), fonts[0])?;
            }
            control(w!("BUTTON"), text(tr("İptal", "Cancel")).as_ptr(),
                WS_TABSTOP, CANCEL, (244, 374, 112, 42), fonts[0])?;
            let mut focus = if can_desktop { desk } else { restore };
            if let Some(action) = primary {
                let main = control(w!("BUTTON"), text(action_label(action)).as_ptr(),
                    BS_OWNERDRAW as u32 | WS_TABSTOP, INSTALL, (374, 374, 206, 42), fonts[0])?;
                if action == Action::Recover { focus = main; }
            }
            Ok(focus)
    }
}
