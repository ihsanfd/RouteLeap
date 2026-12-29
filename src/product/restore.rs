// SPDX-License-Identifier: AGPL-3.0-only
use super::*;

pub(super) fn label(registered: bool, menu: bool) -> &'static str {
    match (registered, menu) {
        (true, true) => tr("İnternetimi geri getir\tCtrl+Alt+F10", "Restore my internet\tCtrl+Alt+F10"),
        (true, false) => tr("İnternetimi geri getir · Ctrl+Alt+F10", "Restore my internet · Ctrl+Alt+F10"),
        _ => tr("İnternetimi geri getir", "Restore my internet"),
    }
}

pub(super) unsafe fn render(hwnd: HWND, app: &App) {
    let caption = if app.restoring.get() {
        tr("Durduruluyor · Geçici kurallar denetleniyor…", "Stopping · Checking temporary rules…")
    } else { label(app.hotkey.get(), false) };
    unsafe { text(GetDlgItem(hwnd, RECOVER as _), caption); }
}

fn result(clean: bool, scheduled: bool) -> &'static str {
    if clean && scheduled {
        tr("RouteLeap’in geçici kuralları kaldırıldı veya zaten yoktu. İzin verdiğin DNS ve HTTPS kontrolü planlandı. İnternet erişimi için sonucu Bağlantı Doktoru’ndan kontrol et.",
            "RouteLeap temporary rules were removed or already absent. The DNS and HTTPS recheck you authorized was scheduled. See Connection Doctor for the result.")
    } else if clean {
        tr("RouteLeap’in geçici kuralları kaldırıldı veya zaten yoktu. İnternet erişimi sınanmadı. İstersen Bağlantı Doktoru’ndan ağ testini çalıştır.",
            "RouteLeap temporary rules were removed or already absent. Internet access was not tested. You can run the network test in Connection Doctor.")
    } else {
        tr("Temizlik doğrulanamadı. Başka bir oturum etkin olabilir veya hizmete ulaşılamadı. Ayarlar → Onar / kaldır içindeki çevrimdışı kurtarmayı kullan. İnternet erişimi sınanmadı.",
            "Cleanup could not be verified. Another session may be active or the service unavailable. Use offline recovery under Settings → Repair / remove. Internet access was not tested.")
    }
}

// Never wait for the controller, the authenticated service or CIM on the UI thread.
// A second click may signal the same worker again, but must not start another repair.
pub(super) unsafe fn poll(hwnd: HWND, app: &App) {
    if !app.restoring.get() || !app.engine.borrow().drained() { return; }
    let finished = app.restore_job.borrow().as_ref().map(|job| job.is_finished());
    let clean = match finished {
        None => {
            let job = std::thread::Builder::new().name("routeleap-restore".into()).spawn(|| {
                crate::automatic::repair_dns()?;
                crate::automatic::split::cleanup_ready()
            });
            if let Ok(job) = job {
                app.restore_job.replace(Some(job));
                return;
            }
            false
        }
        Some(false) => return,
        Some(true) => matches!(app.restore_job.take().unwrap().join(), Ok(Ok(()))),
    };
    app.engine.borrow().restored(clean);
    app.restoring.set(false);
    // Even a no-op cleanup from Off must re-enable Connect.
    app.last.set(None);
    routeleap::doctor::invalidate_checks();
    let scheduled = routeleap::doctor::repaired(clean);
    unsafe {
        render(hwnd, app);
        refresh(hwnd, app);
        show(hwnd);
        message(hwnd, result(clean, scheduled), MB_OK | if clean { MB_ICONINFORMATION } else { MB_ICONWARNING });
    }
}
