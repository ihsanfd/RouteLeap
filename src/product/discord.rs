// SPDX-License-Identifier: AGPL-3.0-only
use super::{*, discord_install::Availability, logon::Logon};
use routeleap::automatic::split::DiscordPolicy;
use std::{thread::JoinHandle, time::{Duration, Instant}};
use windows_sys::Win32::UI::Accessibility::{HWINEVENTHOOK, SetWinEventHook, UnhookWinEvent};

const WAIT: Duration = Duration::from_secs(300);

#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
enum Progress {
    #[default]
    Idle, Waiting, Stopped, MissingProfile, Changed, Blocked, Direct, Unavailable, Expired,
    Requested, Failed, Skipped(Availability),
}

impl Progress {
    fn text(self) -> &'static str {
        match self {
            Self::Idle => "",
            Self::Waiting => tr("Discord bağlantıyı bekliyor", "Discord is waiting for the connection"),
            Self::Stopped => tr("Bağlantı durduruldu. Discord’u kendin açabilirsin.", "Connection stopped. Open Discord manually."),
            Self::MissingProfile => tr("Discord açılmadı. Bağlan’dan bir profil seç.", "Discord not opened. Select a profile with Connect."),
            Self::Changed => tr("Profil değişti. Discord’u gerekirse kendin aç.", "Profile changed. Open Discord manually if needed."),
            Self::Blocked => tr("Discord açılmadı. Bağlantı Doktoru’nu kontrol et.", "Discord not opened. Check Connection Doctor."),
            Self::Direct => tr("Discord için doğrudan yol seçili. Yollar → İstisnalar’ı kontrol et.", "Discord is excluded. Check Routes → Exclusions."),
            Self::Unavailable => tr("Discord yolu doğrulanamadı. Öğrenme ve oyun modu ayarlarını kontrol et.", "Discord route unavailable. Check learning and game mode."),
            Self::Expired => tr("Discord bekleme süresi doldu. Ayarlar’dan yeniden planlayabilirsin.", "Discord wait expired. Reschedule in Settings."),
            Self::Requested => tr("Discord’a açılma isteği gönderildi. Ağ ve ses sınanmadı.", "Discord launch requested. Network and voice not tested."),
            Self::Failed => tr("Discord başlatılamadı. Kurulumu kontrol edip kendin aç.", "Discord could not be started. Check the installation and open it manually."),
            Self::Skipped(Availability::Running) => tr("Discord veya güncelleyicisi zaten açık. İkinci istek gönderilmedi.", "Discord or its updater is already running. No second request sent."),
            Self::Skipped(_) => tr("Discord açılmadı. Ayarlar’daki başlangıç durumunu kontrol et.", "Discord not opened. Check startup in Settings."),
        }
    }
}

// A request follows the exact saved profile across retries, not a slot or a
// generation. Only an observation from the current attempt may satisfy it.
struct Pending<T> {
    profile: T,
    since: Instant,
}

struct Controller<T> {
    pending: Option<Pending<T>>,
    progress: Progress,
    admitted: bool,
}

impl<T: Copy + Eq> Controller<T> {
    fn new() -> Self { Self { pending: None, progress: Progress::Idle, admitted: false } }

    fn begin(&mut self, now: Instant, authorized: bool, enabled: bool, wanted: bool, profile: Option<T>) {
        if self.admitted || !authorized || !enabled { return; }
        self.admitted = true;
        self.progress = match profile {
            None => Progress::MissingProfile,
            Some(_) if !wanted => Progress::Stopped,
            Some(profile) => {
                self.pending = Some(Pending { profile, since: now });
                Progress::Waiting
            }
        };
    }

    fn finish(&mut self, result: Progress) {
        self.pending = None;
        self.progress = result;
    }

    fn cancel(&mut self) {
        if self.pending.is_some() || self.progress == Progress::Expired { self.finish(Progress::Stopped); }
    }

    fn decision(&mut self, sample: Sample<T>) -> Option<u64> {
        let pending = self.pending.as_ref()?;
        let view = sample.view;
        let reason = if !sample.enabled || !view.wanted || view.manually_stopped || view.state == State::Stopping {
            Progress::Stopped
        } else if sample.profile != Some(pending.profile) {
            Progress::Changed
        } else if matches!(view.state, State::Blocked | State::Failed) {
            Progress::Blocked
        } else if let Some(veto) = sample.install.filter(|v| *v != Availability::Ready) {
            Progress::Skipped(veto)
        } else if sample.now.saturating_duration_since(pending.since) >= WAIT {
            Progress::Expired
        } else if sample.policy == DiscordPolicy::Exception {
            Progress::Direct
        } else if sample.policy == DiscordPolicy::Unavailable {
            Progress::Unavailable
        } else {
            let health = view.session.health;
            return (sample.install == Some(Availability::Ready) && view.state == State::Active
                && view.generation != 0 && view.last_success_generation == view.generation
                && view.recent && health.network == view.checks.network
                && health.proof.is_some_and(|at| at >= pending.since && at <= sample.now)
                && view.session.dns_ready && sample.policy == DiscordPolicy::Applied)
                .then_some(view.generation);
        };
        self.finish(reason);
        None
    }

    // Called inside the trusted launcher's last gate, never on the first green
    // indicator. Spend before CreateProcess, even if the launcher then fails.
    fn commit(&mut self, expected: u64, fresh: Sample<T>, spend: impl FnOnce() -> bool) -> bool {
        if self.decision(fresh) != Some(expected) { return false; }
        let once = spend();
        self.finish(if once { Progress::Requested } else { Progress::Blocked });
        once
    }
}

struct Sample<T> {
    now: Instant,
    view: Snapshot,
    profile: Option<T>,
    enabled: bool,
    policy: DiscordPolicy,
    install: Option<Availability>,
}

thread_local! { static OPENED: Cell<bool> = const { Cell::new(false) }; }
struct Watch(HWINEVENTHOOK);
impl Watch {
    fn start() -> Option<Self> {
        unsafe extern "system" fn created(_: HWINEVENTHOOK, _: u32, window: HWND, object: i32,
            child: i32, _: u32, _: u32) {
            if object != OBJID_WINDOW || child != 0 || window.is_null() || OPENED.get()
                || unsafe { GetAncestor(window, GA_ROOT) } != window { return; }
            let mut pid = 0;
            if unsafe { GetWindowThreadProcessId(window, &mut pid) } != 0
                && discord_install::is_discord_process(pid) { OPENED.set(true); }
        }
        OPENED.set(false);
        let hook = unsafe { SetWinEventHook(EVENT_OBJECT_CREATE, EVENT_OBJECT_CREATE, null_mut(),
            Some(created), 0, 0, WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS) };
        (!hook.is_null()).then(|| Self(hook))
    }
}
impl Drop for Watch {
    fn drop(&mut self) { unsafe { UnhookWinEvent(self.0); } }
}

pub(super) struct Coordinator {
    pub(super) enabled: Cell<bool>,
    startup: Cell<bool>,
    install: Cell<Option<Availability>>,
    checking: RefCell<Option<JoinHandle<Availability>>>,
    controller: RefCell<Controller<profiles::Target>>,
    logon: Cell<Option<Logon>>,
    watch: RefCell<Option<Watch>>,
    disabled_here: Cell<bool>,
    save_failed: Cell<bool>,
}

impl Coordinator {
    pub(super) fn new(enabled: bool) -> Self {
        Self { enabled: Cell::new(enabled), startup: Cell::new(false), install: Cell::default(),
            checking: RefCell::default(), controller: RefCell::new(Controller::new()),
            logon: Cell::default(), watch: RefCell::default(), disabled_here: Cell::default(),
            save_failed: Cell::default() }
    }


    pub(super) fn cancel(&self) {
        self.controller.borrow_mut().cancel();
        self.watch.take();
        self.logon.set(None);
    }

    fn check(&self) {
        self.install.set(None);
        if self.checking.borrow().is_some() { return; }
        match std::thread::Builder::new().spawn(discord_install::inspect) {
            Ok(task) => self.checking.replace(Some(task)),
            Err(_) => { self.install.set(Some(Availability::Unknown)); None }
        };
    }

    pub(super) unsafe fn recheck(&self, hwnd: HWND, app: &App, startup: bool) {
        if !startup { self.cancel(); }
        self.startup.set(startup);
        self.check();
        unsafe { self.render(hwnd, app); }
    }

    pub(super) unsafe fn login(&self, hwnd: HWND, app: &App) {
        if !self.enabled.get() || !crate::daily::startup(None).unwrap_or(false) { return; }
        let Some(id) = logon::take() else { return };
        self.startup.set(true);
        self.logon.set(Some(id));
        self.schedule(app);
        unsafe { self.render(hwnd, app); }
    }

    fn schedule(&self, app: &App) {
        let (view, profile) = app.engine.borrow().current();
        let mut controller = self.controller.borrow_mut();
        let wanted = view.wanted && !view.manually_stopped;
        controller.begin(Instant::now(), true, self.enabled.get(), wanted, profile);
        if !wanted && app.active.get().is_some() { controller.finish(Progress::Stopped); }
        if controller.pending.is_some() {
            let Some(watch) = Watch::start() else {
                controller.finish(Progress::Skipped(Availability::Unknown));
                return;
            };
            // Snapshot once after installing the hook. A manual launch that
            // closes during the slower signature check must still consume this login.
            match discord_install::running() {
                Ok(false) => {
                    self.watch.replace(Some(watch));
                    self.check();
                }
                Ok(true) => controller.finish(Progress::Skipped(Availability::Running)),
                Err(_) => controller.finish(Progress::Skipped(Availability::Unknown)),
            }
        }
    }

    fn sample(&self, app: &App) -> Sample<profiles::Target> {
        let (view, profile) = app.engine.borrow().current();
        Sample { now: Instant::now(), view, profile, enabled: self.enabled.get() && self.startup.get()
                && !app.restoring.get() && !app.emergency_pending.get(),
            install: if OPENED.get() { Some(Availability::Running) } else { self.install.get() },
            policy: view.session.discord_policy_current() }
    }

    fn permit(&self, hwnd: HWND, app: &App, expected: u64) -> bool {
        let Some(login) = self.logon.get() else { return false };
        if !crate::daily::startup(None).unwrap_or(false) || !profiles::PanelPreferences::load().discord_startup
            || !login.is_current() { self.cancel(); return false; }
        let target = profiles::intent(false).ok().and_then(|i| i.target);
        if target.is_none_or(|t| profiles::target_ready(t).is_err()) {
            self.controller.borrow_mut().finish(Progress::MissingProfile);
            return false;
        }
        // Signature checks can finish after the user clicked Stop. Let the
        // normal message loop process outstanding commands before spending.
        unsafe {
            let mut msg = MSG::default();
            if GetQueueStatus(QS_HOTKEY | QS_MOUSEBUTTON | QS_KEY) >> 16 != 0
                || PeekMessageW(&mut msg, hwnd, WM_COMMAND, WM_COMMAND, PM_NOREMOVE) != 0
                || (PeekMessageW(&mut msg, hwnd, EVENT, EVENT, PM_NOREMOVE) != 0
                    && msg.wParam == WM_COMMAND as usize)
            {
                return false;
            }
        }
        let fresh = self.sample(app);
        if fresh.profile != target {
            self.controller.borrow_mut().finish(Progress::Changed);
            return false;
        }
        self.controller.borrow_mut().commit(expected, fresh, || login.spend())
    }

    pub(super) unsafe fn tick(&self, hwnd: HWND, app: &App) {
        let complete = self.checking.borrow().as_ref().is_some_and(|task| task.is_finished());
        if complete && let Some(task) = self.checking.take() {
            self.install.set(Some(task.join().unwrap_or(Availability::Unknown)));
        }
        let before = self.controller.borrow().progress;
        if before == Progress::Waiting {
            let decision = self.controller.borrow_mut().decision(self.sample(app));
            if let Some(generation) = decision {
                let mut reached_gate = false;
                let result = discord_install::launch(|| {
                    reached_gate = true;
                    self.permit(hwnd, app, generation)
                });
                if let Err(issue) = result {
                    let mut controller = self.controller.borrow_mut();
                    if controller.progress == Progress::Requested {
                        controller.finish(Progress::Failed);
                    } else if !reached_gate {
                        self.install.set(Some(issue));
                        controller.finish(Progress::Skipped(issue));
                    }
                }
            }
            if self.controller.borrow().pending.is_none() { self.watch.take(); }
        }
        if complete || before != self.controller.borrow().progress { unsafe { self.render(hwnd, app); } }
    }

    pub(super) unsafe fn command(&self, hwnd: HWND, app: &App, id: usize) {
        let startup = crate::daily::startup(None).unwrap_or(false);
        if id == DISCORD_CHECK {
            if self.controller.borrow().progress == Progress::Expired && self.enabled.get() && startup
                && self.logon.get().is_some_and(Logon::is_current) {
                *self.controller.borrow_mut() = Controller::new();
                self.schedule(app);
            } else {
                unsafe { self.recheck(hwnd, app, startup); }
            }
        } else {
            let enable = !self.enabled.get();
            if enable {
                self.startup.set(startup);
                self.install.set(Some(discord_install::inspect()));
                if !self.usable() { unsafe { self.render(hwnd, app); } return; }
            } else { self.cancel(); }
            let saved = preferences::persist(app, enable).is_ok();
            self.save_failed.set(!saved);
            if saved {
                self.enabled.set(enable);
                self.disabled_here.set(!enable);
            }
        }
        unsafe { self.render(hwnd, app); }
    }

    fn usable(&self) -> bool {
        self.startup.get() && matches!(self.install.get(), Some(Availability::Ready | Availability::Running))
    }

    fn note(&self) -> &'static str {
        if self.save_failed.get() { return tr("Tercih kaydedilemedi. Önceki ayar korunuyor; yeniden dene.", "Could not save. The previous setting remains; retry."); }
        if self.disabled_here.get() {
            return tr("RouteLeap açmayacak. Discord’un kendi başlangıcı için Kullanıcı Ayarları → Windows Ayarları → Discord’u Aç seçeneğini aç.", "RouteLeap won't open Discord. To restore independent startup, enable Open Discord in Discord → User Settings → Windows Settings.");
        }
        if !self.startup.get() { return tr("Bu özellik için önce Windows ile başlat’ı aç. Discord ayarları değiştirilmez.", "Turn on Start with Windows first. Discord settings are not changed."); }
        match self.install.get() {
            Some(Availability::Conflict) => tr("Discord’da Kullanıcı Ayarları → Windows Ayarları → Discord’u Aç seçeneğini kapat. Ardından buradan tekrar kontrol et.", "In Discord, open User Settings → Windows Settings and disable Open Discord. Then check again here."),
            Some(Availability::Veto) => tr("Windows veya yönetici başlangıcı engelliyor. Discord otomatik açılmaz.", "Windows or your administrator blocked startup. Discord will not open automatically."),
            Some(Availability::Unverified | Availability::Absent) => tr("Discord kurulumu doğrulanamadı. Resmî masaüstü kurulumunu kontrol et.", "Discord installation not verified. Check the official desktop installation."),
            Some(Availability::Unknown) => tr("Başlangıç veya kullanıcı oturumu doğrulanamadı. İkinci bir açılış planlanmadı.", "Startup or user session not verified. No additional launch scheduled."),
            Some(_) if self.controller.borrow().progress == Progress::Expired => Progress::Expired.text(),
            Some(_) => tr("Son kararın Bağlan ise oturum açarken en çok 5 dakika bekler. Discord’un kendi başlangıcını değiştirmez.", "If you last chose Connect, waits up to 5 minutes at sign-in. Discord's own startup is not changed."),
            None => tr("Discord kurulumu ve Windows başlangıcı denetleniyor…", "Checking Discord and Windows startup…"),
        }
    }

    pub(super) unsafe fn render(&self, hwnd: HWND, app: &App) {
        unsafe {
            let progress = self.controller.borrow().progress;
            text(GetDlgItem(hwnd, DISCORD_PROGRESS as _), progress.text());
            let settings = app.settings.get() && !app.routes_page.get() && !app.doctor_page.get();
            let show = settings && (self.enabled.get() || !matches!(self.install.get(), None | Some(Availability::Absent)));
            for id in [DISCORD_STARTUP, DISCORD_NOTE, DISCORD_CHECK] {
                let control = GetDlgItem(hwnd, id as _);
                if !show && GetFocus() == control { SetFocus(GetDlgItem(hwnd, SETTINGS as _)); }
                ShowWindow(control, if show { SW_SHOWNA } else { SW_HIDE });
            }
            if !show { return; }
            let check = GetDlgItem(hwnd, DISCORD_STARTUP as _);
            let saved = self.enabled.get();
            text(check, if saved && !self.usable() {
                tr("Discord beklemede · Tercihi sil", "Discord inactive · Clear preference")
            } else { tr("Discord’u bağlantı hazır olunca aç", "Open Discord when the connection is ready") });
            SendMessageW(check, BM_SETCHECK, usize::from(saved && self.usable()), 0);
            EnableWindow(check, (saved || self.usable()).into());
            let retry = GetDlgItem(hwnd, DISCORD_CHECK as _);
            text(retry, if progress == Progress::Expired && self.usable() {
                tr("Yeniden planla", "Reschedule")
            } else { tr("Tekrar kontrol et", "Check again") });
            EnableWindow(retry, self.checking.borrow().is_none().into());
            text(GetDlgItem(hwnd, DISCORD_NOTE as _), self.note());
        }
    }
}
