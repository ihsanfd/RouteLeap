// SPDX-License-Identifier: AGPL-3.0-only
use super::{*, discord_install::Availability, logon::Logon};
use routeleap::automatic::split::DiscordPolicy;
use std::{sync::mpsc::{Receiver, TryRecvError, sync_channel}, time::{Duration, Instant}};
use windows_sys::Win32::UI::Accessibility::{HWINEVENTHOOK, SetWinEventHook, UnhookWinEvent};

pub(super) const WAIT: Duration = Duration::from_secs(300);
const CHECK_LIMIT: Duration = Duration::from_secs(30);
const DISPATCH_LIMIT: Duration = Duration::from_millis(250);
pub(super) const CHECKED: u32 = WM_APP + 4;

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
            Self::Waiting => tr("Discord bağlantıyı ve yolu bekliyor.", "Discord is waiting for the connection and route."),
            Self::Stopped => tr("Bağlantı durduruldu. Discord’u kendin açabilirsin.", "Connection stopped. Open Discord manually."),
            Self::MissingProfile => tr("Discord açılmadı. Bağlan’dan bir profil seç.", "Discord not opened. Select a profile with Connect."),
            Self::Changed => tr("Profil değişti. Discord’u gerekirse kendin aç.", "Profile changed. Open Discord manually if needed."),
            Self::Blocked => tr("Discord açılmadı. Bağlantı Doktoru’nu kontrol et.", "Discord not opened. Check Connection Doctor."),
            Self::Direct => tr("Discord için doğrudan yol seçili. Yollar → İstisnalar’ı kontrol et.", "Discord is excluded. Check Routes → Exclusions."),
            Self::Unavailable => tr("Discord yolu doğrulanamadı. Öğrenme ve oyun modu ayarlarını kontrol et.", "Discord route unavailable. Check learning and game mode."),
            Self::Expired => tr("Discord için 5 dakika doldu. Gerekirse kendin aç.", "Discord’s 5-minute wait expired. Open it manually if needed."),
            Self::Requested => tr("Discord’a açılış isteği gönderildi. Ses ve ekran paylaşımı sınanmadı.", "Discord launch requested. Voice and screen sharing not tested."),
            Self::Failed => tr("Discord başlatılamadı. Kurulumu kontrol edip kendin aç.", "Discord could not be started. Check the installation and open it manually."),
            Self::Skipped(Availability::Running) => tr("Discord veya güncelleyicisi zaten açık. İkinci istek gönderilmedi.", "Discord or its updater is already running. No second request sent."),
            Self::Skipped(_) => tr("Discord açılmadı. Ayarlar’daki başlangıç durumunu kontrol et.", "Discord not opened. Check startup in Settings."),
        }
    }
}

// A request follows the exact saved profile across retries, not a slot or a
// generation. Only an observation from the current attempt may satisfy it.
struct Pending<T> {
    // None while the daily engine is retrying the original saved intent.
    profile: Option<T>,
    since: Instant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Approval {
    since: Instant,
    generation: u64,
    network: u64,
}

impl Approval {
    fn timely(self, checked: Instant, now: Instant) -> bool {
        now.checked_duration_since(checked)
            .is_some_and(|age| age < DISPATCH_LIMIT)
            && now
                .checked_duration_since(self.since)
                .is_some_and(|age| age < WAIT)
    }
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
        self.progress = if wanted {
            self.pending = Some(Pending { profile, since: now });
            Progress::Waiting
        } else if profile.is_none() {
            Progress::MissingProfile
        } else {
            Progress::Stopped
        };
    }

    fn finish(&mut self, result: Progress) {
        self.pending = None;
        self.progress = result;
    }

    fn cancel(&mut self) {
        if self.pending.is_some() || self.progress == Progress::Expired { self.finish(Progress::Stopped); }
    }

    fn decision(&mut self, sample: Sample<T>) -> Option<Approval> {
        let pending = self.pending.as_mut()?;
        let view = sample.view;
        // Bind the first target reported by the engine, never the selected UI
        // slot. A subsequent teardown cannot clear or replace that binding.
        if pending.profile.is_none() { pending.profile = sample.profile; }
        // A scheduled service recheck can keep the original request, not
        // authorize a launch. Failed cleanup is never transient contention.
        let retrying = view.state == State::Blocked
            && match view.failure {
                Failure::Profile => {
                    pending.profile.is_none() || view.error == Some(io::ErrorKind::NotFound)
                }
                Failure::Busy => {
                    view.error == Some(io::ErrorKind::AlreadyExists)
                        && view.retry_secs.is_some()
                        && view.reconciliation != Some(false)
                }
                Failure::DnsReadiness | Failure::DnsActivation => true,
                _ => false,
            };
        let reason = if !sample.enabled || view.manually_stopped {
            Progress::Stopped
        } else if !view.wanted {
            if pending.profile.is_none() { Progress::MissingProfile } else { Progress::Stopped }
        } else if let Some(veto) = sample.install.filter(|v| *v != Availability::Ready) {
            Progress::Skipped(veto)
        } else if sample.now.saturating_duration_since(pending.since) >= WAIT {
            Progress::Expired
        } else if sample.profile != pending.profile && !(view.state == State::Stopping && sample.profile.is_none()) {
            Progress::Changed
        } else if view.state == State::Stopping {
            // A disconnected worker can be draining while intent is still on.
            return None;
        } else if matches!(view.state, State::Blocked | State::Failed) && !retrying {
            Progress::Blocked
        } else if sample.policy == DiscordPolicy::Exception {
            Progress::Direct
        } else if sample.policy == DiscordPolicy::Unavailable {
            Progress::Unavailable
        } else {
            return sample.approval(pending.since);
        };
        self.finish(reason);
        None
    }

    fn dispatch_target(&mut self, saved: Option<T>, hold: Option<profiles::Hold>) -> Option<T> {
        let pending = self.pending.as_ref()?;
        let veto = if hold.is_some() {
            Progress::Blocked
        } else if saved.is_none() {
            Progress::MissingProfile
        } else if pending.profile != saved {
            Progress::Changed
        } else {
            return saved;
        };
        self.finish(veto);
        None
    }

    // Called inside the trusted launcher's last gate, never on the first green
    // indicator. Spend before CreateProcess, even if the launcher then fails.
    fn commit(&mut self, expected: Approval, fresh: Sample<T>, spend: impl FnOnce() -> bool) -> bool {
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

impl<T> Sample<T> {
    fn approval(&self, since: Instant) -> Option<Approval> {
        let view = self.view;
        let health = view.session.health;
        (self.enabled
            && view.wanted
            && !view.manually_stopped
            && self.profile.is_some()
            && self.install == Some(Availability::Ready)
            && self.now.saturating_duration_since(since) < WAIT
            && view.state == State::Active
            && view.generation != 0
            && view.last_success_generation == view.generation
            && view.recent
            && health.network == view.checks.network
            && health.proof.is_some_and(|at| {
                at >= since
                    && at <= self.now
                    && !health.last_check.is_some_and(|check| {
                        check.at >= at && check.outcome != routeleap::routing::Outcome::Verified
                    })
            })
            && view.session.dns_ready
            && self.policy == DiscordPolicy::Applied)
            .then_some(Approval {
                since,
                generation: view.generation,
                network: health.network,
            })
    }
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Work {
    Inspect,
    Enable,
    Launch(Approval),
}

enum Report {
    Inspected(Availability),
    Verified(discord_install::Registration),
    Enable(Availability),
    Launch(Approval, Result<discord_install::Prepared, Availability>),
}

impl Work {
    fn run(self) -> Report {
        let result = discord_install::prepare();
        if let Self::Launch(approval) = self {
            return Report::Launch(approval, result);
        }
        if self == Self::Enable {
            return Report::Enable(result.err().unwrap_or(Availability::Ready));
        }
        // Never pin the application while waiting for connectivity.
        match result {
            Ok(prepared) => Report::Verified(prepared.registration),
            Err(status) => Report::Inspected(status),
        }
    }
}

// The posted message is only a wakeup. A single bounded channel owns each
// result, including its file pins. Never join a thread from the message loop.
struct Check {
    started: Option<Instant>,
    cancelled: bool,
    receiver: Receiver<(Instant, Report)>,
}

impl Check {
    fn start(hwnd: HWND, work: Work) -> io::Result<Self> {
        let (sender, receiver) = sync_channel(1);
        let window = hwnd as usize;
        let started = Some(Instant::now());
        std::thread::Builder::new().spawn(move || {
            let report = work.run();
            if sender.send((Instant::now(), report)).is_ok() {
                unsafe { PostMessageW(window as HWND, CHECKED, 0, 0); }
            }
        })?;
        Ok(Self { started, cancelled: false, receiver })
    }

    fn poll(slot: &mut Option<Self>, now: Instant) -> Option<(Instant, Report)> {
        let task = slot.as_mut()?;
        let result = task.receiver.try_recv();
        let timeout = task.started.is_none_or(|at| now.saturating_duration_since(at) >= CHECK_LIMIT);
        if matches!(result, Err(TryRecvError::Empty)) {
            // Fail closed but reserve the slot until the OS call actually returns.
            if !timeout { return None; }
            task.started.take()?;
            return Some((now, Report::Inspected(Availability::Unknown)));
        }
        let cancelled = task.cancelled;
        *slot = None;
        match result {
            Ok((at, report)) if !timeout => {
                if cancelled || now.saturating_duration_since(at) >= DISPATCH_LIMIT {
                    let status = match report {
                        Report::Launch(_, result) => result.err().unwrap_or(Availability::Ready),
                        Report::Verified(_) => Availability::Ready,
                        Report::Inspected(status) | Report::Enable(status) => status,
                    };
                    Some((at, Report::Inspected(status)))
                } else {
                    Some((at, report))
                }
            }
            _ => Some((now, Report::Inspected(Availability::Unknown))),
        }
    }
}

pub(super) struct Coordinator {
    pub(super) enabled: Cell<bool>,
    startup: Cell<bool>,
    install: Cell<Option<Availability>>,
    checking: RefCell<Option<Check>>,
    controller: RefCell<Controller<profiles::Target>>,
    logon: Cell<Option<Logon>>,
    watch: RefCell<Option<Watch>>,
    registration: RefCell<Option<discord_install::Registration>>,
    disabled_here: Cell<bool>,
    save_failed: Cell<bool>,
}

impl Coordinator {
    pub(super) fn new(enabled: bool) -> Self {
        Self {
            enabled: Cell::new(enabled),
            startup: Cell::new(false),
            install: Cell::default(),
            checking: RefCell::default(),
            controller: RefCell::new(Controller::new()),
            logon: Cell::default(),
            watch: RefCell::default(),
            disabled_here: Cell::default(),
            registration: RefCell::default(),
            save_failed: Cell::default(),
        }
    }


    pub(super) fn cancel(&self) {
        if let Some(check) = self.checking.borrow_mut().as_mut() { check.cancelled = true; }
        self.controller.borrow_mut().cancel();
        self.release();
    }

    fn release(&self) {
        self.watch.take();
        self.logon.set(None);
        if self.registration.take().is_some() {
            routeleap::routing::set_discord_installation(None);
        }
    }

    fn register(&self, verified: discord_install::Registration) {
        routeleap::routing::set_discord_installation(Some(verified.ids));
        self.registration.replace(Some(verified));
    }

    fn check(&self, hwnd: HWND, work: Work) {
        let mut slot = self.checking.borrow_mut();
        if slot.is_some() { return; }
        if !matches!(work, Work::Launch(_)) { self.install.set(None); }
        match Check::start(hwnd, work) {
            Ok(task) => *slot = Some(task),
            Err(_) => self.install.set(Some(Availability::Unknown)),
        }
    }

    pub(super) unsafe fn recheck(&self, hwnd: HWND, app: &App, startup: bool) {
        if !startup { self.cancel(); }
        self.startup.set(startup);
        self.check(hwnd, Work::Inspect);
        unsafe { self.render(hwnd, app); }
    }

    pub(super) unsafe fn login(&self, hwnd: HWND, app: &App) {
        if !self.enabled.get() || !crate::daily::startup(None).unwrap_or(false) { return; }
        let Some(id) = logon::take() else { return };
        self.startup.set(true);
        self.logon.set(Some(id));
        self.schedule(hwnd, app);
        unsafe { self.render(hwnd, app); }
    }

    fn schedule(&self, hwnd: HWND, app: &App) {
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
            self.watch.replace(Some(watch));
            self.check(hwnd, Work::Inspect);
        }
    }

    fn sample(&self, app: &App) -> Sample<profiles::Target> {
        let (view, profile) = app.engine.borrow().current();
        Sample { now: Instant::now(), view, profile, enabled: self.enabled.get() && self.startup.get()
                && !app.restoring.get() && !app.emergency_pending.get(),
            install: if OPENED.get() { Some(Availability::Running) } else { self.install.get() },
            policy: view.session.discord_policy_current() }
    }

    fn permit(&self, hwnd: HWND, app: &App, expected: Approval, checked: Instant,
        prepared: &discord_install::Prepared) -> bool {
        let Some(login) = self.logon.get() else { return false };
        if !crate::daily::startup(None).unwrap_or(false) || !profiles::PanelPreferences::load().discord_startup
            || !login.is_current() { self.cancel(); return false; }
        let Ok(intent) = profiles::saved() else { return false; };
        let Some(target) = self.controller.borrow_mut().dispatch_target(intent.target, intent.hold) else {
            return false;
        };
        if let Err(error) = profiles::target_ready(target) {
            if !matches!(error.raw_os_error(), Some(32 | 33))
                && !matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::NotFound
                )
            {
                self.controller
                    .borrow_mut()
                    .finish(Progress::MissingProfile);
            }
            return false;
        }
        if let Err(status) = discord_install::still_closed() {
            self.install.set(Some(status));
            self.controller
                .borrow_mut()
                .finish(Progress::Skipped(status));
            return false;
        }
        // Signature checks can finish after the user clicked Stop. Let the
        // normal message loop process outstanding commands before spending.
        let input = QS_HOTKEY | QS_MOUSEBUTTON | QS_KEY;
        unsafe {
            let mut msg = MSG::default();
            if GetQueueStatus(input) >> 16 != 0
                || PeekMessageW(&mut msg, hwnd, WM_COMMAND, WM_COMMAND, PM_NOREMOVE) != 0
                || PeekMessageW(&mut msg, hwnd, EVENT, EVENT, PM_NOREMOVE) != 0
            {
                return false;
            }
        }
        let fresh = self.sample(app);
        if fresh.profile.is_some_and(|profile| profile != target) {
            self.controller.borrow_mut().finish(Progress::Changed);
            return false;
        }
        if !expected.timely(checked, fresh.now) || !prepared.registration.unchanged() {
            return false;
        }
        self.controller.borrow_mut().commit(expected, fresh, || {
            login.spend(
                target,
                || expected.timely(checked, Instant::now()),
                || {
                    if unsafe { GetQueueStatus(input) } >> 16 != 0 {
                        return false;
                    }
                    // Spending the volatile ticket is an OS call. A lease may expire
                    // or the worker may begin draining before that call returns.
                    let last = self.sample(app);
                    last.profile == Some(target)
                        && last.approval(expected.since) == Some(expected)
                        && prepared.registration.unchanged()
                },
            )
        })
    }

    pub(super) unsafe fn tick(&self, hwnd: HWND, app: &App) {
        let before = self.controller.borrow().progress;
        let report = Check::poll(&mut self.checking.borrow_mut(), Instant::now());
        let complete = report.is_some();
        let mut launch = None;
        if let Some((at, result)) = report {
            match result {
                Report::Inspected(status) => self.install.set(Some(status)),
                Report::Verified(verified) => {
                    self.install.set(Some(Availability::Ready));
                    if before == Progress::Waiting {
                        self.register(verified);
                    }
                }
                Report::Enable(status) => {
                    self.install.set(Some(status));
                    self.startup.set(crate::daily::startup(None).unwrap_or(false));
                    if !self.enabled.get() && self.usable() && !app.restoring.get()
                        && !app.emergency_pending.get() && at.elapsed() < DISPATCH_LIMIT {
                        self.save(app, true);
                    }
                }
                Report::Launch(expected, result) => {
                    if let Err(issue) = &result { self.install.set(Some(*issue)); }
                    if before == Progress::Waiting {
                        match result {
                            Ok(prepared)
                                if self
                                    .registration
                                    .borrow()
                                    .as_ref()
                                    .is_none_or(|r| r.ids != prepared.registration.ids) =>
                            {
                                // An update changed the exact image. The old worker
                                // acknowledgment cannot authorize this installation.
                                self.register(prepared.registration);
                            }
                            other => launch = Some((expected, at, other)),
                        }
                    }
                }
            }
        }
        if before == Progress::Waiting {
            if self.install.get() == Some(Availability::Ready)
                && self
                    .registration
                    .borrow()
                    .as_ref()
                    .is_none_or(|r| !r.unchanged())
            {
                self.check(hwnd, Work::Inspect);
            }
            let decision = self.controller.borrow_mut().decision(self.sample(app));
            if let Some(approval) = decision {
                if let Some((expected, at, result)) = launch {
                    if approval == expected
                        && discord_install::launch(result, |verified| {
                            self.permit(hwnd, app, expected, at, verified)
                        })
                        .is_err()
                        && self.controller.borrow().progress == Progress::Requested
                    {
                        self.controller.borrow_mut().finish(Progress::Failed);
                    }
                } else {
                    self.check(hwnd, Work::Launch(approval));
                }
            }
            if self.controller.borrow().pending.is_none() {
                self.release();
            }
        }
        if complete || before != self.controller.borrow().progress { unsafe { self.render(hwnd, app); } }
    }

    fn save(&self, app: &App, enable: bool) {
        let saved = preferences::persist(app, Some(enable)).is_ok();
        self.save_failed.set(!saved);
        if saved {
            self.enabled.set(enable);
            self.disabled_here.set(!enable);
        }
    }

    pub(super) unsafe fn command(&self, hwnd: HWND, app: &App, id: usize) {
        let startup = crate::daily::startup(None).unwrap_or(false);
        if id == DISCORD_CHECK {
            unsafe {
                self.recheck(hwnd, app, startup);
            }
        } else if self.enabled.get() {
            self.cancel();
            self.save(app, false);
        } else {
            self.startup.set(startup);
            if self.usable() { self.check(hwnd, Work::Enable); }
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
            let show = settings && (self.enabled.get() || self.checking.borrow().is_some()
                || !matches!(self.install.get(), None | Some(Availability::Absent)));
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
            text(retry, tr("Tekrar kontrol et", "Check again"));
            EnableWindow(retry, self.checking.borrow().is_none().into());
            text(GetDlgItem(hwnd, DISCORD_NOTE as _), self.note());
        }
    }
}
