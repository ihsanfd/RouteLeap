# SPDX-License-Identifier: AGPL-3.0-only
"""Desktop intent and session reports. The authorized helper handles network retries."""
import hashlib
import re
import subprocess
import time

from . import preferences, discord_login

# Store only timestamps and known codes. Never persist a free-form helper message.
CODES = frozenset(('connect', 'login', 'ready', 'verified', 'peer_dns', 'network',
                   'tunnel', 'try_now', 'disconnect', 'quit', 'emergency',
                   'authorization', 'helper_exit', 'profile', 'shutdown'))
LIMIT = 192


def valid_history(history):
    return (type(history) is list and len(history) <= LIMIT
            and all(type(row) is list and len(row) == 2
                    and type(row[0]) is int and 0 <= row[0] < 2**40
                    and type(row[1]) is str and row[1] in CODES for row in history))


def valid_request(request):
    # None denotes migration of an existing opt-in. An empty string means stop.
    return request is None or type(request) is str and (
        request == '' or bool(re.fullmatch('[a-f0-9]{64}', request)))


def fingerprint(slot, path, content):
    """Bind the exact validated text sent to the helper and its source."""
    location = 'slot-' + str(slot) if slot >= 0 else 'file-' + path
    return hashlib.sha256((location + '\0' + content).encode('utf-8')).hexdigest()


class Reconnect:
    def setup_intent(self):
        self.resume_requested = False
        self.action_needed = False
        self.discord_pending = None
        self.login_handled = False
        self.recovery_since = None
        self.notified = False
        self.shutting_down = False
        self.retry_at = None

    def record(self, code):
        if code not in CODES:
            return
        rows = self.config['session_events']
        if rows and rows[-1][1] == code:
            return
        rows.append([int(time.time()), code])
        del rows[:-LIMIT]
        if not self.readonly and self.config.get('_vault') and not self.cache_timer.isActive():
            self.cache_timer.start(2500)

    def recent_events(self):
        return '\n'.join(time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(stamp))
                         + '   ' + code for stamp, code in self.config['session_events'][-12:])

    def recovery_summary(self):
        t = self.t
        errors = {
            'peer_dns': t('Peer DNS unavailable', 'Sunucu DNS yanıtı yok'),
            'network': t('Route unavailable', 'Ağ yolu kullanılamıyor'),
            'tunnel': t('Peer not responding', 'Sunucudan yanıt yok'),
            'authorization': t('Authorization required', 'Yetki gerekiyor'),
            'helper_exit': t('Helper stopped', 'Yardımcı durdu'),
            'profile': t('Profile or setup', 'Profil veya kurulum'),
        }
        def latest(codes):
            for stamp, code in reversed(self.config['session_events']):
                if code in codes:
                    return time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(stamp)) + ' ' + codes[code]
            return '—'
        error = latest(errors)
        success = latest({'verified': t('Tunnel verified', 'Tünel doğrulandı'),
                          'ready': t('Local interface ready', 'Yerel arayüz hazır')})
        retry = '—'
        if self.retry_at is not None and self.status['state'] == 'retrying':
            seconds = max(0, int(self.retry_at - time.monotonic() + .999))
            retry = t(f'{seconds} s', f'{seconds} sn')
        return t(f'Last error · {error}     Next retry · {retry}\nLast success · {success}',
                 f'Son hata · {error}     Sonraki deneme · {retry}\nSon başarı · {success}')

    def cancel_request(self, reason):
        """Do not infer a user decision from worker exit or desktop shutdown."""
        self.discord_pending = None
        self.login_handled = True
        self.resume_requested = self.action_needed = self.notified = False
        self.recovery_since = self.retry_at = None
        if self.config['last_request'] == '' or (self.config['last_request'] is None
                and (not preferences.login_connect() or
                     self.config['active'] < 0 and not self.config['profile'])):
            return
        self.record(reason)
        if not self.readonly and self.save(last_request=''):
            return
        # If an encrypted write failed, prevent replay of a positive request.
        # Downgrade only our own --login entry, never a foreign file.
        self.config['last_request'] = ''
        if preferences.login_connect():
            try:
                preferences.startup(True, connect=False)
                self.connect_login.setChecked(False)
            except (OSError, ValueError):
                self.log(self.t('Stop not saved. Disable desktop autostart before signing in again.',
                                'Durdurma kaydedilemedi. Sonraki oturumdan önce otomatik başlatmayı kapatın.'), True)
                return
        self.log(self.t('Stopped. Could not save the decision. Check your keyring and startup settings.',
                        'Durduruldu. Karar kaydedilemedi. Anahtarlığı ve başlangıç ayarlarını kontrol edin.'), True)

    def confirm_profile(self, content, *, resume):
        identity = fingerprint(self.config['active'], self.config['profile'], content)
        requested = self.config['last_request']
        if resume and requested is not None and requested != identity:
            raise ValueError(self.t('Profile changed. Check your selection and connect manually.',
                                    'Profil değişmiş. Seçiminizi kontrol edip elle bağlanın.'))
        self.record('login' if resume else 'connect')
        if not self.save(last_request=identity):
            raise ValueError(self.t('Cannot save connection request. Check your settings.',
                                    'Bağlantı isteği kaydedilemedi. Ayarlarınızı kontrol edin.'))

    def begin_connection(self, *, resume=False):
        if (self.closed or self.upgrading or self.shutting_down or self.cleanup_task
                or self.status['state'] != 'offline'):
            return
        self.discord_pending = None
        self.login_handled = True
        previous = self.config["last_request"]
        try:
            self.session.options = preferences.options(self.config)
            idx = self.config['active']
            self.session.managed = self.config['slots'][idx]['text'] if idx >= 0 else None
            self.session.confirm_profile = lambda text: self.confirm_profile(text, resume=resume)
            self.session.connect(self.config['profile'], self.config['rules'],
                                 self.config['app_mode'], self.config['game'])
        except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
            self.record('profile')
            self.action_needed = True
            self.log(str(exc) if isinstance(exc, ValueError) else
                     self.t('Check your profile and desktop dependencies.',
                            'Profilinizi ve masaüstü bileşenlerini denetleyin.'), True)
            self.render()
            return
        finally:
            self.session.confirm_profile = None
            self.session.managed = None
        self.action_needed = False
        self.resume_requested = True
        if resume and previous and previous == self.config['last_request']:
            discord_login.arm(self, previous)
        self.status = {'state': 'connecting'}
        self.render()

    def try_now(self):
        if self.closed or self.upgrading or self.shutting_down:
            return
        if self.status['state'] == 'retrying' and self.resume_requested:
            if self.call(self.session.try_now):
                self.record('try_now')
                self.try_button.setEnabled(False)

    def notify_change(self, text):
        self.log(text, True)
        if self.tray:
            self.tray.showMessage('RouteLeap', text)

    def track_session(self, event):
        state = event['state']
        self.retry_at = None
        if state == 'retrying':
            reason = event.get('reason')
            self.record(reason if reason in ('tunnel', 'peer_dns', 'network') else 'network')
            if self.recovery_since is None:
                self.recovery_since = time.monotonic()
            self.retry_at = time.monotonic() + max(0, min(60, int(event.get('retry_in', 0))))
        elif state == 'ready':
            self.record('verified' if event.get('verified') else 'ready')
            if self.notified and self.tray:
                self.tray.showMessage('RouteLeap', self.t('Network interface ready again.',
                                                          'Ağ arayüzü yeniden hazır.'))
            self.notified = False
            self.recovery_since = None
        elif state == 'offline' and self.resume_requested:
            self.discord_pending = None
            # Authentication failure and process exit need user attention.
            # Never start another privileged process in an unattended retry loop.
            self.resume_requested = self.notified = False
            self.recovery_since = None
            self.action_needed = True
            if self.session.authorization_cancelled is True:
                self.cancel_request('disconnect')
                return
            self.record('helper_exit' if self.session.approved else 'authorization')
            self.notify_change(self.t('Session ended. Check Connection Doctor before reconnecting.',
                                      'Oturum sona erdi. Tekrar bağlanmadan önce Bağlantı Doktoru’nu kontrol edin.'))

    def refresh_retry(self):
        if self.status['state'] != 'retrying' or self.retry_at is None:
            return
        now = time.monotonic()
        seconds = max(0, int(self.retry_at - now + .999))
        caption = self.name('retrying') if self.status.get('reason') == 'tunnel' else self.name('waiting')
        self.state.setText(caption + self.t(f' · {seconds} s', f' · {seconds} sn'))
        self.report_line.setText(self.recovery_summary())
        if self.tray:
            self.tray.setToolTip('RouteLeap · ' + self.state.text())
        if not self.notified and self.recovery_since is not None and now - self.recovery_since >= 60:
            self.notified = True
            self.notify_change(self.t('Connection interrupted. RouteLeap is still trying.',
                                      'Bağlantı kesildi. RouteLeap yeniden denemeye devam ediyor.'))
