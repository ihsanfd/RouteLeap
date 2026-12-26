# SPDX-License-Identifier: AGPL-3.0-only
"""Real X11 input and rendering. Use desktop_live.sh, never an existing display."""
import contextlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

BIN = '/usr/bin/routeleap'
APP = Path('/usr/lib/routeleap')
HOST = 'sample.example.org'


def require(ok, message):
    if not ok:
        raise AssertionError(message)


def private_display():
    home = Path.home()
    require(os.getuid() == os.geteuid() != 0 and
            re.fullmatch(r'/tmp/routeleap-x11\.[A-Za-z0-9]{8}', str(home)) and
            home.stat().st_uid == os.getuid() and not home.stat().st_mode & 0o077 and
            os.environ.get('XDG_RUNTIME_DIR') == str(home / 'run') and
            os.environ.get('XDG_CONFIG_HOME') == str(home / 'config') and
            os.environ.get('DBUS_SESSION_BUS_ADDRESS', '').startswith('unix:') and
            Path(os.environ['XAUTHORITY']).resolve().is_relative_to(home) and
            os.environ.get('QT_QPA_PLATFORM') == 'xcb' and
            re.fullmatch(r':[0-9]+', os.environ.get('DISPLAY', '')),
            'Use an isolated, unprivileged desktop_live.sh session')


def x(*args, optional=False):
    p = subprocess.run(['/usr/bin/xdotool', *map(str, args)], stdin=subprocess.DEVNULL,
                       capture_output=True, text=True, timeout=5)
    if p.returncode and not optional:
        raise AssertionError(f'xdotool {args[0]} failed: {p.stderr[:200]}')
    return p.stdout.strip()


def wait(check, step, timeout=6):
    end = time.monotonic() + timeout
    while True:
        app.processEvents()
        if check():
            return
        if time.monotonic() >= end:
            raise AssertionError('Desktop timeout: ' + step)
        time.sleep(.025)


def key(sequence):
    x('key', '--clearmodifiers', sequence)


def active(wid):
    return x('getactivewindow', optional=True) == str(wid)


def focus(wid):
    x('windowactivate', wid)
    wait(lambda: active(wid), 'Openbox activation')


def click(widget, point=None):
    require(widget.isEnabled() and widget.isVisible(), 'Hidden or disabled control')
    point = widget.rect().center() if point is None else point
    require(widget.visibleRegion().contains(point), 'Clipped control')
    pos = widget.mapToGlobal(point)
    require(app.primaryScreen().geometry().contains(pos), 'Control outside Xvfb screen')
    require(active(int(widget.window().winId())), 'Unexpected foreground application')
    x('mousemove', pos.x(), pos.y(), 'click', '1')
    app.processEvents()


def capture(window):
    wait(lambda: window.windowHandle().isExposed() and window.isActiveWindow(), 'visible X11 panel')
    app.processEvents()
    screen = app.primaryScreen()
    require(screen.geometry().contains(window.frameGeometry()), 'Window larger than the X11 desktop')
    pixels = screen.grabWindow(int(window.winId())).toImage()
    require(not pixels.isNull() and pixels.size() == window.size(), 'Missing native window pixels')
    colors = {pixels.pixel(x, y) for x in range(0, pixels.width(), 9) for y in range(0, pixels.height(), 9)}
    require(len(colors) > 16, 'Window appears blank')
    return pixels


@contextlib.contextmanager
def process(*argv):
    child = subprocess.Popen(argv, stdin=subprocess.DEVNULL)
    try:
        yield child
    finally:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=4)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=2)


def relaunch():
    require(subprocess.run([BIN], timeout=8, stdin=subprocess.DEVNULL).returncode == 0,
            'Second launcher did not return successfully')


def launcher():
    # No tray owner yet. The actual installed launcher must exit on Alt+F4.
    require(not W.QSystemTrayIcon.isSystemTrayAvailable(), 'Expected an empty desktop')
    def stop(expected):
        result = subprocess.run([BIN, '--emergency-stop'], timeout=6, stdin=subprocess.DEVNULL,
                                capture_output=True, text=True)
        require(result.returncode == expected, 'Unexpected emergency command response')
        if not expected:
            require('No active RouteLeap connection' in result.stdout, 'Unexpected connection state')

    action = Path('/usr/share/applications/routeleap.desktop').read_text()
    require('[Desktop Action EmergencyStop]' in action and 'Exec=' + BIN + ' --emergency-stop' in action,
            'Desktop emergency action missing')
    stop(3)
    with process(BIN) as first:
        def visible():
            require(first.poll() is None, 'Packaged launcher exited prematurely')
            return x('search', '--all', '--onlyvisible', '--pid', first.pid,
                     '--name', '^RouteLeap .*Linux', optional=True).splitlines()
        wait(lambda: len(visible()) == 1, 'packaged window')
        wid = visible()[0]
        focus(wid)
        x('windowminimize', wid)
        wait(lambda: not visible(), 'window minimization')
        stop(0)
        require(not visible(), 'Idle stop command raised a hidden panel')
        relaunch()
        wait(lambda: visible() == [wid], 'single instance restore after a second launch')
        focus(wid)
        key('alt+F4')
        require(first.wait(timeout=6) == 0, 'Window did not quit without a tray')
    stop(3)
    print('PASS: packaged emergency action handled a minimized idle panel; no new panel on absent session', flush=True)
    print('PASS: installed /usr/bin/routeleap, X11 minimize, same-window restore and normal close', flush=True)


def controls(use_tray):
    from routeleap import gui, preferences, vault
    from routeleap.client import Session
    require(Path(gui.__file__).resolve().is_relative_to(APP), 'Unexpected source package')
    owner = preferences.PanelInstance()
    require(owner.claim(), 'Launcher did not release its desktop lock')
    panel = gui.Panel(Session())
    try:
        panel.show()
        owner.bind(panel.restore)
        wait(lambda: panel.isVisible() and panel.windowHandle().isExposed(), 'installed panel')
        focus(int(panel.winId()))
        require(panel.config['language'] == 'en' and panel.tabs.tabText(0) == 'Sites' and
                panel.connect_button.isEnabled() and not panel.auto_check.isChecked(),
                'Unexpected initial desktop state')
        require(not panel.path.exists() and panel.path.is_relative_to(Path.home()), 'Non-private profile')
        capture(panel)
        click(panel.entry)
        wait(panel.entry.hasFocus, 'text field focus')
        x('type', '--clearmodifiers', '--delay', '12', HOST)
        wait(lambda: panel.entry.text() == HOST, 'keyboard text')
        key('Tab')
        wait(panel.mode.hasFocus, 'Tab to mode selector')
        key('Down')
        wait(lambda: panel.mode.currentText() == 'Direct', 'keyboard mode selection')
        key('shift+Tab')
        wait(panel.entry.hasFocus, 'reverse keyboard focus')
        key('Return')
        wait(lambda: panel.rules.rowCount() == 1 and panel.entry.text() == '', 'save encrypted rule')
        require(panel.rules.item(0, 0).text() == HOST and panel.rules.item(0, 1).text() == 'Direct',
                'Rule table disagrees with keyboard entry')
        english = capture(panel)
        click(panel.lang)
        wait(lambda: panel.tabs.tabText(0) == 'Siteler', 'language change')
        require(panel.rules.item(0, 1).text() == 'Doğrudan' and panel.entry.accessibleName() ==
                'Alan adı veya genel IPv4 adresi', 'Turkish accessible names or existing rows missing')
        require(capture(panel) != english, 'Translation did not repaint')
        click(panel.game, C.QPoint(8, panel.game.height() // 2))
        wait(lambda: panel.config['game'] and not panel.app_mode.isEnabled(), 'Game mode')
        bar = panel.tabs.tabBar()
        click(bar, bar.tabRect(1).center())
        wait(lambda: panel.tabs.currentIndex() == 1, 'Applications tab')
        require(not panel.launch.isEnabled() and panel.pick_app.isEnabled(), 'Unsafe offline app controls')
        click(bar, bar.tabRect(4).center())
        wait(lambda: panel.tabs.currentIndex() == 4 and panel.night.isVisible(), 'Settings tab')
        light = capture(panel)
        click(panel.night, C.QPoint(8, panel.night.height() // 2))
        wait(lambda: panel.config['dark'], 'dark theme')
        wait(lambda: app.primaryScreen().grabWindow(int(panel.winId())).toImage().pixel(4, 4)
             != light.pixel(4, 4), 'dark background painted by X11')
        require(capture(panel) != light and not panel.config['auto_check'], 'Unexpected display state')
        require(not panel.session.child and panel.status['state'] == 'offline', 'Unexpected network helper')
        require(HOST.encode() not in panel.path.read_bytes() and panel.path.stat().st_mode & 0o777 == 0o600,
                'Saved settings are not private')
        print('PASS: native X11 rendering, XTest input, Turkish and English, Game mode, dark theme', flush=True)
        if use_tray:
            require(panel.tray is not None and panel.tray.isVisible(), 'Missing system tray icon')
            key('alt+F4')
            wait(lambda: not panel.isVisible(), 'hide to XEmbed tray')
            require(not panel.closed, 'Tray close ended the session')
            relaunch()
            wait(lambda: panel.isVisible() and panel.windowHandle().isExposed(), 'launcher restore from tray')
            require(not panel.closed and panel.config['dark'], 'Tray lost panel state')
            print('PASS: X11 tray close preserved the panel and a second launcher restored it', flush=True)
    finally:
        panel.quitting = True
        panel.close()
        owner.close()
        app.processEvents()
    vault._existing.cache_clear()
    reopened = gui.Panel(Session(), enable_tray=False)
    try:
        reopened.show()
        wait(lambda: reopened.windowHandle().isExposed(), 'reopened panel')
        require(not reopened.readonly and reopened.config['language'] == 'tr' and
                reopened.game.isChecked() and reopened.night.isChecked() and
                reopened.config['rules'] == [dict(target=HOST, mode='direct')],
                'Secret Service reload did not restore the encrypted settings')
        print('PASS: desktop Secret Service unlocked the saved preferences after key-cache eviction', flush=True)
    finally:
        reopened.close()


if __name__ == '__main__':
    private_display()
    sys.path.insert(0, str(APP))
    from PyQt5 import QtCore as C, QtWidgets as W
    W.QApplication.setAttribute(C.Qt.AA_EnableHighDpiScaling, True)
    W.QApplication.setAttribute(C.Qt.AA_UseHighDpiPixmaps, True)
    app = W.QApplication(['RouteLeap'])
    app.setStyle('Fusion')
    app.setApplicationName('RouteLeap')
    app.setQuitOnLastWindowClosed(False)
    require(app.platformName() == 'xcb', 'Expected real Qt X11 backend')
    wait(lambda: x('get_desktop', optional=True).isdigit(), 'Openbox desktop initialization')
    launcher()
    tray = shutil.which('trayer')
    if tray:
        with process(tray, '--edge', 'top', '--align', 'right', '--widthtype', 'request', '--height', '32') as host:
            wait(lambda: host.poll() is None and W.QSystemTrayIcon.isSystemTrayAvailable(), 'tray owner')
            controls(True)
    else:
        print('SKIP: trayer missing, running desktop controls without a tray', flush=True)
        controls(False)
