#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
set -euo pipefail
cd "$(dirname "$0")/.."
export QT_QPA_PLATFORM=offscreen PYTHONDONTWRITEBYTECODE=1
rustc --edition=2021 --test engine/policy.rs -o "$RUNNER_TEMP/routeleap-policy-tests"
"$RUNNER_TEMP/routeleap-policy-tests"
/usr/bin/python3 -B -m unittest discover -s tests -v
export SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)"
sh packaging/build.sh
sudo apt-get install --no-install-recommends -y ./dist/*.deb
routeleap --version
if [[ ${GITHUB_ACTIONS:-} == true ]]; then
  sudo bash tests/repair40.sh
fi
test "$(id -u)" != 0
test "$(echo 'tunnel 1.1.1.1 1.1.1.1=manual' | /usr/lib/routeleap/policy)" = tunnel
desktop-file-validate /usr/share/applications/routeleap.desktop
if [[ ${GITHUB_ACTIONS:-} == true ]]; then
  # A headless hosted VM may have no logind session, unlike a desktop.
  export XDG_RUNTIME_DIR="/run/user/$(id -u)"
  sudo systemctl start "user@$(id -u).service"
  export DBUS_SESSION_BUS_ADDRESS="unix:path=$XDG_RUNTIME_DIR/bus"
  systemctl --user daemon-reload
  /usr/bin/python3 -IB tests/scope.py
fi
/usr/bin/python3 -IB - <<'PY'
import sys, tempfile, os
sys.path.insert(0, "/usr/lib/routeleap")
from routeleap import gui
from routeleap.client import Session
with tempfile.TemporaryDirectory() as td:
    os.environ['XDG_CONFIG_HOME'] = td
    app = gui.W.QApplication(['routeleap'])
    window = gui.Panel(Session())
    # Supply each locale directly without writing any desktop preferences.
    window.show()
    app.processEvents()
    assert window.isVisible() and window.status['state']=='offline'
    for language in ("en", "tr"):
        window.config['language'] = language
        window.translate()
        window.hint()
        app.processEvents()
        assert window.grab().save(f"dist/RouteLeap-Linux-{language}.png")
    window.quit()
print("PASS: installed panel and real Session, offline startup")
PY
dbus-run-session -- bash tests/keyring.sh
if [[ ${GITHUB_ACTIONS:-} == true ]]; then
  bash tests/desktop_live.sh
  bash tests/wayland.sh
  # Third-party availability is an observation outside the isolated network.
  /usr/bin/python3 -IB tests/service_smoke.py --public-get || {
    [[ $? == 1 ]] || exit 1
    echo "::warning::At least one public service could not be confirmed from this runner"
  }
fi
sudo unshare --net --mount --propagation private /usr/bin/python3 -IB tests/diagnostics_integration.py
sudo unshare --net --mount --propagation private /usr/bin/python3 -IB tests/dns_integration.py
sudo unshare --net --mount --propagation private /usr/bin/python3 -IB tests/evidence_integration.py
if [[ ${GITHUB_ACTIONS:-} == true ]]; then
  sudo unshare --net --mount --propagation private /usr/bin/python3 -IB tests/association_integration.py
fi
crash=()
if [[ ${GITHUB_ACTIONS:-} == true ]]; then
  crash=(--crash)
fi
sudo unshare --net --mount --propagation private /usr/bin/python3 -IB tests/integration.py --domains --auto --apps --desktop "${crash[@]}"
if [[ ${GITHUB_ACTIONS:-} == true ]]; then
  systemctl --user stop routeleap.slice routeleapdirect.slice
fi
sudo bash tests/upgrade_integration.sh dist/*.deb
sudo apt-get remove -y routeleap
test ! -e /usr/lib/routeleap
test ! -e /usr/lib/routeleap-repair
test ! -e /usr/sbin/routeleap-repair
test ! -e /usr/bin/routeleap
(cd dist && sha256sum --check SHA256SUMS && cat SHA256SUMS)
