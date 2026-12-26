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
desktop-file-validate /usr/share/applications/routeleap.desktop
/usr/bin/python3 -IB - <<'PY'
import sys, tempfile, os
sys.path.insert(0, "/usr/lib/routeleap")
from routeleap import gui
from routeleap.client import Session
with tempfile.TemporaryDirectory() as td:
    os.environ['XDG_CONFIG_HOME'] = td
    app = gui.W.QApplication(['routeleap'])
    window = gui.Panel(Session())
    window.show()
    app.processEvents()
    assert window.isVisible() and window.status['state']=='offline'
    window.grab().save(os.path.join(td, "window.png"))
    window.quit()
print("PASS: installed panel and real Session, offline startup")
PY
sudo unshare --net --mount --propagation private /usr/bin/python3 -IB tests/integration.py --domains --auto --apps --desktop
sudo apt-get remove -y routeleap
test ! -e /usr/lib/routeleap
test ! -e /usr/bin/routeleap
(cd dist && sha256sum --check SHA256SUMS && cat SHA256SUMS)
