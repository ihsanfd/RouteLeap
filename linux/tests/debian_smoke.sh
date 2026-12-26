#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# User-space compatibility only. No devices, host bus or network administration.
set -euo pipefail
cd "$(dirname "$0")/.."
test -n "$GITHUB_ACTIONS"
deb=(dist/*.deb)
test "${#deb[@]}" = 1
docker run --rm -i --cap-drop NET_RAW --memory 2g --cpus 2 \
    --mount "type=bind,source=$PWD/${deb[0]},target=/tmp/routeleap.deb,readonly" \
    --env DEBIAN_FRONTEND=noninteractive debian:13-slim bash -eus <<'CONTAINER'
apt-get update -qq
apt-get install --no-install-recommends -qq -y /tmp/routeleap.deb fonts-dejavu-core libbpf1
test "$(dpkg --print-architecture)" = amd64
cd /tmp
/usr/bin/python3 -IB - <<'PY'
import sys
sys.path.insert(0, '/usr/lib/routeleap')
from routeleap import upgrade
upgrade.smoke(upgrade.CURRENT)
print("PASS: Debian 13 amd64 package, unprivileged offscreen Qt, CLI and Rust policy")
PY
apt-get remove -qq -y routeleap
test ! -e /usr/lib/routeleap
CONTAINER
