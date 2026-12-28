#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
set -eu
umask 022
cd "$(dirname "$0")/.."
[ "$(dpkg --print-architecture)" = amd64 ]
[ -f ../src/client_hello.rs ] && [ -f ../LICENSE ] || { echo 'Build from the RouteLeap Linux branch'; exit 1; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
dest="$tmp/pkg"
app="$dest/usr/lib/routeleap"
mkdir -p "$app/routeleap" "$dest/DEBIAN" dist
rustc --edition=2021 -C opt-level=2 -C strip=symbols engine/policy.rs -o "$app/policy"
/usr/bin/clang-18 -target bpf -D__TARGET_ARCH_x86 -O2 -g -Wall -Werror \
    -fdebug-prefix-map="$PWD"=/usr/src/routeleap/linux -I/usr/include/x86_64-linux-gnu \
    -c engine/identity.bpf.c -o "$app/identity.bpf.o"
install -m644 routeleap/*.py "$app/routeleap/"
install -m644 ../src/public-suffixes.txt "$app/routeleap/"
install -Dm755 packaging/recover "$app/recover"
install -Dm755 packaging/upgrade "$app/upgrade"
install -Dm644 packaging/routeleapdirect.slice "$dest/usr/lib/systemd/user/routeleapdirect.slice"
install -Dm755 packaging/helper "$app/helper"
install -Dm755 packaging/routeleap "$dest/usr/bin/routeleap"
install -Dm644 packaging/routeleap.desktop "$dest/usr/share/applications/routeleap.desktop"
install -Dm644 packaging/routeleap.svg "$dest/usr/share/icons/hicolor/scalable/apps/routeleap.svg"
install -Dm644 packaging/routeleap.slice "$dest/usr/lib/systemd/user/routeleap.slice"
install -Dm644 ../LICENSE "$dest/usr/share/doc/routeleap/copyright"
install -Dm644 README.md "$dest/usr/share/doc/routeleap/README.md"
install -Dm644 docs/parity.md "$dest/usr/share/doc/routeleap/docs/parity.md"
# Derive both names from the same validated release tag as the updater.
metadata=$(/usr/bin/python3 -IB - <<'PYTHON'
import sys
sys.path.insert(0, ".")
from routeleap.upgrade import CURRENT, asset, deb_version
print(deb_version(CURRENT), asset(CURRENT))
PYTHON
)
read -r version package <<EOF
$metadata
EOF
cat >"$dest/DEBIAN/control" <<EOF
Package: routeleap
Version: $version
Architecture: amd64
Section: net
Priority: optional
Maintainer: RouteLeap contributors <ihsanfd@users.noreply.github.com>
Homepage: https://github.com/ihsanfd/RouteLeap
Depends: python3 (>= 3.10), python3-pyqt5, python3-cryptography, python3-dnspython, libsecret-tools, wireguard-tools, iproute2, pkexec, nftables, systemd, ca-certificates, libc6 (>= 2.39), libgcc-s1
Recommends: gnome-keyring, libbpf1, qtwayland5
Suggests: gh, python3-gi, gir1.2-glib-2.0
Description: Selective WireGuard desktop client for Linux
 Manage IPv4 and IPv6 routes for selected sites and applications.
 Supports managed profiles, DNS filters and site checks on a Polkit desktop.
EOF
dpkg-deb --build --root-owner-group -Zxz "$dest" "dist/$package"
(cd dist && sha256sum "$package" > SHA256SUMS)
