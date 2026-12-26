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
install -m644 routeleap/*.py "$app/routeleap/"
install -Dm755 packaging/helper "$app/helper"
install -Dm755 packaging/routeleap "$dest/usr/bin/routeleap"
install -Dm644 packaging/routeleap.desktop "$dest/usr/share/applications/routeleap.desktop"
install -Dm644 packaging/routeleap.svg "$dest/usr/share/icons/hicolor/scalable/apps/routeleap.svg"
install -Dm644 packaging/routeleap.slice "$dest/usr/lib/systemd/user/routeleap.slice"
install -Dm644 ../LICENSE "$dest/usr/share/doc/routeleap/copyright"
install -Dm644 README.md "$dest/usr/share/doc/routeleap/README.md"
cat >"$dest/DEBIAN/control" <<'EOF'
Package: routeleap
Version: 0.1.0~preview.1
Architecture: amd64
Section: net
Priority: optional
Maintainer: RouteLeap contributors <ihsanfd@users.noreply.github.com>
Homepage: https://github.com/ihsanfd/RouteLeap
Depends: python3 (>= 3.10), python3-pyqt5, wireguard-tools, iproute2, pkexec, nftables, systemd, ca-certificates, libc6 (>= 2.39), libgcc-s1
Description: Selective WireGuard desktop client for Linux
 Manage IPv4 routes for selected sites and applications.
 Requires a user-supplied WireGuard configuration and a desktop Polkit agent.
EOF
dpkg-deb --build --root-owner-group -Zxz "$dest" dist/routeleap_0.1.0-preview.1_amd64.deb
(cd dist && sha256sum *.deb > SHA256SUMS)
