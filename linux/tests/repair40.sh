#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Intentional file damage only on the disposable hosted Ubuntu runner.
set -euo pipefail
[[ $EUID == 0 && $# == 0 && -d /home/runner/work ]] || exit 2
umask 077
repair=/usr/sbin/routeleap-repair
archive=/usr/lib/routeleap-repair/runtime.zip
launcher=/usr/bin/routeleap
panel=/usr/lib/routeleap/routeleap/gui.py
policy=/usr/lib/routeleap/policy
# Make unexpected package layout and runner permission changes diagnosable.
stat -c "%a %u %g %n" / /run /var /var/lib /var/lib/dpkg /usr /usr/bin /usr/sbin /usr/lib /usr/share /usr/lib/routeleap-repair /usr/lib/routeleap /usr/lib/routeleap/routeleap
"$repair" --check
tmp=$(mktemp -d)
cp -a -- "$archive" "$launcher" "$panel" "$policy" "$tmp/"
cleanup() {
    for file in "$launcher" "$panel" "$policy" "$archive"; do
        cp -a --remove-destination -- "$tmp/${file##*/}" "$file"
    done
    rm -rf -- "$tmp"
}
trap cleanup EXIT
deny() {
    if "$@"; then
        echo 'Expected repair to be refused' >&2
        exit 1
    fi
}
# The same lock is used by the helper and updater. No test-only repair switches.
ns=$(stat -Lc '%i' /proc/self/ns/net)
(
    flock -xn 9
    deny "$repair"
) 9<>"/run/routeleap-$ns.lock"
printf 'corrupt launcher\n' > "$launcher"
rm -- "$panel" "$policy"
deny "$repair" --check
[[ ! -e "$panel" && ! -e "$policy" ]]
printf 'bad archive\n' >> "$archive"
deny "$repair"
[[ ! -e "$panel" && ! -e "$policy" ]]
cp -a --remove-destination -- "$tmp/runtime.zip" "$archive"
printf 'unrelated\n' > "$tmp/untouched"
ln -s "$tmp/untouched" "$panel"
deny "$repair"
[[ -L "$panel" && ! -e "$policy" && $(cat "$launcher") == 'corrupt launcher' ]]
[[ $(cat "$tmp/untouched") == unrelated ]]
rm -- "$panel"
"$repair"
for file in "$launcher" "$panel" "$policy"; do
    cmp -- "$tmp/${file##*/}" "$file"
    [[ $(stat -c '%a:%u:%g' "$file") == "$(stat -c '%a:%u:%g' "$tmp/${file##*/}")" ]]
done
"$repair" --check
"$repair" | grep -F 'restored 0.'
"$launcher" --version
echo 'PASS: independent offline repair, session interlock, archive integrity, symlink refusal, idempotence'
