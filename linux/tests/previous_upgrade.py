# SPDX-License-Identifier: AGPL-3.0-only
"""Upgrade an attested public Preview 2 to the attested runner candidate."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile

OLD = "linux-v0.1.0-preview.2"
NEW = "linux-v0.1.0-preview.3"
OLD_SHA = "76f8d7d9888e6a9f981905640575361981bfae2a09e5b856858c1c4a575c7272"


def main():
    # Use an ephemeral Ubuntu runner that has just removed the tested build.
    if (os.geteuid() or len(sys.argv) != 2 or sys.argv[1] != "--ubuntu-vm"
            or not Path("/home/runner/work").is_dir() or Path("/usr/lib/routeleap").exists()):
        raise SystemExit("Requires a disposable clean Ubuntu runner")
    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root))
    from routeleap import upgrade as u
    if u.CURRENT != NEW:
        raise RuntimeError("Incorrect candidate version")
    gh = u.find_gh()
    if not gh:
        raise RuntimeError("Missing GitHub CLI")
    with tempfile.TemporaryDirectory() as name:
        work = Path(name)
        candidate = work / u.asset(NEW)
        candidate.write_bytes((root / "dist" / candidate.name).read_bytes())
        bundle = work / u.BUNDLE
        bundle.write_bytes((root / "dist" / u.BUNDLE).read_bytes())
        u.verify(gh, candidate, bundle)
        u.inspect(candidate, NEW)
        previous = u.prepare(gh, work, OLD)
        if hashlib.sha256(previous.read_bytes()).hexdigest() != OLD_SHA:
            raise RuntimeError("Unexpected prior public build")
        u.run("/usr/bin/dpkg", "--install", previous, timeout=45, umask=0o022)
        try:
            u.smoke(OLD)
            # Import the old updater in a fresh interpreter. Drive the actual
            # install/lock/GUI-health/rollback transaction in that version.
            code = """
from pathlib import Path
import sys
sys.path.insert(0, '/usr/lib/routeleap')
from routeleap import upgrade as old
if old.CURRENT != sys.argv[1] or old.transaction(
        Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4]) != 0:
    raise RuntimeError('Public updater failed to activate the candidate')
"""
            subprocess.run(["/usr/bin/python3", "-IB", "-c", code, OLD, previous, candidate, NEW],
                           cwd="/", env=u.ENV, check=True, timeout=90)
            u.smoke(NEW)
            print("PASS: public Preview 2 upgraded to the attested Preview 3 candidate")
        finally:
            u.run("/usr/bin/dpkg", "--remove", "routeleap", timeout=45)


if __name__ == "__main__":
    main()
