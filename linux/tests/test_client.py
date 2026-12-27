# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise Session with real Linux pipes and a stand-in for the Polkit process."""
import base64
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from routeleap import client


class PipeChild:
    def __init__(self):
        read, write = os.pipe()
        self.requests = os.fdopen(read, "rb", buffering=0)
        os.set_blocking(read, False)
        self.stdin = os.fdopen(write, "wb", buffering=0)
        read, write = os.pipe()
        self.stdout = os.fdopen(read, "rb", buffering=0)
        self.replies = os.fdopen(write, "wb", buffering=0)
        self.exit_code = None

    def poll(self):
        return self.exit_code

    def finish(self, code):
        self.replies.close()
        self.exit_code = code

    def close(self):
        for stream in (self.requests, self.replies, self.stdin, self.stdout):
            stream.close()


class SessionTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.profile = Path(directory.name) / "private.conf"
        self.synthetic = base64.b64encode(bytes(range(32))).decode()
        self.profile.write_text(
            "[Interface]\nAddress=10.0.0.1/32\nPrivateKey=" + self.synthetic +
            "\n[Peer]\nPublicKey=" + base64.b64encode(b"X" * 32).decode() +
            "\nEndpoint=198.51.100.42:51820\nAllowedIPs=0.0.0.0/0\n"
        )
        self.child = PipeChild()
        self.addCleanup(self.child.close)
        self.session = client.Session()
        self.addCleanup(self.session.close)
        self.rules = [dict(target="example.org", mode="direct")]
        with patch.object(client, "validate"), patch.object(
                client.subprocess, "Popen", return_value=self.child) as spawn:
            self.session.connect(str(self.profile), self.rules, False)
        # No profile path, endpoint or key on the process command line.
        self.assertEqual(spawn.call_args.args[0], [
            "/usr/bin/pkexec", "--disable-internal-agent", "/usr/lib/routeleap/helper"])
        self.assertFalse(self.session.approved)

    def authorize(self):
        self.child.replies.write(b'{"event":"authorized"}\n')
        self.assertEqual(self.session.poll(), [])
        self.assertTrue(self.session.approved)
        message = json.loads(self.child.requests.read(4096))
        self.assertEqual(message, dict(op="connect", profile=self.profile.read_text(),
                                       rules=self.rules, apps=False, game=False))
        self.assertEqual(self.session.outgoing, b"")

    def test_wait_for_complete_authorization_before_profile(self):
        for part in (b"", b'{"event":"auth', b'orized"}'):
            self.child.replies.write(part)
            self.assertEqual(self.session.poll(), [])
            # None is EAGAIN for a nonblocking FileIO, b"" means EOF.
            self.assertIsNone(self.child.requests.read(4096))
        self.child.replies.write(b"\n")
        self.session.poll()
        self.assertEqual(json.loads(self.child.requests.read(4096))["op"], "connect")
        self.session.poll()
        self.assertIsNone(self.child.requests.read(4096))

    def test_cancel_before_prompt_returns_and_late_authorization(self):
        self.session.disconnect()
        self.assertEqual(self.session.outgoing, b"")
        self.child.replies.write(b'{"event":"authorized"}\n')
        self.assertEqual(self.session.poll(), [])
        self.assertEqual(self.child.requests.read(4096), b"")
        self.child.finish(126)
        self.assertEqual(self.session.poll(), [dict(event="status", state="offline")])
        self.assertIsNone(self.session.child)

    def test_denied_by_polkit_no_secrets_and_offline(self):
        self.child.finish(126)
        events = self.session.poll()
        self.assertEqual(self.child.requests.read(4096), b"")
        self.assertEqual([e["event"] for e in events], ["error", "status"])
        self.assertIn("Polkit", events[0]["message"])
        self.assertNotIn(self.synthetic, str(events))
        self.assertEqual(events[-1]["state"], "offline")
        self.assertEqual(self.session.outgoing, b"")

    def test_graceful_request_only_for_ready_session_without_partial_write(self):
        self.authorize()
        self.session.disconnect(True)
        self.assertEqual(json.loads(self.child.requests.read(4096)), {"op": "disconnect"})
        self.assertEqual(self.child.requests.read(4096), b"")

    def test_pending_write_falls_back_to_eof(self):
        self.authorize()
        self.session.diagnose()
        self.session.disconnect(True)
        self.assertEqual(self.child.requests.read(4096), b"")

    def test_session_traffic_and_close_produces_eof(self):
        self.authorize()
        self.child.replies.write(b'{"event":"status","state":"ready","apps":true}\n')
        self.assertEqual(self.session.poll()[0]["state"], "ready")
        self.assertTrue(self.session.active_apps)
        self.session.diagnose()
        self.session.reset()
        self.session.poll()
        records = self.child.requests.read(4096).splitlines()
        self.assertEqual([json.loads(r)["op"] for r in records], ["diagnose", "reset"])
        self.session.close()
        self.assertEqual(self.child.requests.read(4096), b"")
        self.child.finish(0)
        self.assertEqual(self.session.poll(), [dict(event="status", state="offline")])
        self.assertFalse(self.session.active_apps)
        self.assertEqual(self.session.poll(), [])

    def test_helper_error_reported_once(self):
        self.authorize()
        self.child.replies.write(b'{"event":"error","message":"Policy conflict"}\n')
        self.child.finish(1)
        self.assertEqual(self.session.poll(), [
            dict(event="error", message="Policy conflict"),
            dict(event="status", state="offline")])

    def test_observe_only_a_running_launch_and_ignore_replaced_samples(self):
        self.authorize()
        self.session.active_apps = True
        path = "/home/example/a/game"
        other = "/home/example/b/game"
        with self.assertRaises(ValueError):
            self.session.observe(path)
        first, second = ("rlapp-" + c * 32 + ".scope" for c in "ab")
        with patch.object(client.apps, "launch", side_effect=[
                Mock(routeleap_scope=s, **{"poll.return_value": None}) for s in (first, second)]):
            self.session.launch(path)
            self.session.launch(other)
        self.session.observe(other)
        self.session.poll()
        record = json.loads(self.child.requests.read(4096))
        self.assertEqual(record, {"op": "observe", "scope": second})
        def read(scope):
            event = dict(event="status", apps=True, state="ready",
                         observation=dict(scope=scope, udp_rx=20, remaining=44))
            self.child.replies.write((json.dumps(event) + "\n").encode())
            return self.session.poll()[0]
        self.assertNotIn("observation", read(first))
        self.assertEqual(read(second)["observation"], dict(executable=other, udp_rx=20, remaining=44))
        self.session.stop_observation()
        self.assertNotIn("observation", read(second))
        self.assertEqual(json.loads(self.child.requests.read(4096))["op"], "stop_observation")

    def test_older_status_cannot_restore_a_forgotten_rule(self):
        self.authorize()
        self.session.forget("old.org")
        def status(revision):
            return (json.dumps(dict(event="status", state="ready", revision=revision,
                         apps=True, items=["old.org"] if not revision else [])) + "\n").encode()
        self.child.replies.write(status(0) + status(1))
        self.assertEqual([s["items"] for s in self.session.poll()], [[]])
        self.session.reset()
        self.child.replies.write(status(1))
        self.assertEqual(self.session.poll(), [])

    def test_scope_is_matched_by_stable_path_not_mutable_index(self):
        self.authorize()
        first, second = "/opt/a/tool", "/opt/b/tool"
        self.session.watch([dict(path=p, mode="tunnel", match="path") for p in (first,second)])
        status = dict(event="status", state="ready", revision=1, apps=True, applications=[
            dict(path=second, mode="tunnel", match="path", scope="matched-b"),
            dict(path=first, mode="tunnel", match="path", scope="matched-a")])
        self.child.replies.write((json.dumps(status) + "\n").encode())
        self.session.poll()
        self.session.observe(second)
        self.assertEqual(self.session.observed, ("matched-b", second))
        self.session.watch([])
        self.child.replies.write((json.dumps(status) + "\n").encode())
        self.session.poll()
        self.assertEqual(self.session.scopes, {})

    def test_unexpected_exit_after_authorization(self):
        self.authorize()
        self.child.finish(1)
        events = self.session.poll()
        self.assertEqual(events[0]["event"], "error")
        self.assertNotIn("Polkit", events[0]["message"])
        self.assertEqual(events[-1]["state"], "offline")


if __name__ == "__main__":
    unittest.main()
