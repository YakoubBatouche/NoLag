"""Offline tests for the actual deployment preflight. Never call Docker or AWS."""
import json
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import unittest

RELAY = Path(__file__).resolve().parents[1] / "deploy" / "relay"
SCRIPT = (RELAY / "deploy.sh").read_text(encoding="utf-8")
VALIDATE = SCRIPT.split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]


class RelayPreflight(unittest.TestCase):
    def run_check(self, cidr="203.0.113.20/32", port=27000, admin="127.0.0.1:8090", session_only=False):
        # Reserved documentation addresses are syntax fixtures, never contacted.
        with tempfile.TemporaryDirectory() as folder:
            policy = Path(folder) / "relay-policy.json"
            env = Path(folder) / "relay.env"
            policy.write_text(json.dumps({
                "allowedDestinations": [] if session_only or not cidr else [cidr],
                "allowedUdpPorts": [] if session_only else [{"start": port, "end": port}],
                "sessionDestinationsOnly": session_only,
            }), encoding="utf-8")
            env.write_text(f"NOLAG_RELAY_ADMIN_BIND={admin}\n"
                           f"NOLAG_RELAY_ADMIN_TOKEN={secrets.token_hex(32)}\n"
                           f"NOLAG_COORDINATOR_PUBLIC_KEY={secrets.token_hex(32)}\n",
                           encoding="utf-8")
            return subprocess.run([sys.executable, "-I", "-c", VALIDATE, policy, env],
                                  capture_output=True, timeout=5).returncode

    def test_valid_syntax(self):
        self.assertEqual(self.run_check(), 0)

    def test_fail_closed(self):
        for change in ({"cidr": ""}, {"cidr": "0.0.0.0/0"}, {"port": 0},
                       {"port": True}, {"admin": "0.0.0.0:8090"}):
            with self.subTest(change=change):
                self.assertNotEqual(self.run_check(**change), 0)

    def test_session_only_policy_accepts_empty_global_allowlists(self):
        self.assertEqual(self.run_check(session_only=True), 0)

    def test_session_only_policy_rejects_global_fallback_lists(self):
        with tempfile.TemporaryDirectory() as folder:
            policy = Path(folder) / "relay-policy.json"
            env = Path(folder) / "relay.env"
            policy.write_text(json.dumps({
                "allowedDestinations": ["203.0.113.20/32"],
                "allowedUdpPorts": [{"start": 27000, "end": 27000}],
                "sessionDestinationsOnly": True,
            }), encoding="utf-8")
            env.write_text(f"NOLAG_RELAY_ADMIN_BIND=127.0.0.1:8090\\n"
                           f"NOLAG_RELAY_ADMIN_TOKEN={secrets.token_hex(32)}\\n"
                           f"NOLAG_COORDINATOR_PUBLIC_KEY={secrets.token_hex(32)}\\n",
                           encoding="utf-8")
            result = subprocess.run([sys.executable, "-I", "-c", VALIDATE, policy, env],
                                    capture_output=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)

    def test_mount_uses_verified_policy(self):
        compose = (RELAY / "compose.yaml").read_text(encoding="utf-8")
        self.assertIn('export NOLAG_RELAY_POLICY_FILE="$POLICY_FILE"', SCRIPT)
        self.assertIn('${NOLAG_RELAY_POLICY_FILE:-/etc/nolag/relay-policy.json}:/etc/nolag/relay-policy.json:ro', compose)
        self.assertIn('NOLAG_RELAY_HEALTH_BIND: "127.0.0.1:8088"', compose)
