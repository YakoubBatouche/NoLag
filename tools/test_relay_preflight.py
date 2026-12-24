"""Offline tests for relay deployment preflight. Never call Docker or cloud APIs."""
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
    def run_check(self, admin="127.0.0.1:8090", coordinator="127.0.0.1:8091",
                  domain="192.0.2.10.nip.io", session_only=True, image_tag=None,
                  pairing_expiry=None, region_id="frankfurt"):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            policy, env = root / "policy.json", root / "relay.env"
            private_key, caddyfile = root / "private.hex", root / "Caddyfile"
            state, data, config = root / "state", root / "data", root / "config"
            for path in (state, data, config): path.mkdir()
            private_key.write_text(secrets.token_hex(32), encoding="ascii")
            private_key.chmod(0o400)
            caddyfile.write_text(
                '{$NOLAG_COORDINATOR_DOMAIN} { @api path /v1/* '
                'handle @api { reverse_proxy 127.0.0.1:8091 } '
                'handle { respond "Not Found" 404 } }', encoding="utf-8")
            policy.write_text(json.dumps({
                "allowedDestinations": [], "allowedUdpPorts": [],
                "sessionDestinationsOnly": session_only}), encoding="utf-8")
            values = {
                "NOLAG_RELAY_IMAGE_TAG": image_tag or "sha-" + "a" * 40,
                "NOLAG_RELAY_ADMIN_BIND": admin,
                "NOLAG_RELAY_ADMIN_TOKEN": secrets.token_hex(32),
                "NOLAG_COORDINATOR_PUBLIC_KEY": secrets.token_hex(32),
                "NOLAG_COORDINATOR_BIND": coordinator,
                "NOLAG_COORDINATOR_RELAY_ADDRESS": "1.1.1.1:4434",
                "NOLAG_COORDINATOR_REGION_ID": region_id,
                "NOLAG_COORDINATOR_PAIRING_CODE": secrets.token_hex(32),
                "NOLAG_COORDINATOR_PAIRING_EXPIRES_UNIX": str(
                    pairing_expiry if pairing_expiry is not None
                    else int(__import__("time").time()) + 12 * 60 * 60
                ),
                "NOLAG_COORDINATOR_DOMAIN": domain,
                "NOLAG_COORDINATOR_SIGNING_KEY_FILE": "/etc/nolag/coordinator-private.hex",
                "NOLAG_COORDINATOR_SIGNING_KEY_HOST_FILE": str(private_key),
                "NOLAG_COORDINATOR_STATE_FILE": "/var/lib/nolag/coordinator/device.json",
                "NOLAG_COORDINATOR_STATE_DIR": str(state),
                "NOLAG_COORDINATOR_CADDY_DATA_DIR": str(data),
                "NOLAG_COORDINATOR_CADDY_CONFIG_DIR": str(config),
            }
            env.write_text("\n".join(f"{key}={value}" for key, value in values.items()) + "\n",
                           encoding="utf-8")
            env.chmod(0o600)
            return subprocess.run(
                [sys.executable, "-I", "-c", VALIDATE, policy, env, caddyfile],
                capture_output=True, timeout=5
            )

    def test_valid_session_only_settings(self):
        self.assertEqual(self.run_check().returncode, 0)

    def test_session_only_is_mandatory(self):
        self.assertNotEqual(self.run_check(session_only=False).returncode, 0)

    def test_rejects_public_admin_or_coordinator_binds(self):
        self.assertNotEqual(self.run_check(admin="0.0.0.0:8090").returncode, 0)
        self.assertNotEqual(self.run_check(coordinator="0.0.0.0:8091").returncode, 0)

    def test_rejects_floating_relay_image_tags(self):
        self.assertNotEqual(self.run_check(image_tag="main").returncode, 0)

    def test_coordinator_region_must_be_a_lowercase_slug(self):
        self.assertEqual(self.run_check(region_id="oci-eu-frankfurt-1").returncode, 0)
        for invalid in ("", "Frankfurt", "-frankfurt", "frankfurt-", "frankfurt--1", "frankfurt eu"):
            with self.subTest(region_id=invalid):
                self.assertNotEqual(self.run_check(region_id=invalid).returncode, 0)

    def test_expired_pairing_code_does_not_block_relay_deploy(self):
        self.assertEqual(self.run_check(pairing_expiry=1).returncode, 0)

    def test_pairing_expiry_too_far_in_future_is_rejected(self):
        future = int(__import__("time").time()) + 24 * 60 * 60 + 1
        self.assertNotEqual(self.run_check(pairing_expiry=future).returncode, 0)

    def test_compose_tmpfs_options_are_a_single_mount_entry(self):
        compose = (RELAY / "compose.yaml").read_text(encoding="utf-8")
        expected = 'tmpfs: ["/tmp:rw,noexec,nosuid,nodev,size=16m"]'
        self.assertEqual(compose.count(expected), 2)
        self.assertNotIn("tmpfs: [/tmp:rw,noexec,nosuid,nodev,size=16m]", compose)

    def test_caddy_retains_minimal_bind_capability_without_no_new_privileges(self):
        compose = (RELAY / "compose.yaml").read_text(encoding="utf-8")
        relay_service, caddy_service = compose.split("  coordinator-https:", 1)
        self.assertIn('security_opt: [no-new-privileges:true]', relay_service)
        self.assertIn('user: "1000:1000"', caddy_service)
        self.assertIn("cap_drop: [ALL]", caddy_service)
        self.assertIn("cap_add: [NET_BIND_SERVICE]", caddy_service)
        self.assertNotIn("no-new-privileges", caddy_service)

    def test_caddy_exposes_only_coordinator_api(self):
        compose = (RELAY / "compose.yaml").read_text(encoding="utf-8")
        caddy = (RELAY / "Caddyfile").read_text(encoding="utf-8")
        self.assertIn('NOLAG_COORDINATOR_BIND: "127.0.0.1:8091"', compose)
        self.assertIn("reverse_proxy 127.0.0.1:8091", caddy)
        self.assertNotIn("8090", caddy)
        self.assertNotIn("8088", caddy)

    def test_oci_bootstrap_requires_and_installs_caddyfile(self):
        bootstrap = (RELAY.parent / "oci" / "bootstrap.sh").read_text(encoding="utf-8")
        self.assertIn("for required_file in Dockerfile compose.yaml Caddyfile deploy.sh .env.example policy.example.json;", bootstrap)
        self.assertIn('install -o root -g root -m 0644 "${RELAY_SOURCE}/Caddyfile" /opt/nolag/relay/Caddyfile', bootstrap)

