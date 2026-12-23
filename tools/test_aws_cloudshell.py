"""Static/offline safety tests for the AWS CloudShell helper; never call AWS."""
from pathlib import Path
import subprocess
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "deploy" / "relay" / "aws-cloudshell-setup.sh"
SOURCE = SCRIPT.read_text(encoding="utf-8")


class AwsCloudShellSafety(unittest.TestCase):
    def test_help_is_offline_and_documents_staged_actions(self):
        result = subprocess.run(["bash", str(SCRIPT), "--help"], capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        for action in ("preflight", "backup", "open-ports", "deploy"):
            self.assertIn(action, result.stdout)

    def test_snapshot_stage_is_multi_volume_and_waits_for_completion(self):
        self.assertIn("aws ec2 create-snapshots", SOURCE)
        self.assertIn("aws ec2 wait snapshot-completed", SOURCE)
        self.assertIn("CREATE NOLAG SNAPSHOTS", SOURCE)
        self.assertIn("require_backup", SOURCE)

    def test_only_declared_ingress_ports_are_added(self):
        for protocol, port in (("tcp", "80"), ("tcp", "443"), ("udp", "4434")):
            self.assertIn(f"ensure_port \"$group\" {protocol} {port}", SOURCE)
        self.assertNotIn("authorize-security-group-ingress.*22", SOURCE)

    def test_remote_deploy_uses_ssm_and_refuses_overwrite(self):
        self.assertIn("ssm send-command", SOURCE)
        self.assertIn("ssm get-command-invocation", SOURCE)
        self.assertIn("Existing NoLag config/key found. Refusing to overwrite", SOURCE)
        self.assertIn("NOLAG_COORDINATOR_PAIRING_EXPIRES_UNIX", SOURCE)

    def test_never_stops_reboots_or_resizes_the_instance(self):
        for forbidden in ("ec2 stop-instances", "ec2 reboot-instances",
                          "ec2 terminate-instances", "ec2 modify-instance-attribute"):
            self.assertNotIn(forbidden, SOURCE)


if __name__ == "__main__":
    unittest.main()
