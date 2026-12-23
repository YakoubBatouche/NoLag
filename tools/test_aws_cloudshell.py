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
        self.assertNotIn('--protocol tcp --port 22', SOURCE)
        self.assertNotIn('--protocol 22', SOURCE)

    def test_public_immutable_image_is_checked_before_opening_ports(self):
        self.assertIn("verify_public_image \"$IMAGE_SHA\"", SOURCE)
        open_stage = SOURCE.split("  open-ports)", 1)[1].split("  deploy)", 1)[0]
        self.assertLess(open_stage.index("verify_public_image"), open_stage.index("ensure_port"))
        self.assertIn("http_code", SOURCE)
        self.assertIn("/manifests/sha-$image_sha", SOURCE)

    def test_open_ports_pins_immutable_sha_for_the_later_deploy_stage(self):
        open_stage = SOURCE.split("  open-ports)", 1)[1].split("  deploy)", 1)[0]
        deploy_stage = SOURCE.split("  deploy)", 1)[1].split("\nesac", 1)[0]
        self.assertIn('selected-image-sha', open_stage)
        self.assertIn('printf \'%s\\n\' "$IMAGE_SHA"', open_stage)
        self.assertIn('selected-image-sha', deploy_stage)
        self.assertIn("No image SHA was pinned by open-ports", deploy_stage)
        self.assertIn("Deploy SHA does not match the SHA selected during open-ports", deploy_stage)

    def test_shared_security_groups_are_rejected_before_any_ingress_change(self):
        open_stage = SOURCE.split("  open-ports)", 1)[1].split("  deploy)", 1)[0]
        self.assertLess(open_stage.index("for group in"), open_stage.index("read -r -p"))
        self.assertIn("security group $group is attached to non-target network interfaces", open_stage)
        self.assertIn(".Attachment.InstanceId != $id", SOURCE)
        port_helper = SOURCE.split("ensure_port() {", 1)[1].split("\n}", 1)[0]
        self.assertLess(port_helper.index("non_target_interfaces"), port_helper.index("aws ec2 authorize-security-group-ingress"))

    def test_remote_deploy_uses_ssm_and_refuses_overwrite(self):
        self.assertIn("ssm send-command", SOURCE)
        self.assertIn("ssm get-command-invocation", SOURCE)
        self.assertIn("Existing NoLag config/state found at", SOURCE)
        self.assertIn("Existing nolag-relay.service detected", SOURCE)
        self.assertIn("NOLAG_COORDINATOR_PAIRING_EXPIRES_UNIX", SOURCE)
        self.assertIn('git -C "$WORK/repo" fetch --quiet --depth=1 origin "$IMAGE_SHA"', SOURCE)
        self.assertIn('git -C "$WORK/repo" checkout --quiet --detach FETCH_HEAD', SOURCE)
        self.assertIn("Refusing to overwrite; inspect and back it up first.", SOURCE)

    def test_pinned_compose_binary_hash_matches_v561_release(self):
        self.assertIn('COMPOSE_VERSION="v5.6.1"', SOURCE)
        self.assertIn('COMPOSE_SHA256="47737f4236e6d3ccea7291995203f8f018058783b4c3a9469119811a0b5db8c0"', SOURCE)
        self.assertNotIn("822036fa8641d8fb144184480e1e76d2d3700f4351b242bd22a165af9cf5f273", SOURCE)

    def test_never_stops_reboots_or_resizes_the_instance(self):
        for forbidden in ("ec2 stop-instances", "ec2 reboot-instances",
                          "ec2 terminate-instances", "ec2 modify-instance-attribute"):
            self.assertNotIn(forbidden, SOURCE)


if __name__ == "__main__":
    unittest.main()
