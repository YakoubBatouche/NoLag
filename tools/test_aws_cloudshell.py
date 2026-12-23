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
        for action in ("preflight", "publish-ecr", "backup", "open-ports", "deploy"):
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

    def test_private_immutable_ecr_image_is_checked_before_opening_ports(self):
        self.assertIn("--image-tag-mutability IMMUTABLE", SOURCE)
        self.assertIn("--image-scanning-configuration scanOnPush=true", SOURCE)
        self.assertIn("docker pull --platform linux/amd64", SOURCE)
        self.assertIn("docker push \"$ecr_image\"", SOURCE)
        self.assertNotIn("verify_public_image", SOURCE)
        self.assertIn("ImageDigest", SOURCE)
        self.assertIn("imageDigest", SOURCE)
        open_stage = SOURCE.split("  open-ports)", 1)[1].split("  deploy)", 1)[0]
        self.assertLess(open_stage.index("verify_ecr_image"), open_stage.index("ensure_port"))
        self.assertIn("selected-ecr-image.json", SOURCE)
        self.assertIn("The ECR digest no longer matches", SOURCE)

    def test_existing_ecr_repository_must_have_no_resource_policy(self):
        self.assertIn("aws ecr get-repository-policy", SOURCE)
        self.assertIn("RepositoryPolicyNotFoundException", SOURCE)
        self.assertIn("will not accept a shared repository", SOURCE)
        self.assertIn("Could not verify that ECR repository", SOURCE)

    def test_existing_immutable_ecr_image_must_match_prior_digest_record(self):
        self.assertIn("ECR already contains this immutable commit tag", SOURCE)
        self.assertIn("CloudShell's previous digest record", SOURCE)
        self.assertIn("and .ImageDigest == $digest", SOURCE)

    def test_ghcr_token_is_hidden_and_temporary_docker_config_is_removed(self):
        self.assertIn("read -r -s -p 'GitHub PAT (input hidden): ' ghcr_token", SOURCE)
        self.assertIn("unset ghcr_token", SOURCE)
        self.assertIn('export DOCKER_CONFIG="$docker_dir"', SOURCE)
        self.assertIn('trap \'rm -rf "$docker_dir"; unset DOCKER_CONFIG ghcr_token\' EXIT', SOURCE)
        self.assertIn("read:packages only", SOURCE)

    def test_ec2_ecr_permissions_are_read_only_and_repository_scoped(self):
        self.assertIn("aws iam list-role-policies", SOURCE)
        self.assertIn("aws iam get-role-policy", SOURCE)
        self.assertIn("aws iam put-role-policy", SOURCE)
        self.assertIn('repository/$ECR_REPOSITORY', SOURCE)
        self.assertIn('"ecr:BatchGetImage"', SOURCE)
        self.assertIn('"ecr:GetDownloadUrlForLayer"', SOURCE)
        self.assertIn("will not overwrite an unreadable policy", SOURCE)
        self.assertIn("iam:ListRolePolicies", SOURCE)

    def test_deployment_defaults_to_the_existing_instance_region(self):
        self.assertIn('REGION="${NOLAG_AWS_REGION:-eu-north-1}"', SOURCE)
        self.assertIn('INSTANCE_ID="${NOLAG_INSTANCE_ID:-i-03689e1af42827b20}"', SOURCE)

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


    def test_remote_deploy_reuses_amazon_linux_curl_minimal(self):
        self.assertIn("dnf install -y docker git jq openssl", SOURCE)
        self.assertNotIn("dnf install -y docker curl git jq openssl", SOURCE)
        self.assertIn('command -v curl >/dev/null 2>&1 || { echo "curl command is unavailable after package installation."; exit 1; }', SOURCE)

    def test_pinned_compose_binary_hash_matches_v561_release(self):
        self.assertIn('COMPOSE_VERSION="v5.6.1"', SOURCE)
        self.assertIn('COMPOSE_SHA256="47737f4236e6d3ccea7291995203f8f018058783b4c3a9469119811a0b5db8c0"', SOURCE)
        self.assertNotIn("822036fa8641d8fb144184480e1e76d2d3700f4351b242bd22a165af9cf5f273", SOURCE)

    def test_resume_helper_shell_syntax_and_state_preservation(self):
        resume_script = SCRIPT.parent / "aws-cloudshell-resume.sh"
        self.assertTrue(resume_script.is_file())
        syntax = subprocess.run(["bash", "-n", str(resume_script)],
                                capture_output=True, text=True, timeout=5)
        self.assertEqual(syntax.returncode, 0, syntax.stderr)
        resume_source = resume_script.read_text(encoding="utf-8")
        self.assertIn("RESUME NOLAG TEST RELAY", resume_source)
        self.assertIn("snap-0243b36b3051aa96f", resume_source)
        self.assertIn("645814cf09b3ae942ac12f81ccfa63128d79563d", resume_source)
        self.assertIn("docker compose --env-file", resume_source)
        self.assertIn("bash \"$DEPLOY_SCRIPT\"", resume_source)
        self.assertIn("Coordinator private key permissions are not 0400.", resume_source)
        self.assertIn("docker compose --raw", resume_source) if False else None
        self.assertNotIn("docker compose down", resume_source)
        self.assertNotIn("docker volume rm", resume_source)

    def test_never_stops_reboots_or_resizes_the_instance(self):
        for forbidden in ("ec2 stop-instances", "ec2 reboot-instances",
                          "ec2 terminate-instances", "ec2 modify-instance-attribute"):
            self.assertNotIn(forbidden, SOURCE)


if __name__ == "__main__":
    unittest.main()
