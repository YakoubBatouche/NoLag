#!/usr/bin/env bash
# Resume a partially completed NoLag AWS relay bootstrap without replacing secrets.
set -Eeuo pipefail

REGION="eu-north-1"
INSTANCE_ID="i-03689e1af42827b20"
ACCOUNT_ID_EXPECTED="464948468464"
ROLE_NAME="NoLagTestRelayEc2Role"
SNAPSHOT_ID="snap-0243b36b3051aa96f"
IMAGE_SHA="2ce31276333ce5d355fea1760c2d18c499dcf298"
IMAGE_DIGEST="sha256:8ff36b7f8b2a8dd0ca76dd8e1133b9cf74024f1d373b780d603f1a0cd74afe59"
ECR_REPOSITORY="nolag-relay"
ECR_REGISTRY="$ACCOUNT_ID_EXPECTED.dkr.ecr.$REGION.amazonaws.com"
ECR_IMAGE_REPOSITORY="$ECR_REGISTRY/$ECR_REPOSITORY"
COMPOSE_FIX_COMMIT="33771ed8e912e0f71bda6ebdeb7eefe27ac7189c"
STATE_DIR="$HOME/.nolag-cloudshell"

fail() { printf 'NoLag resume: %s\n' "$*" >&2; exit 1; }

for tool in aws jq git; do
  command -v "$tool" >/dev/null 2>&1 || fail "required CloudShell tool missing: $tool"
done

printf 'Checking AWS account and previous deployment prerequisites...\n'
ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"
[[ "$ACCOUNT_ID" == "$ACCOUNT_ID_EXPECTED" ]] || fail "CloudShell is connected to AWS account $ACCOUNT_ID, expected $ACCOUNT_ID_EXPECTED."

INSTANCE="$(aws ec2 describe-instances --region "$REGION" --instance-ids "$INSTANCE_ID" --output json)"
[[ "$(jq -r '.Reservations[0].Instances[0].State.Name' <<<"$INSTANCE")" == "running" ]] || fail "EC2 instance is not running."
PROFILE_ARN="$(jq -r '.Reservations[0].Instances[0].IamInstanceProfile.Arn // empty' <<<"$INSTANCE")"
[[ "$PROFILE_ARN" == "arn:aws:iam::$ACCOUNT_ID_EXPECTED:instance-profile/NoLagTestRelayEc2Profile" ]] || fail "Expected NoLagTestRelayEc2Profile is not attached."
[[ "$(aws ssm describe-instance-information --region "$REGION" --filters "Key=InstanceIds,Values=$INSTANCE_ID" --query 'InstanceInformationList[0].PingStatus' --output text)" == "Online" ]] || fail "SSM is not Online."

SNAPSHOT_STATE="$(aws ec2 describe-snapshots --region "$REGION" --snapshot-ids "$SNAPSHOT_ID" --query 'Snapshots[0].State' --output text)"
[[ "$SNAPSHOT_STATE" == "completed" ]] || fail "The pre-deployment EBS snapshot is not completed."

DIGEST="$(aws ecr describe-images --region "$REGION" --repository-name "$ECR_REPOSITORY" --image-ids "imageTag=sha-$IMAGE_SHA" --query 'imageDetails[0].imageDigest' --output text)"
[[ "$DIGEST" == "$IMAGE_DIGEST" ]] || fail "Private ECR image digest does not match the previously verified build."

ROLE_PROFILE="$(aws iam get-instance-profile --instance-profile-name NoLagTestRelayEc2Profile --query 'InstanceProfile.Roles[0].RoleName' --output text)"
[[ "$ROLE_PROFILE" == "$ROLE_NAME" ]] || fail "The expected EC2 role is not in the attached profile."
POLICY="$(aws iam get-role-policy --role-name "$ROLE_NAME" --policy-name NoLagEcrPull --query 'PolicyDocument' --output json)"
REPO_ARN="arn:aws:ecr:$REGION:$ACCOUNT_ID_EXPECTED:repository/$ECR_REPOSITORY"
jq -e --arg arn "$REPO_ARN" '
  .Version == "2012-10-17"
  and (.Statement | length) == 2
  and any(.Statement[]; .Sid == "GetEcrAuthorizationToken" and .Effect == "Allow" and .Action == ["ecr:GetAuthorizationToken"] and .Resource == "*")
  and any(.Statement[]; .Sid == "PullOnlyNoLagRelayRepository" and .Effect == "Allow"
    and .Action == ["ecr:BatchCheckLayerAvailability","ecr:BatchGetImage","ecr:GetDownloadUrlForLayer"] and .Resource == $arn)
' <<<"$POLICY" >/dev/null || fail "EC2 ECR pull policy is not the expected narrowly scoped policy."

SG_IDS="$(jq -r '.Reservations[0].Instances[0].SecurityGroups[].GroupId' <<<"$INSTANCE")"
for GROUP in $SG_IDS; do
  SG="$(aws ec2 describe-security-groups --region "$REGION" --group-ids "$GROUP" --output json)"
  for SPEC in "tcp 80" "tcp 443" "udp 4434"; do
    read -r PROTOCOL PORT <<<"$SPEC"
    jq -e --arg proto "$PROTOCOL" --argjson port "$PORT" '
      any(.SecurityGroups[].IpPermissions[]?;
        ((.IpProtocol == "-1") or
         (.IpProtocol == $proto and .FromPort != null and .ToPort != null and .FromPort <= $port and .ToPort >= $port))
        and any(.IpRanges[]?; .CidrIp == "0.0.0.0/0"))
    ' <<<"$SG" >/dev/null || fail "$GROUP does not allow $PROTOCOL/$PORT from 0.0.0.0/0."
  done
done

printf 'Verified account, EC2, instance profile, SSM, completed snapshot, private ECR digest, IAM policy and ports.\n'
printf 'Instance: %s | Image: %s:sha-%s\n' "$INSTANCE_ID" "$ECR_IMAGE_REPOSITORY" "$IMAGE_SHA"
printf 'The repair preserves the existing coordinator private key and all generated configuration.\n'
read -r -p 'Type RESUME NOLAG TEST RELAY to continue: ' APPROVAL
[[ "$APPROVAL" == "RESUME NOLAG TEST RELAY" ]] || fail "resume cancelled."

REMOTE_FILE="$(mktemp)"
PARAM_FILE="$(mktemp)"
trap 'rm -f "$REMOTE_FILE" "$PARAM_FILE"' EXIT

cat >"$REMOTE_FILE" <<'REMOTE_EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
FIX_COMMIT="33771ed8e912e0f71bda6ebdeb7eefe27ac7189c"
IMAGE_SHA="2ce31276333ce5d355fea1760c2d18c499dcf298"
REGION="eu-north-1"
ACCOUNT_ID="464948468464"
ECR_REPOSITORY="nolag-relay"
ECR_REGISTRY="$ACCOUNT_ID.dkr.ecr.$REGION.amazonaws.com"
ECR_IMAGE_REPOSITORY="$ECR_REGISTRY/$ECR_REPOSITORY"
ENV_FILE="/etc/nolag/relay.env"
COMPOSE_FILE="/opt/nolag/relay/compose.yaml"
DEPLOY_SCRIPT="/opt/nolag/relay/deploy.sh"

source /etc/os-release
[[ "$ID" == "amzn" && "$VERSION_ID" == 2023* ]] || { echo "Expected Amazon Linux 2023."; exit 1; }
for path in "$ENV_FILE" /etc/nolag/relay-policy.json /etc/nolag/coordinator-private.hex \
  /etc/nolag/coordinator-public.hex /opt/nolag/relay/Caddyfile "$DEPLOY_SCRIPT" \
  /var/lib/nolag/coordinator /var/lib/nolag/caddy-data /var/lib/nolag/caddy-config; do
  [[ -e "$path" ]] || { echo "Required partial-deployment state is missing: $path"; exit 1; }
done
[[ "$(stat -c '%a' "$ENV_FILE")" == "600" ]] || { echo "relay.env permissions are not 0600."; exit 1; }
[[ "$(stat -c '%a' /etc/nolag/coordinator-private.hex)" == "400" ]] || {
  echo "Coordinator private key permissions are not 0400."; exit 1;
}
ENV_IMAGE_TAG="$(awk -F= '$1=="NOLAG_RELAY_IMAGE_TAG" {print substr($0,index($0,"=")+1)}' "$ENV_FILE")"
ENV_IMAGE_REPOSITORY="$(awk -F= '$1=="NOLAG_RELAY_IMAGE_REPOSITORY" {print substr($0,index($0,"=")+1)}' "$ENV_FILE")"
[[ "$ENV_IMAGE_TAG" == "sha-$IMAGE_SHA" ]] || { echo "Existing relay.env image tag mismatch."; exit 1; }
[[ "$ENV_IMAGE_REPOSITORY" == "$ECR_IMAGE_REPOSITORY" ]] || { echo "Existing relay.env ECR repository mismatch."; exit 1; }
[[ -x "$DEPLOY_SCRIPT" ]] || { echo "Existing deploy.sh is not executable."; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "Docker Compose v2 is unavailable."; exit 1; }
command -v git >/dev/null 2>&1 || { echo "Git is unavailable."; exit 1; }

WORK="$(mktemp -d)"
DOCKER_DIR="$(mktemp -d)"
chmod 0700 "$DOCKER_DIR"
export DOCKER_CONFIG="$DOCKER_DIR"
trap 'docker logout "$ECR_REGISTRY" >/dev/null 2>&1 || true; rm -rf "$WORK" "$DOCKER_DIR"' EXIT
mkdir -p "$WORK/repo"
git -C "$WORK/repo" init -q
git -C "$WORK/repo" remote add origin https://github.com/YakoubBatouche/NoLag.git
git -C "$WORK/repo" fetch --quiet --depth=1 origin "$FIX_COMMIT"
git -C "$WORK/repo" checkout --quiet --detach FETCH_HEAD
[[ "$(git -C "$WORK/repo" rev-parse HEAD)" == "$FIX_COMMIT" ]] || {
  echo "Could not verify the pinned Compose fix commit."; exit 1;
}
FIXED_COMPOSE="$WORK/repo/deploy/relay/compose.yaml"
grep -Fq 'tmpfs: ["/tmp:rw,noexec,nosuid,nodev,size=16m"]' "$FIXED_COMPOSE" || {
  echo "Pinned Compose file does not contain the corrected tmpfs entry."; exit 1;
}
[[ "$(grep -Fc 'tmpfs: ["/tmp:rw,noexec,nosuid,nodev,size=16m"]' "$FIXED_COMPOSE")" -eq 2 ]] || {
  echo "Pinned Compose file is missing one of the two tmpfs fixes."; exit 1;
}

RELAY_SECTION="$(sed -n '/^  relay:/,/^  coordinator-https:/p' "$FIXED_COMPOSE")"
CADDY_SECTION="$(sed -n '/^  coordinator-https:/,$p' "$FIXED_COMPOSE")"
grep -Fq 'security_opt: [no-new-privileges:true]' <<<"$RELAY_SECTION" || {
  echo "Pinned Compose file unexpectedly removed relay no-new-privileges."; exit 1;
}
grep -Fq 'cap_add: [NET_BIND_SERVICE]' <<<"$CADDY_SECTION" || {
  echo "Pinned Caddy service is missing NET_BIND_SERVICE."; exit 1;
}
if grep -Fq 'no-new-privileges' <<<"$CADDY_SECTION"; then
  echo "Pinned Caddy service still blocks the verified bind capability."; exit 1;
fi

cp -a "$COMPOSE_FILE" "$COMPOSE_FILE.pre-tmpfs-fix-$(date -u +%Y%m%dT%H%M%SZ)"
install -m 0644 "$FIXED_COMPOSE" "$COMPOSE_FILE"
docker compose --env-file "$ENV_FILE" --file "$COMPOSE_FILE" config --quiet

# Use a temporary Docker credential store for the private ECR pull.
aws ecr get-login-password --region "$REGION" | docker login --username AWS --password-stdin "$ECR_REGISTRY" >/dev/null

# The failed first bootstrap never displayed its pairing code. Rotate only these
# two settings, retaining the signing key and every other config/state file.
PAIRING_CODE="$(openssl rand -hex 32)"
PAIRING_EXPIRES="$(( $(date -u +%s) + 12 * 60 * 60 ))"
python3 - "$ENV_FILE" "$PAIRING_CODE" "$PAIRING_EXPIRES" <<'PY'
import os, pathlib, sys, tempfile
path = pathlib.Path(sys.argv[1])
code, expiry = sys.argv[2:4]
lines = path.read_text(encoding="utf-8").splitlines()
updates = {
    "NOLAG_COORDINATOR_PAIRING_CODE": code,
    "NOLAG_COORDINATOR_PAIRING_EXPIRES_UNIX": expiry,
}
for key, value in updates.items():
    indices = [i for i, line in enumerate(lines) if line.startswith(key + "=")]
    if len(indices) != 1:
        raise SystemExit(f"Expected exactly one {key} entry in relay.env")
    lines[indices[0]] = f"{key}={value}"
fd, temp_name = tempfile.mkstemp(prefix=".relay.env.", dir=str(path.parent))
try:
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")
    os.chmod(temp_name, 0o600)
    os.replace(temp_name, path)
finally:
    if os.path.exists(temp_name):
        os.unlink(temp_name)
PY

LOG="/var/log/nolag-cloudshell-resume.log"
bash "$DEPLOY_SCRIPT" >"$LOG" 2>&1 || { tail -n 120 "$LOG"; exit 1; }
PAIRING_CODE="$(awk -F= '$1=="NOLAG_COORDINATOR_PAIRING_CODE" {print substr($0,index($0,"=")+1)}' "$ENV_FILE")"
PAIRING_EXPIRES="$(awk -F= '$1=="NOLAG_COORDINATOR_PAIRING_EXPIRES_UNIX" {print substr($0,index($0,"=")+1)}' "$ENV_FILE")"
DOMAIN="$(awk -F= '$1=="NOLAG_COORDINATOR_DOMAIN" {print substr($0,index($0,"=")+1)}' "$ENV_FILE")"
RELAY_ADDRESS="$(awk -F= '$1=="NOLAG_COORDINATOR_RELAY_ADDRESS" {print substr($0,index($0,"=")+1)}' "$ENV_FILE")"
[[ "$PAIRING_CODE" =~ ^[0-9a-f]{64}$ && "$PAIRING_EXPIRES" =~ ^[0-9]+$ ]] || {
  echo "Could not safely read pairing settings after deployment."; exit 1;
}
printf '\nCOORDINATOR_URL=https://%s\n' "$DOMAIN"
printf 'PAIRING_CODE=%s\n' "$PAIRING_CODE"
printf 'PAIRING_CODE_EXPIRES_UTC=%s\n' "$(date -u -d "@$PAIRING_EXPIRES" '+%Y-%m-%d %H:%M:%S UTC')"
printf 'RELAY_UDP=%s\n' "$RELAY_ADDRESS"
printf 'Relay and HTTPS coordinator passed local health checks.\n'
REMOTE_EOF

jq -n --rawfile command "$REMOTE_FILE" '{commands:[$command]}' > "$PARAM_FILE"
COMMAND_ID="$(aws ssm send-command --region "$REGION" --instance-ids "$INSTANCE_ID" \
  --document-name AWS-RunShellScript --comment "NoLag resume after Compose tmpfs fix" \
  --timeout-seconds 1800 --parameters "file://$PARAM_FILE" \
  --query 'Command.CommandId' --output text)"
printf 'SSM command: %s\n' "$COMMAND_ID"

for attempt in $(seq 1 180); do
  INVOCATION="$(aws ssm get-command-invocation --region "$REGION" --command-id "$COMMAND_ID" --instance-id "$INSTANCE_ID" --output json 2>/dev/null || true)"
  STATUS="$(jq -r '.Status // empty' <<<"$INVOCATION" 2>/dev/null || true)"
  case "$STATUS" in
    Success)
      printf '\n--- NoLag resume output ---\n'
      jq -r '.StandardOutputContent // empty' <<<"$INVOCATION"
      printf '\nNoLag relay resume completed successfully.\n'
      exit 0
      ;;
    Failed|TimedOut|Cancelled|Cancelling)
      printf '\n--- NoLag resume output ---\n'
      jq -r '.StandardOutputContent // empty' <<<"$INVOCATION"
      printf '\n--- NoLag resume errors ---\n' >&2
      jq -r '.StandardErrorContent // empty' <<<"$INVOCATION" >&2
      fail "SSM resume ended with status $STATUS"
      ;;
  esac
  sleep 5
done
fail "SSM resume is still running. Command ID: $COMMAND_ID. Do not submit a second resume command."
