#!/usr/bin/env bash
# Staged AWS CloudShell setup for the existing NoLag test EC2 instance.
# No instance, role, volume, EIP or security group is created.
set -Eeuo pipefail

REGION="${NOLAG_AWS_REGION:-eu-north-1}"
INSTANCE_ID="${NOLAG_INSTANCE_ID:-i-03689e1af42827b20}"
STATE_DIR="${HOME}/.nolag-cloudshell"
BACKUP_FILE="$STATE_DIR/latest-backup.json"
REPO="YakoubBatouche/NoLag"
BRANCH="main"
IMAGE_NAME="ghcr.io/yakoubbatouche/nolag-relay"
ECR_REPOSITORY="nolag-relay"
ECR_PULL_POLICY_NAME="NoLagEcrPull"

usage() {
  cat <<'USAGE'
Usage:
  bash aws-cloudshell-setup.sh preflight
  bash aws-cloudshell-setup.sh publish-ecr [optional-commit-sha]
  bash aws-cloudshell-setup.sh backup
  bash aws-cloudshell-setup.sh open-ports [optional-commit-sha]
  bash aws-cloudshell-setup.sh deploy [optional-commit-sha]

Stages:
  preflight    Read-only EC2, EBS, security-group, IAM-profile and SSM review.
  publish-ecr  Copy the pinned private GHCR image to a private immutable ECR repository.
               Requires a hidden-input GitHub PAT with read:packages only when copying.
  backup       Create/wait for crash-consistent snapshots of all attached EBS volumes.
  open-ports   After backup and ECR publish, add only TCP 80/443 and UDP 4434; confirmation required.
  deploy       After backup and ports, install via SSM and grant the EC2 role repo-scoped ECR pull.

Defaults: existing NoLag instance in eu-north-1.
Override with NOLAG_AWS_REGION or NOLAG_INSTANCE_ID.
The helper never stops, reboots, resizes or replaces the EC2 instance.
USAGE
}
MODE="${1:-preflight}"
if [[ "$MODE" == "-h" || "$MODE" == "--help" || "$MODE" == "help" ]]; then usage; exit 0; fi
case "$MODE" in preflight|publish-ecr|backup|open-ports|deploy) ;; *) usage >&2; exit 2 ;; esac

fail() { printf 'NoLag CloudShell: %s\n' "$*" >&2; exit 1; }
note() { printf '\n== %s ==\n' "$*"; }

for tool in aws jq curl base64 sha256sum; do
  command -v "$tool" >/dev/null 2>&1 || fail "required CloudShell tool missing: $tool"
done
mkdir -p "$STATE_DIR"
chmod 0700 "$STATE_DIR"

ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text 2>/dev/null)" \
  || fail "AWS CLI is not signed in. Open CloudShell in the intended account."
CALLER_ARN="$(aws sts get-caller-identity --query Arn --output text)"
INSTANCE_JSON="$(aws ec2 describe-instances --region "$REGION" --instance-ids "$INSTANCE_ID" \
  --query 'Reservations[0].Instances[0]' --output json 2>/dev/null)" \
  || fail "cannot describe $INSTANCE_ID in $REGION; check account, region and EC2 read permission"

[[ "$(jq -r '.InstanceId // empty' <<<"$INSTANCE_JSON")" == "$INSTANCE_ID" ]] || fail "no matching EC2 instance"
INSTANCE_STATE="$(jq -r '.State.Name' <<<"$INSTANCE_JSON")"
INSTANCE_TYPE="$(jq -r '.InstanceType' <<<"$INSTANCE_JSON")"
PUBLIC_IPV4="$(jq -r '.PublicIpAddress // empty' <<<"$INSTANCE_JSON")"
PRIVATE_IPV4="$(jq -r '.PrivateIpAddress // empty' <<<"$INSTANCE_JSON")"
INSTANCE_PROFILE_ARN="$(jq -r '.IamInstanceProfile.Arn // empty' <<<"$INSTANCE_JSON")"
INSTANCE_PROFILE_NAME=""
INSTANCE_ROLE_NAME=""
if [[ -n "$INSTANCE_PROFILE_ARN" ]]; then
  INSTANCE_PROFILE_NAME="${INSTANCE_PROFILE_ARN##*/}"
  PROFILE_JSON="$(aws iam get-instance-profile --instance-profile-name "$INSTANCE_PROFILE_NAME" --output json 2>/dev/null || true)"
  INSTANCE_ROLE_NAME="$(jq -r '.InstanceProfile.Roles[0].RoleName // empty' <<<"$PROFILE_JSON" 2>/dev/null || true)"
fi
SG_IDS=($(jq -r '.SecurityGroups[].GroupId' <<<"$INSTANCE_JSON"))
VOLUME_IDS=($(jq -r '.BlockDeviceMappings[].Ebs.VolumeId' <<<"$INSTANCE_JSON"))
[[ "$INSTANCE_STATE" == "running" ]] || fail "instance is $INSTANCE_STATE; this helper will not start or stop it"
[[ -n "$PUBLIC_IPV4" ]] || fail "instance has no public IPv4; public HTTPS relay cannot be configured"
[[ ${#SG_IDS[@]} -gt 0 ]] || fail "instance has no security groups"
[[ ${#VOLUME_IDS[@]} -gt 0 ]] || fail "instance has no EBS volumes"

SSM_STATUS="$(aws ssm describe-instance-information --region "$REGION" \
  --filters "Key=InstanceIds,Values=$INSTANCE_ID" \
  --query 'InstanceInformationList[0].PingStatus' --output text 2>/dev/null || true)"
[[ "$SSM_STATUS" == "Online" ]] || SSM_STATUS="Not online / not registered"

show_instance() {
  note "AWS account and existing instance (read-only)"
  printf 'Account:       %s\nCaller:        %s\nRegion:        %s\nInstance:      %s\nState/type:    %s / %s\nPublic IPv4:   %s\nPrivate IPv4:  %s\nTest hostname: %s.nip.io\nSSM status:    %s\n' \
    "$ACCOUNT_ID" "$CALLER_ARN" "$REGION" "$INSTANCE_ID" "$INSTANCE_STATE" "$INSTANCE_TYPE" \
    "$PUBLIC_IPV4" "$PRIVATE_IPV4" "$PUBLIC_IPV4" "$SSM_STATUS"
  printf 'Instance profile: %s\nInstance role:    %s\n' "${INSTANCE_PROFILE_NAME:-none}" "${INSTANCE_ROLE_NAME:-unavailable}"
  printf 'Security groups: %s\nEBS volumes:     %s\n' "${SG_IDS[*]}" "${VOLUME_IDS[*]}"
  aws ec2 describe-volumes --region "$REGION" --volume-ids "${VOLUME_IDS[@]}" \
    --query 'Volumes[].{VolumeId:VolumeId,GiB:Size,Type:VolumeType,Encrypted:Encrypted,State:State}' \
    --output table
  printf '\nCurrent ingress rules:\n'
  aws ec2 describe-security-groups --region "$REGION" --group-ids "${SG_IDS[@]}" \
    --query 'SecurityGroups[].{GroupId:GroupId,GroupName:GroupName,Ingress:IpPermissions}' --output json \
    | jq -r '.[] | "GROUP \(.GroupId) (\(.GroupName))\n" + (.Ingress | tojson)'
}

backup_is_complete() {
  [[ -s "$BACKUP_FILE" ]] || return 1
  local set snapshot_json completed_count
  set="$(jq -r '.BackupSet // empty' "$BACKUP_FILE")"
  [[ -n "$set" ]] || return 1
  snapshot_json="$(aws ec2 describe-snapshots --region "$REGION" --owner-ids self \
    --snapshot-ids $(jq -r '.SnapshotIds[]' "$BACKUP_FILE") --output json 2>/dev/null)" || return 1
  completed_count="$(jq '[.Snapshots[] | select(.State == "completed")] | length' <<<"$snapshot_json")"
  [[ "$completed_count" -eq "${#VOLUME_IDS[@]}" ]] || return 1
  [[ "$(jq '.Snapshots | length' <<<"$snapshot_json")" -eq "${#VOLUME_IDS[@]}" ]] || return 1
  jq -e --arg id "$INSTANCE_ID" --arg set "$set" \
    'all(.Snapshots[]; any(.Tags[]?; .Key == "NoLagInstanceId" and .Value == $id) and any(.Tags[]?; .Key == "NoLagBackupSet" and .Value == $set))' \
    <<<"$snapshot_json" >/dev/null || return 1
  return 0
}

require_backup() {
  backup_is_complete || fail "no verified completed NoLag snapshot set found. Run '$0 backup' first."
  printf 'Verified completed snapshot set: %s\n' "$(jq -r '.BackupSet' "$BACKUP_FILE")"
  jq -r '.SnapshotIds[]' "$BACKUP_FILE" | sed 's/^/  /'
}


resolve_image_sha() {
  local image_sha="${1:-}"
  if [[ -z "$image_sha" ]]; then
    image_sha="$(curl -fsSL "https://api.github.com/repos/$REPO/git/ref/heads/$BRANCH" | jq -r '.object.sha')"
  fi
  [[ "$image_sha" =~ ^[0-9a-f]{40}$ ]] || fail "image SHA must be a 40-character lowercase commit SHA"
  printf '%s' "$image_sha"
}

ecr_registry() {
  printf '%s.dkr.ecr.%s.amazonaws.com' "$ACCOUNT_ID" "$REGION"
}

ecr_image_repository() {
  printf '%s/%s' "$(ecr_registry)" "$ECR_REPOSITORY"
}

ensure_ecr_repository() {
  local repository_json mutability
  if repository_json="$(aws ecr describe-repositories --region "$REGION" --repository-names "$ECR_REPOSITORY" --output json 2>/dev/null)"; then
    mutability="$(jq -r '.repositories[0].imageTagMutability // empty' <<<"$repository_json")"
    [[ "$mutability" == "IMMUTABLE" ]] || fail "existing ECR repository $ECR_REPOSITORY is not IMMUTABLE; refusing to change its tag policy automatically"
  else
    aws ecr create-repository --region "$REGION" --repository-name "$ECR_REPOSITORY" \
      --image-tag-mutability IMMUTABLE \
      --image-scanning-configuration scanOnPush=true \
      --encryption-configuration encryptionType=AES256 \
      --tags Key=Application,Value=NoLag Key=Purpose,Value=private-test-relay >/dev/null \
      || fail "could not create private ECR repository $ECR_REPOSITORY"
  fi
  aws ecr put-image-scanning-configuration --region "$REGION" \
    --repository-name "$ECR_REPOSITORY" --image-scanning-configuration scanOnPush=true >/dev/null
  local policy_error_file
  policy_error_file="$(mktemp)"
  if aws ecr get-repository-policy --region "$REGION" --repository-name "$ECR_REPOSITORY" --output json >/dev/null 2>"$policy_error_file"; then
    rm -f "$policy_error_file"
    fail "ECR repository $ECR_REPOSITORY has a resource policy. Review/remove it manually before continuing; the helper will not accept a shared repository."
  elif grep -q "RepositoryPolicyNotFoundException" "$policy_error_file"; then
    rm -f "$policy_error_file"
  else
    cat "$policy_error_file" >&2
    rm -f "$policy_error_file"
    fail "Could not verify that ECR repository $ECR_REPOSITORY has no resource policy; no deployment will proceed."
  fi
}

verify_ecr_image() {
  local image_sha="$1" selected digest
  selected="$STATE_DIR/selected-ecr-image.json"
  [[ -s "$selected" ]] || fail "No pinned private ECR image found. Run '$0 publish-ecr' first."
  jq -e --arg sha "$image_sha" --arg account "$ACCOUNT_ID" --arg region "$REGION" \
    '.CommitSha == $sha and .AccountId == $account and .Region == $region' "$selected" >/dev/null \
    || fail "The pinned ECR image does not match commit/account/region. Run publish-ecr for this exact SHA."
  digest="$(aws ecr describe-images --region "$REGION" --repository-name "$ECR_REPOSITORY" \
    --image-ids "imageTag=sha-$image_sha" --query 'imageDetails[0].imageDigest' --output text 2>/dev/null)" \
    || fail "The selected commit image is missing from private ECR."
  [[ "$digest" == "$(jq -r '.ImageDigest' "$selected")" ]] \
    || fail "The ECR digest no longer matches the pinned deployment manifest."
  printf 'Verified private ECR image: %s:sha-%s (%s)\n' "$(ecr_image_repository)" "$image_sha" "$digest"
}

publish_ecr_image() {
  local image_sha="$1" image_tag ghcr_image ecr_image existing_digest docker_dir ghcr_token image_platform digest
  command -v docker >/dev/null 2>&1 || fail "Docker CLI is required in CloudShell."
  docker info >/dev/null 2>&1 || fail "Docker is not running in CloudShell. Restart the CloudShell environment and retry."
  ensure_ecr_repository
  image_tag="sha-$image_sha"
  ghcr_image="$IMAGE_NAME:$image_tag"
  ecr_image="$(ecr_image_repository):$image_tag"
  existing_digest="$(aws ecr describe-images --region "$REGION" --repository-name "$ECR_REPOSITORY" \
    --image-ids "imageTag=$image_tag" --query 'imageDetails[0].imageDigest' --output text 2>/dev/null || true)"
  if [[ "$existing_digest" == sha256:* ]]; then
    [[ -s "$STATE_DIR/selected-ecr-image.json" ]] \
      || fail "ECR already contains this immutable commit tag, but CloudShell has no prior digest record. Refusing to trust an unverified existing image."
    jq -e --arg sha "$image_sha" --arg account "$ACCOUNT_ID" --arg region "$REGION" --arg digest "$existing_digest" \
      '.CommitSha == $sha and .AccountId == $account and .Region == $region and .ImageDigest == $digest' \
      "$STATE_DIR/selected-ecr-image.json" >/dev/null \
      || fail "The existing immutable ECR tag does not match CloudShell's previous digest record. Refusing to deploy it."
    printf 'Verified the existing immutable ECR image against the previous CloudShell digest record.\n'
  else
    docker_dir="$(mktemp -d)"
    chmod 0700 "$docker_dir"
    export DOCKER_CONFIG="$docker_dir"
    trap 'rm -rf "$docker_dir"; unset DOCKER_CONFIG ghcr_token' EXIT
    aws ecr get-login-password --region "$REGION" | docker login --username AWS --password-stdin "$(ecr_registry)" >/dev/null
    printf 'A temporary GitHub credential is needed to read the private GHCR package.\n'
    printf 'Create a classic token with read:packages only; enter it here, not in chat or a command.\n'
    read -r -s -p 'GitHub PAT (input hidden): ' ghcr_token
    printf '\n'
    [[ -n "$ghcr_token" ]] || fail "No GitHub token was entered."
    printf '%s' "$ghcr_token" | docker login ghcr.io --username YakoubBatouche --password-stdin >/dev/null
    unset ghcr_token
    printf 'Pulling the pinned AMD64 relay image from private GHCR...\n'
    docker pull --platform linux/amd64 "$ghcr_image"
    image_platform="$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$ghcr_image")"
    [[ "$image_platform" == "linux/amd64" ]] || fail "Expected linux/amd64 relay image; received $image_platform."
    docker tag "$ghcr_image" "$ecr_image"
    printf 'Pushing the immutable test image to private ECR...\n'
    docker push "$ecr_image"
    rm -rf "$docker_dir"
    unset DOCKER_CONFIG
    trap - EXIT
  fi
  digest="$(aws ecr describe-images --region "$REGION" --repository-name "$ECR_REPOSITORY" \
    --image-ids "imageTag=$image_tag" --query 'imageDetails[0].imageDigest' --output text)"
  [[ "$digest" == sha256:* ]] || fail "ECR did not return a valid image digest after transfer."
  jq -n --arg sha "$image_sha" --arg account "$ACCOUNT_ID" --arg region "$REGION" \
    --arg image "$(ecr_image_repository):$image_tag" --arg digest "$digest" \
    '{CommitSha:$sha,AccountId:$account,Region:$region,ImageUri:$image,ImageDigest:$digest,VerifiedAt:(now|todate)}' \
    > "$STATE_DIR/selected-ecr-image.json"
  chmod 0600 "$STATE_DIR/selected-ecr-image.json"
  printf '\nPrivate ECR image is ready:\n  %s\n  Digest: %s\n' "$(ecr_image_repository):$image_tag" "$digest"
}

ensure_instance_ecr_pull_policy() {
  local role="$INSTANCE_ROLE_NAME" repo_arn existing policy policy_names
  [[ -n "$role" ]] || fail "The EC2 instance has no readable IAM instance-profile role. SSM may work through an alternate registration, but private ECR pull cannot be enabled safely."
  repo_arn="arn:aws:ecr:$REGION:$ACCOUNT_ID:repository/$ECR_REPOSITORY"
  policy_names="$(aws iam list-role-policies --role-name "$role" --query PolicyNames --output json 2>/dev/null)" \
    || fail "Cannot list inline policies for EC2 role $role. The account needs iam:ListRolePolicies; no IAM policy was changed."
  if jq -e --arg name "$ECR_PULL_POLICY_NAME" 'index($name) != null' <<<"$policy_names" >/dev/null; then
    existing="$(aws iam get-role-policy --role-name "$role" --policy-name "$ECR_PULL_POLICY_NAME" --query PolicyDocument --output json 2>/dev/null)" \
      || fail "The $ECR_PULL_POLICY_NAME policy already exists but cannot be read. The helper will not overwrite an unreadable policy."
    jq -e --arg arn "$repo_arn" '
      .Version == "2012-10-17"
      and (.Statement | length) == 2
      and any(.Statement[]; .Sid == "GetEcrAuthorizationToken" and .Effect == "Allow"
        and .Action == ["ecr:GetAuthorizationToken"] and .Resource == "*")
      and any(.Statement[]; .Sid == "PullOnlyNoLagRelayRepository" and .Effect == "Allow"
        and .Action == ["ecr:BatchCheckLayerAvailability","ecr:BatchGetImage","ecr:GetDownloadUrlForLayer"]
        and .Resource == $arn)
    ' <<<"$existing" >/dev/null || fail "An inline policy named $ECR_PULL_POLICY_NAME already exists on role $role but is not exactly the required scoped ECR read policy. Review it manually; it was not overwritten."
    printf 'Existing scoped ECR pull policy verified on role %s.\n' "$role"
    return
  fi
  policy="$(jq -n --arg arn "$repo_arn" '{
    Version:"2012-10-17",
    Statement:[
      {Sid:"GetEcrAuthorizationToken",Effect:"Allow",Action:["ecr:GetAuthorizationToken"],Resource:"*"},
      {Sid:"PullOnlyNoLagRelayRepository",Effect:"Allow",Action:["ecr:BatchCheckLayerAvailability","ecr:BatchGetImage","ecr:GetDownloadUrlForLayer"],Resource:$arn}
    ]
  }')"
  aws iam put-role-policy --role-name "$role" --policy-name "$ECR_PULL_POLICY_NAME" --policy-document "$policy" >/dev/null \
    || fail "Could not add the repository-scoped ECR pull policy to EC2 role $role. The account needs iam:PutRolePolicy permission."
  printf 'Added a narrow ECR pull policy to EC2 role %s (only %s). Existing SSM permissions were left untouched.\n' "$role" "$repo_arn"
}

rule_is_open_to_world() {
  local group="$1" protocol="$2" port="$3" sg_json
  sg_json="$(aws ec2 describe-security-groups --region "$REGION" --group-ids "$group" --output json)"
  jq -e --arg proto "$protocol" --argjson port "$port" '
    any(.SecurityGroups[0].IpPermissions[]?;
      ((.IpProtocol == "-1") or
       (.IpProtocol == $proto and .FromPort != null and .ToPort != null
        and .FromPort <= $port and .ToPort >= $port))
      and any(.IpRanges[]?; .CidrIp == "0.0.0.0/0"))
  ' <<<"$sg_json" >/dev/null
}

ensure_port() {
  local group="$1" protocol="$2" port="$3" eni_json non_target_interfaces
  if rule_is_open_to_world "$group" "$protocol" "$port"; then
    printf 'Already allowed: %s %s/%s\n' "$group" "$protocol" "$port"
    return
  fi
  eni_json="$(aws ec2 describe-network-interfaces --region "$REGION" \
    --filters "Name=group-id,Values=$group" --output json)"
  non_target_interfaces="$(jq -r --arg id "$INSTANCE_ID" \
    '[.NetworkInterfaces[] | select(.Attachment.InstanceId != $id) | .NetworkInterfaceId] | unique | join(",")' \
    <<<"$eni_json")"
  [[ -z "$non_target_interfaces" ]] || fail "security group $group is attached to non-target network interfaces ($non_target_interfaces); refusing to broaden it"
  aws ec2 authorize-security-group-ingress --region "$REGION" --group-id "$group" \
    --protocol "$protocol" --port "$port" --cidr 0.0.0.0/0 >/dev/null \
    || fail "could not add $protocol/$port to $group"
  printf 'Added: %s %s/%s from 0.0.0.0/0\n' "$group" "$protocol" "$port"
}

case "$MODE" in
  preflight)
    show_instance
    cat <<'INFO'
Preflight made no AWS changes.
Run the next stages separately and review each prompt:
  publish-ecr private GHCR-to-ECR image copy; requires hidden read:packages token.
  backup      billable EBS snapshots; requires typed confirmation.
  open-ports  TCP 80/443 and UDP 4434 only; requires typed confirmation.
  deploy      SSM installation; requires backup, private ECR image, ports and SSM Online.
INFO
    ;;

  backup)
    show_instance
    VOLUME_JSON="$(aws ec2 describe-volumes --region "$REGION" --volume-ids "${VOLUME_IDS[@]}" --output json)"
    TOTAL_GIB="$(jq '[.Volumes[].Size] | add' <<<"$VOLUME_JSON")"
    BACKUP_SET="$(date -u +%Y%m%dT%H%M%SZ)"
    printf 'This creates one crash-consistent snapshot per attached EBS volume.\n'
    printf 'Instance: %s | volumes: %s | provisioned capacity: %s GiB\n' "$INSTANCE_ID" "${#VOLUME_IDS[@]}" "$TOTAL_GIB"
    printf 'EBS snapshots incur storage charges. Actual stored data/cost cannot be inferred from provisioned GiB alone; review current EBS pricing for %s.\n' "$REGION"
    read -r -p 'Type CREATE NOLAG SNAPSHOTS to continue: ' approval
    [[ "$approval" == "CREATE NOLAG SNAPSHOTS" ]] || fail "snapshot creation cancelled"
    RAW="$(aws ec2 create-snapshots --region "$REGION" \
      --instance-specification "InstanceId=$INSTANCE_ID" \
      --description "NoLag pre-deployment rollback point $BACKUP_SET" \
      --copy-tags-from-source volume \
      --tag-specifications "ResourceType=snapshot,Tags=[{Key=Name,Value=NoLag-predeploy-$BACKUP_SET},{Key=NoLagInstanceId,Value=$INSTANCE_ID},{Key=NoLagBackupSet,Value=$BACKUP_SET},{Key=Purpose,Value=predeployment-rollback}]" \
      --output json)"
    SNAPSHOT_IDS=($(jq -r '.Snapshots[].SnapshotId' <<<"$RAW"))
    [[ "${#SNAPSHOT_IDS[@]}" -eq "${#VOLUME_IDS[@]}" ]] || fail "AWS did not return one snapshot per attached volume"
    printf 'Created snapshots: %s\n' "${SNAPSHOT_IDS[*]}"
    aws ec2 wait snapshot-completed --region "$REGION" --snapshot-ids "${SNAPSHOT_IDS[@]}"
    FINAL="$(aws ec2 describe-snapshots --region "$REGION" --owner-ids self --snapshot-ids "${SNAPSHOT_IDS[@]}" --output json)"
    [[ "$(jq '[.Snapshots[] | select(.State == "completed")] | length' <<<"$FINAL")" -eq "${#VOLUME_IDS[@]}" ]] \
      || fail "not every snapshot reached completed state"
    SG_BEFORE="$(aws ec2 describe-security-groups --region "$REGION" --group-ids "${SG_IDS[@]}" --output json)"
    jq -n --arg instance "$INSTANCE_ID" --arg region "$REGION" --arg set "$BACKUP_SET" \
      --argjson ids "$(jq -c '.Snapshots[].SnapshotId' <<<"$FINAL" | jq -s '.')" \
      --argjson snapshots "$(jq -c '.Snapshots' <<<"$FINAL")" \
      --argjson security_groups "$SG_BEFORE" \
      '{InstanceId:$instance,Region:$region,BackupSet:$set,SnapshotIds:$ids,Snapshots:$snapshots,SecurityGroupsBefore:$security_groups,CreatedAt:(now|todate)}' \
      > "$BACKUP_FILE"
    chmod 0600 "$BACKUP_FILE"
    printf '\nCompleted snapshot set saved in CloudShell: %s\n' "$BACKUP_FILE"
    printf 'Snapshots are completed, but a full restore has not been rehearsed.\n'
    ;;

  publish-ecr)
    IMAGE_SHA="$(resolve_image_sha "${2:-}")"
    note "Copy immutable relay image into private Amazon ECR"
    printf 'AWS account: %s\nRegion: %s\nSource: %s:sha-%s (private GHCR)\nDestination: %s:sha-%s (private ECR)\n' \
      "$ACCOUNT_ID" "$REGION" "$IMAGE_NAME" "$IMAGE_SHA" "$(ecr_image_repository)" "$IMAGE_SHA"
    publish_ecr_image "$IMAGE_SHA"
    ;;

  open-ports)
    require_backup
    IMAGE_SHA="$(resolve_image_sha "${2:-}")"
    verify_ecr_image "$IMAGE_SHA"
    printf '%s\n' "$IMAGE_SHA" > "$STATE_DIR/selected-image-sha"
    chmod 0600 "$STATE_DIR/selected-image-sha"
    show_instance
    # Preflight every attached group before adding any rule, to avoid partial
    # exposure when a group is shared with another EC2 instance.
    for group in "${SG_IDS[@]}"; do
      ENI_JSON="$(aws ec2 describe-network-interfaces --region "$REGION" --filters "Name=group-id,Values=$group" --output json)"
      NON_TARGET_INTERFACES="$(jq -r --arg id "$INSTANCE_ID" '[.NetworkInterfaces[] | select(.Attachment.InstanceId != $id) | .NetworkInterfaceId] | unique | join(",")' <<<"$ENI_JSON")"
      [[ -z "$NON_TARGET_INTERFACES" ]] || fail "security group $group is attached to non-target network interfaces ($NON_TARGET_INTERFACES); refusing to broaden it"
    done
    cat <<'PORTS'
This stage can add only:
  TCP 80    Caddy HTTP/ACME challenge
  TCP 443   HTTPS coordinator API
  UDP 4434  authenticated NoLag relay
All three are opened to 0.0.0.0/0. No SSH, admin (8090), health (8088) or coordinator HTTP (8091) rule is changed.
PORTS
    printf 'The selected immutable private ECR image is: %s:sha-%s\n' "$(ecr_image_repository)" "$IMAGE_SHA"
    read -r -p 'Type OPEN NOLAG TEST PORTS to continue: ' approval
    [[ "$approval" == "OPEN NOLAG TEST PORTS" ]] || fail "security-group changes cancelled"
    for group in "${SG_IDS[@]}"; do
      ensure_port "$group" tcp 80
      ensure_port "$group" tcp 443
      ensure_port "$group" udp 4434
    done
    printf '\nIngress setup complete. Existing SSH and unrelated rules were left untouched.\n'
    ;;

  deploy)
    require_backup
    for group in "${SG_IDS[@]}"; do
      rule_is_open_to_world "$group" tcp 80 || fail "TCP 80 is not open in $group; run open-ports first"
      rule_is_open_to_world "$group" tcp 443 || fail "TCP 443 is not open in $group; run open-ports first"
      rule_is_open_to_world "$group" udp 4434 || fail "UDP 4434 is not open in $group; run open-ports first"
    done
    [[ "$SSM_STATUS" == "Online" ]] || fail "SSM is not Online. Attach AmazonSSMManagedInstanceCore to the existing instance role and ensure SSM Agent can reach Systems Manager; this helper will not edit IAM."

    [[ -s "$STATE_DIR/selected-image-sha" ]] || fail "No image SHA was pinned by open-ports. Run open-ports first."
    PINNED_IMAGE_SHA="$(cat "$STATE_DIR/selected-image-sha")"
    [[ "$PINNED_IMAGE_SHA" =~ ^[0-9a-f]{40}$ ]] || fail "Pinned image SHA in CloudShell state is invalid."
    if [[ -n "${2:-}" ]]; then
      IMAGE_SHA="$(resolve_image_sha "$2")"
      [[ "$IMAGE_SHA" == "$PINNED_IMAGE_SHA" ]] || fail "Deploy SHA does not match the SHA selected during open-ports."
    else
      IMAGE_SHA="$PINNED_IMAGE_SHA"
    fi
    verify_ecr_image "$IMAGE_SHA"
    IMAGE_TAG="sha-$IMAGE_SHA"
    ECR_REGISTRY="$(ecr_registry)"
    ECR_IMAGE_REPOSITORY="$(ecr_image_repository)"
    note "Ready to deploy existing EC2 test node"
    printf 'Instance: %s\nImage: %s:%s\nDomain: https://%s.nip.io\n' "$INSTANCE_ID" "$ECR_IMAGE_REPOSITORY" "$IMAGE_TAG" "$PUBLIC_IPV4"
    printf 'A 12-hour one-time device-pairing code will be generated on the EC2 host.\n'
    printf 'This also adds one least-privilege inline IAM policy to the EC2 instance role so it can pull this ECR repository.\n'
    printf 'The policy grants ecr:GetAuthorizationToken and read-only pull actions for %s only.\n' "$ECR_REPOSITORY"
    read -r -p 'Type DEPLOY NOLAG TEST RELAY to continue: ' approval
    [[ "$approval" == "DEPLOY NOLAG TEST RELAY" ]] || fail "deployment cancelled"
    ensure_instance_ecr_pull_policy

    REMOTE_SCRIPT="$(cat <<'REMOTE_EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
IMAGE_SHA="@@IMAGE_SHA@@"
PUBLIC_IPV4="@@PUBLIC_IPV4@@"
AWS_REGION="@@AWS_REGION@@"
ECR_REGISTRY="@@ECR_REGISTRY@@"
ECR_IMAGE_REPOSITORY="@@ECR_IMAGE_REPOSITORY@@"
IMAGE="$ECR_IMAGE_REPOSITORY:sha-$IMAGE_SHA"
DOMAIN="$PUBLIC_IPV4.nip.io"
COMPOSE_VERSION="v5.6.1"
COMPOSE_SHA256="47737f4236e6d3ccea7291995203f8f018058783b4c3a9469119811a0b5db8c0"

source /etc/os-release
[[ "$ID" == "amzn" && "$VERSION_ID" == 2023* ]] || { echo "Expected Amazon Linux 2023; found $PRETTY_NAME"; exit 1; }
[[ "$(uname -m)" == "x86_64" ]] || { echo "Expected x86_64 EC2 architecture"; exit 1; }
for existing in /etc/nolag/relay.env /etc/nolag/coordinator-private.hex /etc/nolag/relay-policy.json \
  /opt/nolag/relay /var/lib/nolag/coordinator /var/lib/nolag/caddy-data /var/lib/nolag/caddy-config; do
  [[ ! -e "$existing" ]] || {
    echo "Existing NoLag config/state found at $existing. Refusing to overwrite; inspect and back it up first."; exit 1;
  }
done
if systemctl cat nolag-relay.service >/dev/null 2>&1; then
  echo "Existing nolag-relay.service detected. Refusing to replace it."
  exit 1
fi

BOOTSTRAP_LOG="/var/log/nolag-cloudshell-bootstrap.log"
# Amazon Linux 2023 ships curl-minimal, which provides the curl CLI. Installing the full curl
# package alongside curl-minimal causes a DNF package conflict, so preserve the existing provider.
dnf install -y docker git jq openssl >"$BOOTSTRAP_LOG" 2>&1 || { tail -n 60 "$BOOTSTRAP_LOG"; exit 1; }
command -v curl >/dev/null 2>&1 || { echo "curl command is unavailable after package installation."; exit 1; }
systemctl enable --now docker
install -d -m 0755 /usr/local/lib/docker/cli-plugins
curl -fsSL "https://github.com/docker/compose/releases/download/$COMPOSE_VERSION/docker-compose-linux-x86_64" \
  -o /usr/local/lib/docker/cli-plugins/docker-compose >>"$BOOTSTRAP_LOG" 2>&1 || { tail -n 60 "$BOOTSTRAP_LOG"; exit 1; }
echo "$COMPOSE_SHA256  /usr/local/lib/docker/cli-plugins/docker-compose" | sha256sum -c -
chmod 0755 /usr/local/lib/docker/cli-plugins/docker-compose
docker compose version
aws --version
aws ecr get-login-password --region "$AWS_REGION" | docker login --username AWS --password-stdin "$ECR_REGISTRY" >>"$BOOTSTRAP_LOG" 2>&1 || { tail -n 80 "$BOOTSTRAP_LOG"; exit 1; }

WORK="$(mktemp -d)"
trap 'docker logout "$ECR_REGISTRY" >/dev/null 2>&1 || true; rm -rf "$WORK"' EXIT
mkdir -p "$WORK/repo"
git -C "$WORK/repo" init -q
git -C "$WORK/repo" remote add origin https://github.com/YakoubBatouche/NoLag.git
git -C "$WORK/repo" fetch --quiet --depth=1 origin "$IMAGE_SHA"
git -C "$WORK/repo" checkout --quiet --detach FETCH_HEAD
[[ "$(git -C "$WORK/repo" rev-parse HEAD)" == "$IMAGE_SHA" ]] || {
  echo "Could not check out the exact immutable image source commit."; exit 1;
}
install -d -m 0755 /opt/nolag/relay /etc/nolag
install -d -m 0700 -o 65532 -g 65532 /var/lib/nolag/coordinator
install -d -m 0700 -o 1000 -g 1000 /var/lib/nolag/caddy-data /var/lib/nolag/caddy-config
install -m 0644 "$WORK/repo/deploy/relay/compose.yaml" /opt/nolag/relay/compose.yaml
install -m 0644 "$WORK/repo/deploy/relay/Caddyfile" /opt/nolag/relay/Caddyfile
install -m 0755 "$WORK/repo/deploy/relay/deploy.sh" /opt/nolag/relay/deploy.sh
install -m 0644 "$WORK/repo/deploy/relay/policy.example.json" /etc/nolag/relay-policy.json

docker pull "$IMAGE" >>"$BOOTSTRAP_LOG" 2>&1 || { tail -n 80 "$BOOTSTRAP_LOG"; exit 1; }
docker run --rm --network none --user 0 --volume /etc/nolag:/etc/nolag:rw \
  --entrypoint /usr/local/bin/nolag-relay-keygen "$IMAGE" \
  --private-key /etc/nolag/coordinator-private.hex --public-key /etc/nolag/coordinator-public.hex
chown 65532:65532 /etc/nolag/coordinator-private.hex
chmod 0400 /etc/nolag/coordinator-private.hex

ADMIN_TOKEN="$(openssl rand -hex 32)"
PAIRING_CODE="$(openssl rand -hex 32)"
PAIRING_EXPIRES="$(( $(date -u +%s) + 12 * 60 * 60 ))"
PUBLIC_KEY="$(cat /etc/nolag/coordinator-public.hex)"
umask 077
cat > /etc/nolag/relay.env <<EOF
NOLAG_RELAY_IMAGE_REPOSITORY=$ECR_IMAGE_REPOSITORY
NOLAG_RELAY_IMAGE_TAG=sha-$IMAGE_SHA
NOLAG_RELAY_ADMIN_BIND=127.0.0.1:8090
NOLAG_RELAY_ADMIN_TOKEN=$ADMIN_TOKEN
NOLAG_COORDINATOR_PUBLIC_KEY=$PUBLIC_KEY
NOLAG_COORDINATOR_BIND=127.0.0.1:8091
NOLAG_COORDINATOR_RELAY_ADDRESS=$PUBLIC_IPV4:4434
NOLAG_COORDINATOR_PAIRING_CODE=$PAIRING_CODE
NOLAG_COORDINATOR_PAIRING_EXPIRES_UNIX=$PAIRING_EXPIRES
NOLAG_COORDINATOR_DOMAIN=$DOMAIN
NOLAG_COORDINATOR_SIGNING_KEY_FILE=/etc/nolag/coordinator-private.hex
NOLAG_COORDINATOR_SIGNING_KEY_HOST_FILE=/etc/nolag/coordinator-private.hex
NOLAG_COORDINATOR_STATE_FILE=/var/lib/nolag/coordinator/device.json
NOLAG_COORDINATOR_STATE_DIR=/var/lib/nolag/coordinator
NOLAG_COORDINATOR_CADDY_DATA_DIR=/var/lib/nolag/caddy-data
NOLAG_COORDINATOR_CADDY_CONFIG_DIR=/var/lib/nolag/caddy-config
EOF
chmod 0600 /etc/nolag/relay.env

bash /opt/nolag/relay/deploy.sh >"$BOOTSTRAP_LOG" 2>&1 || { tail -n 100 "$BOOTSTRAP_LOG"; exit 1; }
printf '\nCOORDINATOR_URL=https://%s\n' "$DOMAIN"
printf 'PAIRING_CODE=%s\n' "$PAIRING_CODE"
printf 'PAIRING_CODE_EXPIRES_UTC=%s\n' "$(date -u -d "@$PAIRING_EXPIRES" '+%Y-%m-%d %H:%M:%S UTC')"
printf 'RELAY_UDP=%s:4434\n' "$PUBLIC_IPV4"
printf 'Pair this one PC before expiry. Private key and admin token were not printed.\n'
REMOTE_EOF
)"
    REMOTE_SCRIPT="${REMOTE_SCRIPT//@@IMAGE_SHA@@/$IMAGE_SHA}"
    REMOTE_SCRIPT="${REMOTE_SCRIPT//@@PUBLIC_IPV4@@/$PUBLIC_IPV4}"
    REMOTE_SCRIPT="${REMOTE_SCRIPT//@@AWS_REGION@@/$REGION}"
    REMOTE_SCRIPT="${REMOTE_SCRIPT//@@ECR_REGISTRY@@/$ECR_REGISTRY}"
    REMOTE_SCRIPT="${REMOTE_SCRIPT//@@ECR_IMAGE_REPOSITORY@@/$ECR_IMAGE_REPOSITORY}"
    B64="$(printf '%s' "$REMOTE_SCRIPT" | base64 | tr -d '\n')"
    COMMAND_TEXT="printf '%s' '$B64' | base64 -d > /tmp/nolag-cloudshell-deploy.sh && chmod 0700 /tmp/nolag-cloudshell-deploy.sh && /bin/bash /tmp/nolag-cloudshell-deploy.sh"
    PARAM_FILE="$(mktemp)"
    trap 'rm -f "$PARAM_FILE"' EXIT
    jq -n --arg command "$COMMAND_TEXT" '{commands:[$command]}' > "$PARAM_FILE"
    COMMAND_ID="$(aws ssm send-command --region "$REGION" --instance-ids "$INSTANCE_ID" \
      --document-name AWS-RunShellScript --comment "NoLag private Stockholm test relay deployment" \
      --timeout-seconds 1800 --parameters "file://$PARAM_FILE" \
      --query 'Command.CommandId' --output text)"
    rm -f "$PARAM_FILE"
    trap - EXIT
    printf 'SSM command: %s\n' "$COMMAND_ID"
    for attempt in $(seq 1 180); do
      INVOCATION="$(aws ssm get-command-invocation --region "$REGION" \
        --command-id "$COMMAND_ID" --instance-id "$INSTANCE_ID" --output json 2>/dev/null || true)"
      STATUS="$(jq -r '.Status // empty' <<<"$INVOCATION" 2>/dev/null || true)"
      case "$STATUS" in
        Success)
          printf '\n--- EC2 deployment output ---\n'
          jq -r '.StandardOutputContent // empty' <<<"$INVOCATION"
          printf '\nSSM deployment completed successfully.\n'
          exit 0
          ;;
        Failed|TimedOut|Cancelled|Cancelling)
          printf '\n--- EC2 deployment output ---\n'
          jq -r '.StandardOutputContent // empty' <<<"$INVOCATION"
          printf '\n--- EC2 deployment errors ---\n' >&2
          jq -r '.StandardErrorContent // empty' <<<"$INVOCATION" >&2
          fail "SSM deployment ended with status $STATUS"
          ;;
      esac
      sleep 5
    done
    fail "SSM command is still running. Command ID: $COMMAND_ID. Check Systems Manager > Run Command; do not launch a second deployment."
    ;;
esac
