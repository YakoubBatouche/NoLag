# Relay node deployment

The relay is deliberately fail-closed. It supports either (a) an explicit operator-verified static destination/port allowlist, or (b) strict `sessionDestinationsOnly` mode, where only exact public UDP endpoints carried in signed v2 session provisions are permitted. The checked-in example selects session-only mode and cannot forward traffic until a valid v2 provision is issued.

For a free-first Oracle Cloud Ubuntu 24.04 VM setup (including ARM64), see [the OCI deployment guide](../oci/README.md).

## What CI publishes

The `.github/workflows/relay-publish.yml` workflow builds and publishes a multi-platform Docker image for **linux/amd64 and linux/arm64**:

- `ghcr.io/yakoubbatouche/nolag-relay:main` for pushes to `main`;
- `ghcr.io/yakoubbatouche/nolag-relay:sha-<commit>` for every published build, including pushes to `feature/route-measurements`;
- `ghcr.io/yakoubbatouche/nolag-relay:vX.Y.Z` for version tags beginning with `v`.

Each published image includes BuildKit provenance and an SBOM. CI verifies that the immutable commit tag's manifest includes both architectures. The immutable `sha-` tag is preferred for controlled rollouts. GitHub Container Registry packages stay private. The AWS CloudShell helper uses a temporary GitHub token entered through a hidden prompt to copy the exact `linux/amd64` build into a private, tag-immutable Amazon ECR repository. The EC2 instance receives only repository-scoped ECR pull permissions through its existing instance-profile role. The token is not written to the repository, EC2 instance, or deployment state. **Do not make the GHCR package public.** The user-side token needs only the `read:packages` scope and should be revoked after the image has been copied if it was created only for this transfer.

## Existing AWS test instance (private ECR)

For the already-running Amazon Linux 2023 EC2 test instance in `eu-north-1`, use the staged CloudShell helper. It does not create, stop, resize, reboot or replace the instance. Run these stages separately from AWS CloudShell after the merge commit's private GHCR publish workflow has succeeded:

```bash
curl --fail --location --silent --show-error \
  https://raw.githubusercontent.com/YakoubBatouche/NoLag/main/deploy/relay/aws-cloudshell-setup.sh \
  --output ~/aws-cloudshell-setup.sh
chmod 0700 ~/aws-cloudshell-setup.sh
bash ~/aws-cloudshell-setup.sh preflight
bash ~/aws-cloudshell-setup.sh publish-ecr
bash ~/aws-cloudshell-setup.sh backup
bash ~/aws-cloudshell-setup.sh open-ports
bash ~/aws-cloudshell-setup.sh deploy
```

The `publish-ecr` stage creates a private immutable ECR repository with scan-on-push enabled, then asks for a classic GitHub personal access token through a hidden prompt. The token needs only `read:packages` so CloudShell can copy the exact immutable AMD64 image from the private GHCR package into ECR. Never paste the token into a command, chat or source file; revoke it after the copy if it was created only for this transfer. The helper uses a temporary Docker configuration and removes it on success or failure.

The `backup` stage creates and waits for one crash-consistent EBS snapshot per attached volume; snapshot storage is billable. The `open-ports` stage asks before adding only TCP 80, TCP 443 and UDP 4434 to the instance's security group. The `deploy` stage asks before adding one inline IAM policy to the existing EC2 role: ECR token access plus read-only pull permissions scoped to the NoLag ECR repository. SSM permissions and unrelated security-group rules are not edited. Each stage verifies prerequisites and fails closed if the account, instance, snapshot, ECR image, IAM role or service state does not match expectations.

The CloudShell caller must be allowed to inspect the EC2 instance, volumes, network interfaces and security groups; create and describe EBS snapshots; create, scan, inspect resource policies, authenticate to, and push images to the private ECR repository; authorize the three ingress rules; send and inspect SSM commands; and list/read/add the single inline policy on the existing instance role (`iam:ListRolePolicies`, `iam:GetRolePolicy`, `iam:PutRolePolicy`). The EC2 instance role must retain its existing Systems Manager permissions. The helper does not attach or replace an IAM role.

The deployed coordinator uses a one-time pairing code that expires after 12 hours. Keep the code private. Pair the NoLag Windows app using the printed HTTPS URL and code; do not paste the code into chat. Deployment output includes the public UDP relay endpoint, but a successful health check does not prove League forwarding or lower in-game ping.

`open-ports` exposes the relay only on UDP 4434 and the HTTPS coordinator on TCP 80/443. Health (8088) and admin (8090/8091) endpoints remain loopback-only. The single test relay is in Stockholm; it is not a multi-region production network.

## Required game policy (do not guess)

1. Prefer `sessionDestinationsOnly: true` for League test sessions. It requires empty global lists and accepts only exact public UDP IP:port tuples in a coordinator-signed v2 provision (up to 16 endpoints per session).
2. The temporary operator provisioner can issue v2 grants with repeated `--udp-destination IP:PORT` arguments after the actual League process endpoints have been observed and verified. Never guess these endpoints or convert local router-forwarding ports into server allowlists.
3. If static mode is used for another purpose, create `/etc/nolag/relay-policy.json` with only authoritative verified destinations and ports. Do not use broad cloud-provider allocations or default routes. The Rust relay remains the final enforcement layer and denies private, loopback, link-local, shared-address-space, multicast, broadcast and unspecified destinations.
4. In session-only mode, unprovisioned/legacy sessions cannot forward any game data. Grant entries are attached to the authenticated session, removed on revocation and cleaned up at provision expiry. Idle-but-unhandshaken grants are retained until expiry so they cannot be lost before the first client handshake.

No production Riot destination list is checked in because the server endpoint set has not been authoritatively established. Session-only mode makes the policy deployable without guessing a static CIDR, but it does not itself discover endpoints or provide an end-user coordinator.

## VPS requirements

Use a fresh supported 64-bit Linux VPS (Debian 12 or Ubuntu 22.04/24.04), Docker Engine with the Compose v2 plugin, Python 3, curl, and OpenSSL. The VPS must have a public UDP endpoint. Keep the host patched and restrict SSH to trusted administrator IPs.

The Compose bundle uses host networking so the relay's UDP listener is reachable on the VPS public interface while the health endpoint and admin API remain bound to loopback on the host. It runs as UID/GID 65532, drops Linux capabilities, enables read-only root filesystem and no-new-privileges, limits temporary storage and rotates container logs.

## First-time setup

From a trusted checkout of this repository on the VPS:

```bash
sudo install -d -m 0755 /opt/nolag/relay
sudo install -d -m 0700 /etc/nolag
sudo install -m 0644 deploy/relay/compose.yaml /opt/nolag/relay/compose.yaml
sudo install -m 0755 deploy/relay/deploy.sh /opt/nolag/relay/deploy.sh
sudo install -m 0600 deploy/relay/.env.example /etc/nolag/relay.env
sudo install -m 0644 deploy/relay/policy.example.json /etc/nolag/relay-policy.json
sudoedit /etc/nolag/relay.env
sudoedit /etc/nolag/relay-policy.json
```

In `relay.env`, replace the placeholders:
- `NOLAG_RELAY_ADMIN_BIND=127.0.0.1:8090`;
- `NOLAG_RELAY_ADMIN_TOKEN`: generate at least 32 random bytes, e.g. `openssl rand -hex 32`;
- `NOLAG_COORDINATOR_PUBLIC_KEY`: the 32-byte public key (64 hex characters) corresponding to the operator's Ed25519 signing key.

Generate the signing key pair using the `nolag-provisioner keygen` command in [the provisioner guide](../../crates/nolag-provisioner/README.md). Keep the private signing key offline or in a dedicated secret manager. Only the public key belongs on the relay.

If the GHCR package is private, authenticate first:

```bash
echo "$GHCR_READ_TOKEN" | sudo docker login ghcr.io --username YOUR_GITHUB_USERNAME --password-stdin
```

The token must have `read:packages`; do not paste it into chat, source control or command history. Prefer a temporary environment variable or secret manager.

Then deploy:

```bash
sudo /opt/nolag/relay/deploy.sh
```

The script checks Docker/Compose, validates either strict session-only mode or a verified static JSON policy and the secret configuration without executing the env file, validates the Compose model, pulls the selected image, starts the service and checks `http://127.0.0.1:8088/healthz`. Select an immutable build with `sudo env NOLAG_RELAY_IMAGE_TAG=sha-<commit> /opt/nolag/relay/deploy.sh`; the default is `main`.

## Network exposure

- Allow inbound **UDP 4434** to the VPS from client networks. The tunnel protocol authenticates sessions, but an exposed UDP service still needs provider-level DDoS protection and operational monitoring.
- Do **not** publish TCP 8088 or 8090 to the internet. Health, metrics and session administration bind to loopback only.
- The admin API is protected by a high-entropy bearer token and verifies the signed session provision against the pinned Ed25519 public key. League v2 claims bind the exact UDP destination IP:port tuples to the signature; keep the signing private key and admin token off client devices.
- Do not place secrets in Git, shell history, logs or image layers. Keep `/etc/nolag/relay.env` root-readable only (`0600`) and the policy read-only to the relay process.

## Verify and monitor

```bash
curl --fail http://127.0.0.1:8088/healthz
curl --fail http://127.0.0.1:8088/metrics
sudo docker compose --file /opt/nolag/relay/compose.yaml ps
sudo docker compose --file /opt/nolag/relay/compose.yaml logs --tail 100
```

The metrics endpoint exposes relay counters and is intentionally loopback-only. Do not expose it without an authenticated monitoring design.

## Local development

From the repository root:

```bash
cargo test -p nolag-relay
docker build --pull --file deploy/relay/Dockerfile --tag nolag-relay:local .
```

## Security and production status

The relay uses an authenticated ephemeral X25519 exchange, HKDF-SHA256 and ChaCha20-Poly1305 frames; policy limits and per-session flow state are in code. Signed provisioning and revocation are available through a loopback-only bearer-token admin API. The self-hosted provisioner is an operator utility, not a production account/licensing coordinator.

This repository now contains CI image publishing and a hardened VPS deployment bundle, but **no VPS has been provisioned or deployed by this change**. A live relay still requires an actual VPS, verified per-game destination allowlists, real signing/admin secrets, firewall configuration, end-to-end client testing and load/soak testing. Automatic renewal, account authentication, profile signing/distribution, independent protocol review and production DDoS resilience remain required before public use.
