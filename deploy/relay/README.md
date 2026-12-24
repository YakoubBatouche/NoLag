# Relay node deployment

The relay is deliberately fail-closed. It supports either (a) an explicit operator-verified static destination/port allowlist, or (b) strict `sessionDestinationsOnly` mode, where only exact public UDP endpoints carried in signed v2 session provisions are permitted. The checked-in example selects session-only mode and cannot forward traffic until a valid v2 provision is issued.

 **Selected hosting target: Oracle Cloud Infrastructure (OCI).** Follow [the Oracle Cloud Ubuntu 24.04 VM deployment guide](../oci/README.md). The Windows client and signed session protocol are provider-neutral: the relay address comes from the signed session provision, so no AWS endpoint or AWS account is required.

## What CI publishes

The `.github/workflows/relay-publish.yml` workflow builds and publishes a multi-platform Docker image for **linux/amd64 and linux/arm64**:

- `ghcr.io/yakoubbatouche/nolag-relay:main` for pushes to `main`;
- `ghcr.io/yakoubbatouche/nolag-relay:sha-<commit>` for every published build, including pushes to `feature/route-measurements`;
- `ghcr.io/yakoubbatouche/nolag-relay:vX.Y.Z` for version tags beginning with `v`.

Each published image includes BuildKit provenance and an SBOM. CI verifies that the immutable commit tag's manifest includes both architectures. The immutable `sha-` tag is preferred for controlled rollouts. The OCI VM pulls the multi-architecture image directly from GitHub Container Registry; there is no ECR mirror, AWS role, CloudShell transfer or AWS account dependency. The GHCR package may remain private (authenticate on the VM with a token limited to `read:packages`) or be made public after reviewing the package visibility settings. Never place a registry token in this repository, in chat or in shell history.

## Oracle Cloud VM (selected hosting target)

Use [the OCI deployment guide](../oci/README.md) as the supported deployment path. You create the OCI account and VM yourself; this repository does not provision cloud resources. The guide covers the Ubuntu 24.04 image, Arm64/AMD64 options, Docker bootstrap, GHCR authentication, secrets, relay policy and health checks.

For the NoLag deployment, configure `NOLAG_COORDINATOR_RELAY_ADDRESS` with the VM's public IPv4 and `:4434`, and set `NOLAG_COORDINATOR_REGION_ID` to a lowercase region slug that matches the VM location and the NoLag app's Region selector. This deployment runs one relay region per VM; the app does not discover the cloud location automatically.

The OCI network security rules must allow:
- TCP 22 from your own trusted public IP only (SSH);
- TCP 80 and TCP 443 for the HTTPS coordinator and certificate provisioning;
- UDP 4434 for the encrypted relay tunnel.

Keep TCP 8088 (health/metrics) and TCP 8090/8091 (admin/coordinator internals) private and loopback-only. Port 4435 is optional and should be opened only temporarily from your testing IP when using the standalone diagnostic probe.

On the VM, follow the OCI guide to run `deploy/oci/bootstrap.sh`, configure `/etc/nolag/relay.env` and `/etc/nolag/relay-policy.json`, then run `/opt/nolag/relay/deploy.sh`. The image is pulled directly from GHCR for the VM's architecture; AWS ECR is not part of this setup.

The legacy `deploy/relay/aws-cloudshell-setup.sh` helper is retained only for historical reference. Do not use it for the selected OCI deployment.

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
sudo install -m 0644 deploy/relay/Caddyfile /opt/nolag/relay/Caddyfile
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
