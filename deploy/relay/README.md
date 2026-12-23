# Relay node deployment

The relay is deliberately fail-closed. It refuses to start unless its policy contains at least one explicit destination CIDR and one explicit UDP port range. The checked-in example policy is empty and cannot forward traffic.

For a free-first Oracle Cloud Ubuntu 24.04 VM setup (including ARM64), see [the OCI deployment guide](../oci/README.md).

## What CI publishes

The `.github/workflows/relay-publish.yml` workflow builds and publishes a multi-platform Docker image for **linux/amd64 and linux/arm64**:

- `ghcr.io/yakoubbatouche/nolag-relay:main` for pushes to `main`;
- `ghcr.io/yakoubbatouche/nolag-relay:sha-<commit>` for every published build;
- `ghcr.io/yakoubbatouche/nolag-relay:vX.Y.Z` for version tags beginning with `v`.

Each published image includes BuildKit provenance and an SBOM. CI verifies that the immutable commit tag's manifest includes both architectures. The immutable `sha-` tag is preferred for controlled rollouts. GitHub Container Registry packages may be private by default. Either make the package public in GitHub's package settings after reviewing the image, or authenticate the VPS to GHCR using a token with `read:packages` permission. Never put that token in this repository.

## Required game policy (do not guess)

1. Verify the game's real UDP destination CIDRs and destination port ranges from authoritative discovery for the exact game and current game version.
2. Create `/etc/nolag/relay-policy.json` with only those verified destinations and ports. Do not use broad cloud-provider allocations or default routes.
3. The deployment script validates that the policy is non-empty, contains valid CIDRs and valid explicit UDP ranges, and does not contain the placeholder or a default route. The Rust relay remains the final enforcement layer and rejects private, loopback, link-local, shared-address-space, multicast, broadcast and unspecified destinations even if ranges are configured.

There are no production allowlists checked in because the game endpoints have not yet been authoritatively established. The relay must not be deployed as a usable game route until that work is complete.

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

The script checks Docker/Compose, validates the JSON policy and secret configuration without executing the env file, validates the Compose model, pulls the selected image, starts the service and checks `http://127.0.0.1:8088/healthz`. Select an immutable build with `sudo env NOLAG_RELAY_IMAGE_TAG=sha-<commit> /opt/nolag/relay/deploy.sh`; the default is `main`.

## Network exposure

- Allow inbound **UDP 4434** to the VPS from client networks. The tunnel protocol authenticates sessions, but an exposed UDP service still needs provider-level DDoS protection and operational monitoring.
- Do **not** publish TCP 8088 or 8090 to the internet. Health, metrics and session administration bind to loopback only.
- The admin API is protected by a high-entropy bearer token and verifies the signed session provision against the pinned Ed25519 public key.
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
