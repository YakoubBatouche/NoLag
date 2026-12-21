# Relay node bootstrap

The relay is deliberately fail-closed. It refuses to start unless its policy contains at least one explicit destination CIDR and one explicit UDP port range. The checked-in example policy is empty and cannot forward traffic.

## Configuration requirements

1. Verify the game's real UDP destination CIDRs and destination port ranges from authoritative discovery on the current game version. Do not guess or use broad provider allocations.
2. Create /etc/nolag/relay-policy.json with only those verified destinations and ports.
3. For controlled tests, configure the loopback-only signed-session admin API with NOLAG_RELAY_ADMIN_BIND=127.0.0.1:8090, a random NOLAG_RELAY_ADMIN_TOKEN of at least 32 characters, and NOLAG_COORDINATOR_PUBLIC_KEY. Use nolag-provisioner on the relay host to create and provision short-lived sessions. The static NOLAG_RELAY_SESSION_SECRETS_JSON map remains a development bootstrap only.
4. Keep environment secrets out of Git, shell history and logs. Use a secrets manager or a root-owned environment file with restrictive permissions.
5. Keep the health endpoint bound to loopback or an authenticated private monitoring network.

The relay always rejects private, loopback, link-local, shared-address-space, multicast, broadcast and unspecified destinations even if those ranges are present in configuration. Only UDP traffic is forwarded.

## Build

From the repository root, run cargo build --release -p nolag-relay.

A multi-stage Docker image can be built with:

    docker build --pull --file deploy/relay/Dockerfile --tag nolag-relay:local .

The Docker build is also validated by the GitHub Actions relay-container job. The image does not contain a game policy or credentials. Mount a reviewed policy at /etc/nolag/relay-policy.json at runtime and pass admin/coordinator secrets through your runtime's secret manager. The checked-in example policy is empty and intentionally fails closed. The repository's .dockerignore excludes local session provisions, secret files and private signing material from the build context. Never expose the admin API on a non-loopback address.

## systemd

Create a dedicated unprivileged nolag user and group. Install the binary at /usr/local/bin/nolag-relay, policy at /etc/nolag/relay-policy.json, and environment file at /etc/nolag/relay.env. Make the environment file readable only by root and the nolag group (0640), with no read access for other users. Install deploy/relay/nolag-relay.service at /etc/systemd/system/nolag-relay.service, then run systemctl daemon-reload, systemctl enable --now nolag-relay, and check systemctl status nolag-relay.

Open UDP 4434 to the intended client source networks only. Do not expose TCP 8088 publicly; it is bound to loopback for health and metrics.

## Security status

This relay bootstrap uses an authenticated ephemeral X25519 exchange, HKDF-SHA256 and ChaCha20-Poly1305 frames; policy limits and per-session flow state are in code. Signed provisioning and revocation are available through a loopback-only bearer-token admin API. The self-hosted provisioner is an operator utility, not a production account/licensing coordinator. Automatic renewal, account authentication, profile signing/distribution, independent protocol review, VPS firewall automation, DoS resilience and load/soak tests remain required before public use.
