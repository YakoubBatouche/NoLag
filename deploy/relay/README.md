# Relay node bootstrap

The relay is deliberately fail-closed. It refuses to start unless its policy contains at least one explicit destination CIDR and one explicit UDP port range. The checked-in example policy is empty and cannot forward traffic.

## Configuration requirements

1. Verify the game's real UDP destination CIDRs and destination port ranges from authoritative discovery on the current game version. Do not guess or use broad provider allocations.
2. Create /etc/nolag/relay-policy.json with only those verified destinations and ports.
3. Provision a random 32-byte PSK per session. Set NOLAG_RELAY_SESSION_SECRETS_JSON to a JSON object mapping session IDs to 64-character hex strings. This is a bootstrap-only mechanism until the coordinator issues ephemeral sessions.
4. Keep environment secrets out of Git, shell history and logs. Use a secrets manager or a root-owned environment file with restrictive permissions.
5. Keep the health endpoint bound to loopback or an authenticated private monitoring network.

The relay always rejects private, loopback, link-local, shared-address-space, multicast, broadcast and unspecified destinations even if those ranges are present in configuration. Only UDP traffic is forwarded.

## Build

From the repository root, run cargo build --release -p nolag-relay. A multi-stage Docker build is also provided in this folder. Mount the policy at /etc/nolag/relay-policy.json and pass the session-secret environment variable through your runtime's secret manager.

## systemd

Create a dedicated unprivileged nolag user and group. Install the binary at /usr/local/bin/nolag-relay, policy at /etc/nolag/relay-policy.json, and environment file at /etc/nolag/relay.env. Make the environment file readable only by root and the nolag group (0640), with no read access for other users. Install deploy/relay/nolag-relay.service at /etc/systemd/system/nolag-relay.service, then run systemctl daemon-reload, systemctl enable --now nolag-relay, and check systemctl status nolag-relay.

Open UDP 4434 to the intended client source networks only. Do not expose TCP 8088 publicly; it is bound to loopback for health and metrics.

## Security status

This relay bootstrap uses an authenticated ephemeral X25519 exchange, HKDF-SHA256 and ChaCha20-Poly1305 frames; policy limits and per-session flow state are in code. The key provisioning is currently a static startup map, not a production account/licensing service. Independent protocol review, rate limiting by client/session, coordinator registration, automatic key expiry/revocation, graceful drain, VPS firewall automation, DoS resilience and load/soak tests are still required before a public service.
