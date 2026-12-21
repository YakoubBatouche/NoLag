# NoLag

NoLag is a Windows game-network optimizer designed to improve the route used by a selected game's UDP traffic. It is not a general-purpose VPN: unrelated applications and normal browsing must remain on the default network.

> **Current status: desktop foundation, Rust relay bootstrap and client route-selection policy are implemented; end-to-end game routing is not.** The desktop UI remains a clearly labelled local simulation. The relay currently supports a development PSK provisioning mode, but there is no coordinator, Windows client tunnel, packet capture service, signed game allowlist, or production relay deployment yet. Do not use the current UI as evidence of lower ping.

## Implemented foundations

- Tauri 2 + React + TypeScript desktop application with Games, Live, Night report, Diagnostics, Settings and Account screens.
- Dark/light design tokens and dark/orange NoLag visual direction.
- Shared Rust protocol crate: 64-byte IPv4/IPv6 header codec, route score, profile validation and bounded replay window.
- Three initial game profile seeds (League of Legends, VALORANT, Counter-Strike 2) with JSON Schema. They intentionally contain no guessed production IPs or port allowlists.
- Rust relay bootstrap: PSK-authenticated ephemeral X25519 handshake, HKDF-SHA256 key derivation, ChaCha20-Poly1305 frames, authenticated headers, replay protection, per-session flow limits, strict UDP destination CIDR/port allowlists and health/Prometheus metrics.
- Windows privileged service shell: Service Control Manager entry point, protected local named-pipe ACL, bounded versioned JSON IPC, passive process/UDP endpoint discovery, exact per-game UDP 5-tuple filter generation, and a separate explicit-opt-in Network-layer tunnel bridge with direct reinjection fallback. The bridge still requires a provisioned authenticated session and is not exposed by Connect yet. The WinDivert NETWORK bridge exists in the service code, but it is not wired into the user-facing Connect lifecycle and no signed WinDivert runtime/driver package is bundled or installed. The service therefore still fails closed and does not redirect game traffic.
- Rust client route-selection policy: score ordering, 10-second better-route hysteresis, immediate failover for a degraded/unavailable path, Smart multipath triggers and quiet-period recovery, Always multipath and Manual mode. This policy consumes observations; it does not itself route packets.
- Rolling probe-measurement window: 60-second RTT samples, EWMA and median latency, inter-sample jitter, timed-out loss, duplicate/replayed probe rejection and bounded memory.
- Shared tunnel crypto and an initial client path session: PSK-authenticated X25519 setup, per-interface source-bound sockets, authenticated path probes and outbound game-packet duplication.
- Receive-side authenticated packet decoder: verifies return frames, maps the original game flow tuple and suppresses duplicate replies arriving over multiple relay paths. A Windows packet-capture/reinjection service is still needed to connect it to the game.
- Python deterministic network simulator and an authenticated UDP echo probe for PC-to-VPS route measurement.
- GitHub Actions CI for Rust tests, Python tools, desktop typecheck and production build.

## Run the desktop mock UI

Requirements: Node.js 20+, pnpm 9+ and (for the native Tauri shell) the Tauri 2 Windows prerequisites.

```powershell
corepack enable
pnpm install
pnpm --filter @nolag/desktop dev
```

The Vite UI can run in a browser without the native Tauri shell. All route measurements are synthetic in mock mode.

## Validate the workspace

Install stable Rust using rustup, then run:

```powershell
cargo fmt --all -- --check
cargo test --workspace
pnpm --filter @nolag/desktop typecheck
pnpm --filter @nolag/desktop build
python -m unittest discover -s tools -t . -v
```

## Probe VPS paths (diagnostic only)

See [tools/probe/README.md](tools/probe/README.md). The probe measures only the PC-to-VPS echo path; it does not measure relay-to-game-server latency and does not redirect game traffic.

## Run the relay bootstrap

See [deploy/relay/README.md](deploy/relay/README.md). The relay refuses to start with the empty example policy. Production use requires verified game destination ranges and ports, a coordinator-managed session/key lifecycle, signed profiles, deploy hardening and load/soak tests. The current environment-provisioned PSK mode is for controlled development only.

## Safety

The planned privileged Windows service must be separate from the UI and must restore normal networking after stop, crash and uninstall. NoLag must never read/write game or anti-cheat memory, inject code, or hook processes. Anti-cheat compatibility is not guaranteed. Review [docs/RISKS.md](docs/RISKS.md) before testing with a primary account.

## Milestone roadmap

1. Repository, protocol, game profiles, mock mode and design tokens.
2. Relay bootstrap, probe and deterministic simulator (relay tests and probe/simulator CI pass; production deployment still pending).
3. Client route selection and rolling measurement aggregation (implemented); inbound game-packet delivery, Windows packet capture/service, interface-index pinning, and production multipath orchestration remain pending.
4. Windows service and packet-capture backends.
5. Coordinator, accounts, licences, signed manifests and deployment.
6. Desktop UI connected to the real service.
7. Local reports, diagnostics, telemetry controls, tray and localization.
8. Installer, signed updates, CI and operational documentation.
9. Requirement-by-requirement acceptance review.
