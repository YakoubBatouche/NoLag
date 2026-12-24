# NoLag

NoLag is a Windows game-network optimizer designed to improve the route used by a selected game's UDP traffic. It is not a general-purpose VPN: unrelated applications and normal browsing must remain on the default network.

> **Current status: NoLag is still an internal test build, not a finished or certified game optimizer.** The Windows Connect/Disconnect service path and exact-flow WinDivert bridge are implemented, and the native MSI packaging/lifecycle workflow is being validated. A usable session still requires a running relay, a signed session provision and live game-flow observations. Oracle Cloud Infrastructure (OCI) is the selected relay host; no AWS account or AWS server is required. The OCI guide prepares a VM after you create it, but no live VM or production relay is provisioned by this repository. The installer is not publisher-signed, and physical Windows, anti-cheat and real-game latency acceptance remain outstanding. The browser preview uses simulated measurements and is not proof of lower ping.

## Implemented foundations

- Tauri 2 + React + TypeScript desktop application with Games, Live, Night report, Diagnostics, Settings and Account screens.
- Dark/light design tokens and dark/orange NoLag visual direction.
- Shared Rust protocol crate: 64-byte IPv4/IPv6 header codec, route score, profile validation and bounded replay window.
- Three initial game profile seeds (League of Legends, VALORANT, Counter-Strike 2) with JSON Schema. They intentionally contain no guessed production IPs or port allowlists.
- Rust relay bootstrap: PSK-authenticated ephemeral X25519 handshake, HKDF-SHA256 key derivation, ChaCha20-Poly1305 frames, authenticated headers, replay protection, per-session flow limits, strict UDP destination CIDR/port allowlists and health/Prometheus metrics.
- Windows privileged service: Service Control Manager entry point, protected local named-pipe ACL, bounded versioned JSON IPC, passive process/UDP endpoint discovery, signed-session verification, authenticated tunnel setup, exact game UDP 5-tuple WinDivert NETWORK bridge and Disconnect/SCM-shutdown cleanup. WinDivert 2.2.2-A x64 DLL/driver hashes are pinned and the kernel driver is Authenticode-verified. The binaries are not bundled; Connect fails closed until verified files, a matching provision, a live relay and a valid game allowlist are installed.
- Rust client route-selection policy: score ordering, 10-second better-route hysteresis, immediate failover for a degraded/unavailable path, Smart multipath triggers and quiet-period recovery, Always multipath and Manual mode. This policy consumes observations; it does not itself route packets.
- Rolling probe-measurement window: 60-second RTT samples, EWMA and median latency, inter-sample jitter, timed-out loss, duplicate/replayed probe rejection and bounded memory.
- Shared tunnel crypto and an initial client path session: PSK-authenticated X25519 setup, per-interface source-bound sockets, authenticated path probes and outbound game-packet duplication.
- Receive-side authenticated packet decoder: verifies return frames, maps the original game flow tuple and suppresses duplicate replies arriving over multiple relay paths. The Windows service now connects this decoder to the exact-flow NETWORK bridge when all external prerequisites are available.
- Python deterministic network simulator and an authenticated UDP echo probe for PC-to-VPS route measurement.
- GitHub Actions CI for Rust tests, Python tools, desktop typecheck/production build, Windows native service compilation and the relay Docker image build. A separate workflow publishes tagged relay images to GHCR; the relay folder includes a hardened Docker Compose VPS deployment script. These automate packaging, not allocation or verification of a live VPS.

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

See [the Oracle Cloud VM guide](deploy/oci/README.md) and [relay deployment reference](deploy/relay/README.md). The selected deployment uses strict signed per-session UDP destinations; do not invent or add broad static game-server ranges. The repository publishes multi-architecture Docker images to GHCR and includes a hardened OCI bootstrap and Compose deployment script, but the live service still requires an OCI VM that you create, real provisioning secrets and end-to-end testing. A self-hosted single-device coordinator can issue signed short-lived sessions; it is not a hosted account/licensing service.

## Safety

The planned privileged Windows service must be separate from the UI and must restore normal networking after stop, crash and uninstall. NoLag must never read/write game or anti-cheat memory, inject code, or hook processes. Anti-cheat compatibility is not guaranteed. Review [docs/RISKS.md](docs/RISKS.md) before testing with a primary account.

## Milestone roadmap

1. Repository, protocol, game profiles, mock mode and design tokens.
2. Relay bootstrap, probe and deterministic simulator (relay tests and probe/simulator CI pass; production deployment still pending).
3. Client route selection and rolling measurement aggregation; signed-session service Connect/Disconnect and single-path WinDivert bridge are wired, while continuous path adaptation, multiple interface binding and production multipath remain pending.
4. Windows service and WinDivert FLOW/NETWORK bridge code are implemented; physical Windows acceptance and driver-failure recovery tests remain.
5. Coordinator, accounts, licences, signed manifests and production relay deployment remain.
6. Connect the desktop UI to the real service.
7. Complete local reports, diagnostics, telemetry controls, tray and localization.
8. Complete Windows installer acceptance, signed updates and operational documentation.
9. Requirement-by-requirement acceptance review.
