# NoLag

NoLag is a Windows game-network optimizer designed to improve the route used by a selected game's UDP traffic. It is not a general-purpose VPN: unrelated applications and normal browsing must remain on the default network.

> **Current status: Milestone 1 foundation implemented (build verification pending); Milestone 2 utilities in progress.** This is not yet a production network optimizer and does not currently tunnel game traffic. The desktop UI is a local simulation only; it does not change routes, install drivers, or claim lower ping.

## What is implemented now

- Tauri 2 + React + TypeScript desktop shell.
- Games, Live, Night report, Diagnostics, Settings and Account screens in a clearly labelled local mock mode.
- Shared Rust protocol crate with a 64-byte IPv4/IPv6-aware header codec, route score contract, profile validation and a bounded replay window.
- JSON Schema and discovery-only starting profiles for League of Legends, VALORANT and Counter-Strike 2. They contain no guessed production endpoint allowlists.
- Dark/light design tokens, with the dark/orange NoLag accent direction.
- `tools/netsim`: deterministic latency, jitter, loss, burst-loss, reordering and failover simulation with acceptance tests.
- `tools/probe`: a UDP echo service and client that measure real PC-to-VPS RTT/loss and write CSV observations. It is not a game relay.
- CI workflow for Rust tests, Python network-tool tests and desktop typecheck/build.

## Run the mock desktop UI

Requirements: Node.js 20+, pnpm 9+ and (for the native Tauri shell) the Tauri 2 Windows prerequisites.

```powershell
corepack enable
pnpm install
pnpm --filter @nolag/desktop dev
```

The Vite UI can run in a browser without the native Tauri shell. All route values in this milestone are synthetic.

## Validate the Rust workspace

Install stable Rust using rustup, then run:

```powershell
cargo fmt --all -- --check
cargo test --workspace
```

## Measure a VPS route (diagnostic only)

Run the UDP echo service on a VPS and probe it from the PC. See [`tools/probe/README.md`](tools/probe/README.md) for the commands. The result measures only the path between your PC and that echo service.

Run the deterministic simulation with `python -m unittest discover -s tools/netsim -v`; its numbers are generated, not measurements.

## Architecture and safety

- `docs/ARCHITECTURE.md` describes process boundaries and milestones.
- `docs/PROTOCOL.md` documents the shared wire header and replay window.
- `docs/RISKS.md` documents anti-cheat, routing, relay-abuse and measurement risks.
- `docs/SETUP.md` describes the current developer setup.

The future packet service must run separately with narrowly scoped privileges. It must never read/write game or anti-cheat memory, inject code, or hook processes. Do not use the mock interface as evidence of real network improvement. Anti-cheat compatibility is not guaranteed; review the risks documentation before testing with a primary account.

## Milestone roadmap

1. Repository, shared protocol crate, game profiles, mock mode and design tokens.
2. Authenticated relay server, route-probe utility and deterministic network simulator.
3. Client tunnel, multipath selection and failover.
4. Windows service and packet-capture backends.
5. Coordinator, accounts, licences, signed manifests and deployment.
6. Complete desktop UI connected to the service.
7. Local reports, diagnostics, telemetry controls, tray and localization.
8. Installer, signed updates, CI and operational documentation.
9. Requirement-by-requirement acceptance review.
