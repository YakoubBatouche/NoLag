# NoLag

NoLag is a Windows game-network optimizer designed to improve the route used by a selected game's UDP traffic. It is not a general-purpose VPN: unrelated applications and normal browsing must remain on the default network.

> **Current status: Milestone 1 foundation + Milestone 2 development.** This repository is not yet a production network optimizer and does not currently tunnel game traffic. The desktop UI runs in local mock mode; it does not change Windows routes, install drivers, or claim lower ping.

## Current implementation

- Tauri 2 + React + TypeScript desktop shell.
- Games, Live, Night report, Diagnostics, Settings and Account screens in clearly labelled mock mode.
- Shared Rust protocol crate with a fixed wire header, IPv4/IPv6 address support, route scoring primitives, profile parsing and replay-window protection.
- JSON Schema and discovery-first seed profiles for League of Legends, VALORANT and Counter-Strike 2. Profiles intentionally avoid guessed production server allowlists.
- Dark/light design tokens and a dark/orange NoLag visual direction.
- Python UDP echo probe with authenticated echo frames and CSV output.
- Deterministic network simulator for packet loss, burst loss, jitter, reordering, dual-path duplication and failover.
- GitHub Actions CI for Rust, Python and desktop checks.

## Run the desktop mock UI

Requirements: Node.js 20+, pnpm 9+, and (for the native Tauri shell) the Tauri 2 Windows prerequisites.

```powershell
corepack enable
pnpm install
pnpm --filter @nolag/desktop dev
```

The Vite UI can run in a browser without the native shell. Route measurements displayed in mock mode are synthetic.

## Run the tools

Python 3.11+ is recommended.

```powershell
python -m unittest discover -s tools -p "test_*.py" -v
python -m tools.probe.probe --help
python -m tools.netsim.netsim --help
```

The probe requires an explicitly configured host running the matching echo server. It does not scan arbitrary hosts. Do not treat simulator values as live measurements.

## Validate Rust

Install stable Rust with rustup, then run:

```powershell
cargo fmt --all -- --check
cargo test --workspace
```

## Safety and process boundaries

The planned privileged networking service is not implemented yet. It must operate separately from the UI, use narrowly scoped permissions, and restore normal networking on all shutdown and failure paths. NoLag must never read/write game or anti-cheat memory, inject code, or hook processes. Anti-cheat compatibility cannot be guaranteed; review `docs/RISKS.md` before testing with a primary account.

## Documentation

- `docs/ARCHITECTURE.md` — process model and milestone plan.
- `docs/PROTOCOL.md` — tunnel header and replay-window contract.
- `docs/SETUP.md` — developer setup.
- `docs/RISKS.md` — anti-cheat, routing, relay abuse and measurement limitations.
- `docs/TESTING.md` — automated tests and current validation status.

## Roadmap

1. Repository, shared protocol, game profiles, mock mode and design tokens.
2. Relay server, probe and deterministic network simulator.
3. Client tunnel, multipath, route scoring and failover.
4. Windows service and packet-capture backends.
5. Coordinator, accounts, licences, signed manifests and deployment.
6. Desktop UI connected to the real service.
7. Night reports, diagnostics, telemetry controls, tray and localization.
8. Installer, signed updates, CI and operational documentation.
9. Final acceptance review against the complete product specification.
