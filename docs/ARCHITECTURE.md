# NoLag architecture

## Product boundary

NoLag is a per-game UDP traffic optimizer, not a general VPN. The desktop UI runs as a normal user. A separately installed Windows service owns privileged packet operations. Only flows attributable to the selected game are eligible for redirection. TCP, DNS, browser traffic, voice applications and unrelated processes remain on the default network.

## Monorepo

- `apps/desktop`: Tauri 2 shell and React/TypeScript UI.
- `crates/nolag-proto`: shared wire, replay-window, routing and game-profile contracts.
- `crates/nolag-core`: client networking engine (next milestone).
- `crates/nolag-service`: Windows privileged service (later milestone).
- `crates/nolag-relay`: Linux UDP relay (next milestone).
- `crates/nolag-coordinator`: account, license, node and profile API (later milestone).
- `profiles/`: versioned game profiles; no game-specific branching belongs in the core.
- `deploy/`: relay and coordinator deployment assets.
- `tools/`: probe, simulator, profile verifier and load test.
- `docs/`: operational, security and user documentation.

## Process and trust boundaries

The Tauri process runs unelevated. A one-time installer action registers a Windows service running as SYSTEM. The UI communicates with that service over a versioned named pipe whose ACL is restricted to the installing user. The service validates every message against a strict schema. The service must restore normal networking on orderly stop, crash, watchdog recovery and uninstall.

The coordinator distributes signed profile and relay-node manifests. Clients verify Ed25519 signatures and expiry before accepting them. User tokens belong in Windows Credential Manager, not plaintext config files. Relay traffic must be authenticated and encrypted; relay forwarding is constrained by the signed profile's allowed UDP destination ranges and ports.

## Milestone 1 implementation decisions

- Rust workspace begins with `nolag-proto`, keeping shared types independent of desktop UI.
- The v1 public header is 64 bytes and includes original IPv4/IPv6 source and destination addresses, ports, session, path, flow, sequence and monotonic timestamp. It uses explicit big-endian encoding.
- `ReplayWindow` is bounded to 128 sequence positions and rejects duplicate and stale sequence numbers. Authentication and key lifecycle are still mandatory before using it on untrusted packets.
- Profiles are data-driven JSON and have a JSON Schema. Seed endpoints and real game port ranges are intentionally not fabricated. The shipped profiles are discovery seeds only and must be verified with `tools/profile-verify` before production routing. The relay must reject profiles that have not been signed and populated with actual allowlisted destinations.
- The UI mock backend is local and non-invasive. Its synthetic measurements are labelled and never invoke OS networking APIs or imply real traffic has been optimized.
- The app UI defaults to dark mode, includes a light-mode option, and uses the project's dark/orange visual direction. English, French and Arabic selectors are present; complete translated resource files and RTL polish are later work.

## Performance and measurement policy

The product must display direct-path baselines beside optimized measurements. Seed estimates must be visibly distinguished from measurements against live game flows. A relay is useful only if its route differs materially from the ISP's direct path at the relevant time. NoLag must not promise a ping reduction before collecting repeatable measurements from the target ISP, region and time window.

## Planned milestone sequence

1. Repository, shared protocol crate, game profile schema, mock mode, design tokens.
2. Relay server and `tools/probe` / `tools/netsim`, with tests.
3. Client core: tunnel, paths, probes, scoring, multipath and failover.
4. Privileged service and capture backends; profile verification utility.
5. Coordinator, licensing, signed lists and deployment.
6. Full desktop UI connected to service.
7. Night report, diagnostics, telemetry, tray, auto-connect and localization.
8. Installer, updater, CI and complete operational documentation.
9. Full requirement-by-requirement review and acceptance checklist.
