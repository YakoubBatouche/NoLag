# Testing status

## Checks run by GitHub Actions

GitHub Actions runs the Rust workspace suite, Python network-tool tests, desktop TypeScript/production build, and a Windows job that runs the Rust workspace suite and compiles the native Tauri shell. The Windows-only connection orchestration module is included in the service crate, so the Windows job compiles its code rather than silently excluding it.

A passing CI run verifies compilation and automated tests only. It does not verify a signed driver package, real packet capture/reinjection on a user's PC, coordinator provisioning, game-server allowlists, Windows network rollback under failure, or lower in-game latency. Those require separate release and hardware acceptance tests.

## Implemented automated tests

- Protocol unit tests: 64-byte IPv4/IPv6 header round trip, invalid version/kind/flags, route score ordering, invalid profile process lists and replay-window behavior (out-of-order, duplicate, stale and sequence-wrap cases).
- Relay tests: client/server X25519 session-key agreement, invalid PSK rejection, handshake nonce replay rejection, ChaCha20-Poly1305 frame round trip, authenticated-header tamper rejection, nonce uniqueness across direction/path, strict CIDR/UDP port authorization, forbidden destination checks and fail-closed placeholder policy.
- Client-core tests: initial score ordering, 10-second route hysteresis, immediate failover for a loss-degraded primary, Smart multipath activation and quiet-period shutdown, AlwaysMultipath path count, Manual fallback to Direct, and rejection of unavailable routes.
- Probe-measurement tests: rolling RTT EWMA/median, inter-sample jitter statistics, loss/timeouts, duplicate and late reply rejection, sample pruning and bounded memory.
- Client tunnel integration test with a fake relay: PSK/X25519 handshake, first-path probe, additional interface path registration, and two copies of one logical game datagram sharing a sequence while using distinct path IDs.
- Inbound receive decoder tests: authenticate reply frames, reject wrong session/path and tampering, preserve original endpoint tuple, and suppress duplicate reply copies across two paths.
- `tools/netsim`: five deterministic cases for a single path with 10 percent loss, two independent 5 percent loss paths, a path failure and backup activation, burst loss/reordering and invalid configuration.
- `tools/probe`: loopback UDP echo integration tests, unauthenticated echo suppression and packet-loss summary calculation.

## Run locally

```powershell
python -m unittest discover -s tools -t . -v
cargo fmt --all -- --check
cargo test --workspace
pnpm --filter @nolag/desktop typecheck
pnpm --filter @nolag/desktop build
```

## Simulator note

The simulator output is synthetic. It can validate expected behavior under controlled independent-loss assumptions, but it is not a measurement of any ISP, VPS, game network or production route.

## Still required before production

End-to-end tunnel integration against a fake game and relay; coordinator-issued key lifecycle; profile signing and expiry; Windows service recovery and network restoration tests; WinDivert/Wintun capture verification; multi-interface path binding; actual dual-uplink measurements; relay load and 24-hour soak tests; Playwright flows; Windows installer/signing verification; and clean Windows 10/11 acceptance. None of those are claimed complete.

- Windows Network bridge metadata tests: layer/direction/interface index decoding, IPv4/IPv6 inbound injection flags, and interface/subinterface preservation. These are pure address-layout tests; driver-backed packet capture and injection still require an installed signed WinDivert package and Windows hardware tests.
- Packet-flow direct-fallback tests: tunnel-send/injection failure keeps both directions on the original route for five seconds, and a changed endpoint tuple clears stale interface/fallback metadata.
