# Testing status

## Checks run by GitHub Actions

GitHub Actions runs the Rust workspace suite, the Python network-tool tests, the desktop TypeScript/production build, a Windows job that runs the Rust workspace suite, validates Windows packaging scripts and compiles the native Tauri shell, and a Linux job that builds the relay Docker image. The Windows-only connection orchestrator, service watchdog and provisioner are included in these compile/test paths.

A passing CI run verifies compilation and automated tests only. It does not verify a signed driver package, live packet capture/reinjection on a user's PC, relay deployment, production game-server allowlists, Windows network rollback under real driver failure, anti-cheat compatibility or lower in-game latency.

## Implemented automated tests

- Protocol unit tests: 64-byte IPv4/IPv6 header round trip, invalid version/kind/flags, route score ordering, profile validation and replay-window behavior.
- Relay tests: X25519 handshake agreement, invalid PSK rejection, nonce replay rejection, ChaCha20-Poly1305 tamper rejection, strict CIDR/UDP port authorization and fail-closed empty policies.
- Client-core tests: score ordering, route hysteresis, failover, Smart multipath policy, Manual fallback and unavailable-route rejection.
- Probe-measurement tests: rolling RTT EWMA/median, jitter, loss/timeouts, duplicate/late reply rejection and bounded memory.
- Tunnel integration tests with a fake relay: PSK/X25519 handshake, path registration, authenticated packet copies and inbound reply validation.
- Provisioner tests: HTTP loopback URL validation for IPv4/IPv6, rejection of external hosts, HTTPS and path-bearing admin URLs, and region slug validation.
- Network simulator tests: deterministic loss, multipath, failure, backup activation, burst loss and reordering.
- UDP probe tests: loopback echo, unauthenticated echo suppression and loss summary.
- Windows-only pure metadata tests: WinDivert layer/direction/interface decoding and IPv4/IPv6 inbound injection metadata. These do not load the driver.

## Run locally

    python -m unittest discover -s tools -t . -v
    cargo fmt --all -- --check
    cargo test --workspace
    pnpm --filter @nolag/desktop typecheck
    pnpm --filter @nolag/desktop build

## Simulator note

Simulator output is synthetic. It validates expected behavior under controlled assumptions; it is not a measurement of any ISP, VPS, game network or production route.

## Still required before real-game testing and production

A verified WinDivert package on a supported Windows 10/11 machine; relay deployment; accurate per-game UDP destination allowlists; a session provision matching that relay; physical packet capture/reinjection tests; physical verification of direct fallback and watchdog recovery after worker/service/driver failures; network restoration after uninstall/reboot; anti-cheat compatibility review; multi-interface binding and continuous route adaptation; relay load/soak tests; signed NoLag binaries and installer; and independent security review. These are not claimed complete.
