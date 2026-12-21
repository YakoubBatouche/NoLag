# Testing status

## Implemented automated checks

- Rust unit tests cover the 64-byte IPv4/IPv6 header round trip, invalid version/kind/flags, route score ordering, invalid profile process lists and replay-window behavior (out-of-order, duplicate, stale and sequence-wrap cases). These require the Rust toolchain and have not yet been executed in the current authoring environment.
- `tools/netsim` has five deterministic tests covering a single path with 10 percent loss, two independent 5 percent paths, one path failing and backup activation, burst loss/reordering reproducibility, and invalid configuration.
- `tools/probe` has loopback UDP echo integration tests and packet-loss summary tests. These do not require a public server.
- Desktop TypeScript strict type checking and production build are configured in CI. The current authoring environment could not install npm dependencies, so those checks remain pending CI.

## Run locally

```powershell
python -m unittest discover -s tools -t . -v
cargo fmt --all -- --check
cargo test --workspace
pnpm --filter @nolag/desktop typecheck
pnpm --filter @nolag/desktop build
```

## Current simulator output

For seed `17`, 50,000 packets duplicated across two independent simulated paths each configured for 5 percent random loss produced 0.256 percent delivered loss in this deterministic run. This is a simulator result, not a measurement of any ISP or relay.

## Later required suites

Still required: encrypted tunnel/client integration, fake-game end-to-end UDP integration, relay allowlist and authentication tests, relay load and 24-hour soak tests, Windows service recovery tests, WinDivert/Wintun capture verification, Playwright flows, package/signature validation and actual Windows 10/11 acceptance. None of these are claimed as complete.
