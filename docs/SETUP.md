# Setup

## Development prerequisites

1. Install Node.js 20 or newer.
2. Enable Corepack and install pnpm 9 or newer: `corepack enable`.
3. Install Rust stable using rustup.
4. On Windows, install the Visual Studio C++ Build Tools and the WebView2 runtime required by Tauri 2.
5. Clone the repository and run `pnpm install`.

## Run mock UI

From the repository root, run `pnpm --filter @nolag/desktop dev`. The browser UI uses local simulated route values and does not require administrator rights.

## Build checks

Run `cargo test --workspace`, `pnpm --filter @nolag/desktop typecheck`, and `pnpm --filter @nolag/desktop build`.

## Not part of this milestone

Do not install a packet driver or alter Windows routes for this milestone. Real routing requires the completed client engine, service, capture backend, relay and signed game profiles. Do not use sample profile discovery markers as production relay allowlists.

## Route measurement (diagnostic UDP echo only)

To compare your ISP path to a VPS, run the echo process described in `tools/probe/README.md` on a VPS and probe it from your PC. Open only the chosen UDP port in that VPS firewall. Repeat from each physical interface and during the hours where the game route degrades. This measures PC-to-VPS RTT only; it does not measure the VPS-to-game-server leg and it does not reroute game traffic.

## Deterministic simulator

Run `python -m unittest discover -s tools -t . -v` to exercise the synthetic loss, multipath and failover scenarios. These tests do not use the live network.
