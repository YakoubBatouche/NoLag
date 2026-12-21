# Setup

## Development prerequisites

1. Install Node.js 20 or newer.
2. Enable Corepack and install pnpm 9 or newer.
3. Install Rust stable using rustup.
4. On Windows, install Visual Studio C++ Build Tools and the WebView2 runtime required by Tauri 2.
5. Clone the repository and run pnpm install.

## Run the mock UI

From the repository root, run pnpm --filter @nolag/desktop dev. The browser UI uses simulated route values and does not require administrator rights.

## Build checks

Run cargo test --workspace, pnpm --filter @nolag/desktop typecheck, pnpm --filter @nolag/desktop build, and python -m unittest discover -s tools -t . -v.

## Windows service state

The Windows service Connect/Disconnect commands are wired to the signed-session orchestrator and exact-flow WinDivert NETWORK bridge. Connect only proceeds when all of the following exist and agree:

- The verified WinDivert 2.2.2-A x64 DLL and signed kernel driver staged under the installed drivers directory.
- A valid coordinator-signed session provision matching the selected game and region.
- A running relay that has accepted that session.
- A non-empty relay policy built from verified live game UDP destination ranges and ports.
- The selected game has opened UDP flows that the FLOW observer can associate with its process.

The service currently uses one wildcard local UDP bind. It deliberately rejects Always Multipath. It does not install default routes or capture unrelated applications. A successful compile is not proof of real packet routing; no Windows hardware acceptance has yet been performed.

## Relay and session provisioning

See deploy/relay/README.md for the relay configuration and crates/nolag-provisioner/README.md for the self-hosted operator tool. The provisioner generates a coordinator signing keypair and can issue a short-lived session through the relay's loopback-only admin API. It is not a hosted coordinator, account service, licence service or automatic renewal client.

The relay's checked-in example policy is intentionally empty and cannot forward game traffic. Do not invent game-server CIDRs or UDP ranges.

## Prepare WinDivert locally

No driver binaries are committed to this repository. Use tools/package/Prepare-WinDivert.ps1 with the official binary and source archives. It verifies the upstream-confirmed archive/source hashes, exact x64 file hashes, the driver's Authenticode status and signer thumbprint, and stages the upstream licence/source material. It never changes antivirus settings. A public report records Microsoft Defender quarantining the official archive; do not restore quarantined files, disable Defender or create exclusions. Stop and seek an artifact review if your protection software flags the archive.

See docs/IPC.md for the registry values and service contract. Use tools/provision/Import-NoLagProvision.ps1 from elevated PowerShell running as the same Windows user who will run NoLag; it protects the registry values containing the session PSK.

## Build an internal Windows installer

After preparing the verified WinDivert staging folder, build the per-machine NSIS installer from Windows x64 with:

    .\tools\package\Build-NoLagWindows.ps1 -WinDivertStagingDirectory .\windivert-staging

This compiles the NoLag Windows service and desktop app, embeds the pinned WinDivert files and upstream license/source, registers the service as LocalSystem during install, protects the machine registry configuration, and removes the service/configuration during uninstall. The installer is unsigned unless a publisher certificate is applied separately, so it is an internal test package only. See tools/package/README.md.

## Local loopback relay test (no VPS required)

A local test workflow is available in tools/local-relay/README.md. It runs the relay on 127.0.0.1 on the same PC as the game and uses game UDP destinations observed by the Windows FLOW observer to create a narrow allowlist. It requires the verified WinDivert runtime and a working NoLag service.

This can validate the actual signed-session path, encrypted UDP tunnel, relay forwarding, packet bridge, disconnect and recovery without buying a VPS or opening public firewall ports. Because the game and relay share the same PC and ISP route, it does not prove that NoLag reduces latency or improves internet routing. Use a remote relay later for route-quality testing.

## Route measurement (diagnostic UDP echo only)

The tool in tools/probe measures PC-to-VPS RTT only. It does not measure the VPS-to-game-server leg and does not reroute game traffic.

## Deterministic simulator

Run python -m unittest discover -s tools -t . -v to exercise synthetic loss, multipath and failover scenarios. These tests do not use the live network.

## Production acceptance still required

A signed product installer, publisher certificate, deployed relay, validated game allowlists, real Windows 10/11 packet capture/reinjection, failover/restore/rollback under driver/service failures, anti-cheat compatibility review, route-quality measurements and 24-hour relay soak tests are not completed. Do not use a primary/competitive game account until these tests pass.
