# Local NoLag relay testing (no VPS required)

This workflow runs the NoLag relay on the same Windows PC as the game client. It costs nothing beyond the PC and its existing internet connection, and it does not need a public IP, router port-forward, domain or external hosting account.

**What it validates:** signed-session provisioning, relay handshake, encrypted UDP transport, the Windows service, WinDivert flow observation, exact-flow packet capture/reinjection, game packet forwarding, disconnect and recovery.

**What it does not validate:** an alternate internet route, a lower ping, different ISP transit, multi-location multipath, relay performance from a remote host, production DDoS resistance, or anti-cheat compatibility certification. The relay and game client share the same PC and ISP path, so this is an integration test, not a latency-optimization benchmark.

## Prerequisites

- Windows 10/11 x64.
- The Windows relay/provisioner binaries from the GitHub Actions artifact named `nolag-local-relay-tools-windows-x64`, or Rust stable (cargo) to build them locally.
- The NoLag Windows service and desktop application installed.
- The verified official WinDivert x64 DLL and signed driver prepared with tools/package/Prepare-WinDivert.ps1; do not disable Defender or restore quarantined driver files.
- The NoLag service status reports captureAvailable: true and flowObserverActive: true.
- Run the scripts from a normal PowerShell session under the same Windows account that uses the NoLag desktop app. The session-import step requests elevation itself.

## 1. Build local relay tools and create local secrets

From the repository root:

~~~powershell
.\tools\local-relay\Initialize-NoLagLocalRelay.ps1
~~~

If the relay/provisioner executables are already present in `target/release`, the script uses them without requiring Rust. Otherwise, it builds them with cargo. The Windows CI workflow publishes a 14-day artifact named `nolag-local-relay-tools-windows-x64`; download it from the latest successful CI run and extract both executables into the repository's `target/release` directory.

The script then creates a local Ed25519 signing key and a random 32-byte relay-admin token, and stores both under:

~~~text
%LOCALAPPDATA%\NoLag\LocalRelay
~~~

The folder ACL is restricted to the current user, LocalSystem and local Administrators. The private key is not copied to the Windows service or committed to Git.

## 2. Launch the game and collect observed UDP destinations

Start the NoLag Windows service and desktop app, then launch the game you want to test. Leave it running in its normal lobby or practice screen so it opens its UDP connections.

Export a narrow policy using the endpoints the NoLag FLOW observer has recorded for that game:

~~~powershell
.\tools\local-relay\Export-NoLagLocalGamePolicy.ps1 -GameId league-of-legends
~~~

This release build routes League of Legends only.

The command reads the service's bounded observedGameDestinations status field, selects only the chosen game's flows, discards private, loopback, link-local, multicast, documentation and other non-public addresses, then writes exact IP (/32 or /128) and observed UDP-port entries to the local policy. It does not use broad provider ranges or invented endpoints.

Game endpoints can rotate by region, match or session. Re-export the policy when the game changes endpoints. If no endpoints appear, verify that the FLOW observer is active and the game process name is detected.

## 3. Start the relay on loopback only

~~~powershell
.\tools\local-relay\Start-NoLagLocalRelay.ps1
~~~

The relay binds exclusively to:

- Tunnel: 127.0.0.1:4434/udp
- Health/metrics: 127.0.0.1:8088/tcp
- Session admin: 127.0.0.1:8090/tcp

No public firewall rule, router port forward or internet exposure is required. The relay fails to start if the policy is empty or invalid. Logs are written to the local data folder.

To stop it:

~~~powershell
.\tools\local-relay\Stop-NoLagLocalRelay.ps1
~~~

## 4. Issue and import a one-hour signed test session

Keep the relay running, then run for your selected game and in-game region:

~~~powershell
.\tools\local-relay\New-NoLagLocalSession.ps1 -GameId league-of-legends -RegionId stockholm
~~~

The provisioner signs a one-path, one-hour session, registers it with the loopback admin API, and requests UAC elevation to import it into the protected NoLag registry. The temporary provision file is deleted after a successful import. The coordinator private key remains in the local profile.

The relay address embedded in the signed provision is 127.0.0.1:4434.

## 5. Connect from NoLag

For this local test, use `-RegionId stockholm` because the native test app defaults to Stockholm. Open NoLag, leave the Account page unpaired with a remote HTTPS coordinator, select League of Legends / Stockholm, and choose Smart or Single Best. Connect while the game is still running so the exact UDP flow is present.

When no remote coordinator is paired, the Windows service accepts only the imported, signature-verified v1 provision that names `127.0.0.1:4434`. It rejects local provisions that name a remote relay, a different port, another game or region, multiple paths, or an expired session. Once a remote HTTPS coordinator is paired, it takes precedence and local provisions are not used.

Check that the native app status reports traffic redirected. If connection fails, disconnect first, inspect the relay logs under %LOCALAPPDATA%\NoLag\LocalRelay, and check the NoLag service status before retrying.

## Security and cleanup

- The local relay is loopback-only. Do not change its bind address to 0.0.0.0 for this test.
- The relay-admin token and signing private key are local secrets. Never upload, paste or commit them.
- The generated session is short-lived and limited to one path. Create a new one after expiry.
- Stop the relay when it is not being tested.
- To remove local secrets after testing, stop the relay, disconnect NoLag and delete %LOCALAPPDATA%\NoLag\LocalRelay. This does not uninstall the NoLag service or remove its protected session registry values; use the normal NoLag uninstall process for that.

## Interpretation

A successful local game connection proves the software components can establish the encrypted tunnel and carry the selected game's observed UDP flows through the relay running on the same PC. It cannot demonstrate a ping improvement because traffic still leaves through the same ISP route. Once the Windows bridge is stable on this local setup, a cheap remote VPS or another trusted machine on a different network can be added to test real route selection and latency.
