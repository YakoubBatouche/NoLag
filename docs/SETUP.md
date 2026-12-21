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

Do not install an unverified packet driver or alter Windows routes from this development checkout. The Windows service Connect/Disconnect path is now wired to the existing signed-session orchestrator and exact-flow WinDivert NETWORK bridge. It still cannot establish a product session until a verified WinDivert runtime is installed and protected registry values contain a valid coordinator-signed session provision. There is no coordinator API/client that obtains or refreshes that provision, no bundled signed WinDivert package, and no signed product installer or rollback acceptance test. Do not use sample profile discovery markers as production relay allowlists, and do not treat a successful compile as proof of working game routing.

## Route measurement (diagnostic UDP echo only)

To compare your ISP path to a VPS, run the echo process described in `tools/probe/README.md` on a VPS and probe it from your PC. Open only the chosen UDP port in that VPS firewall. Repeat from each physical interface and during the hours where the game route degrades. This measures PC-to-VPS RTT only; it does not measure the VPS-to-game-server leg and it does not reroute game traffic.

## Deterministic simulator

Run `python -m unittest discover -s tools -t . -v` to exercise the synthetic loss, multipath and failover scenarios. These tests do not use the live network.


## Windows service IPC development milestone

The service binary is a Windows-only program under `crates/nolag-service`. Its named pipe ACL expects the elevated installer to write the installing user's SID to `HKLM\\SOFTWARE\\NoLag`, value `InstallerUserSid` (REG_SZ). For a local developer installation, run the following from an elevated PowerShell opened as the same user that will run the desktop app:

```powershell
$sid = ((whoami /user /fo csv /nh) | ConvertFrom-Csv).SID
New-Item -Path 'HKLM:\\SOFTWARE\\NoLag' -Force | Out-Null
New-ItemProperty -Path 'HKLM:\\SOFTWARE\\NoLag' -Name 'InstallerUserSid' -PropertyType String -Value $sid -Force | Out-Null
```

Keep that registry key writable only by SYSTEM and Administrators. Do not grant standard Users write access. For a local SCM test after a Windows build, from an elevated PowerShell:

```powershell
sc.exe create NoLagNetworkService binPath= '"C:\\Program Files\\NoLag\\nolag-service.exe"' start= demand obj= LocalSystem
sc.exe start NoLagNetworkService
sc.exe query NoLagNetworkService
sc.exe stop NoLagNetworkService
sc.exe delete NoLagNetworkService
```

The SCM registration above is a development procedure, not a signed product installer. Connect now validates the installed WinDivert runtime and a short-lived signed session provision, authenticates the relay tunnel, waits for a selected-game UDP flow, and starts the exact-flow bridge. Disconnect and SCM shutdown stop the active bridge. The service reads two additional protected registry values described below. The repository does not yet include a coordinator endpoint/client to create and refresh those values, a signed WinDivert package, or an installer.


## Signed session values for a controlled Windows test

After the service is installed, an elevated operator may place these values under `HKLM:\\SOFTWARE\\NoLag` (the same key used for the installer SID):

- `CoordinatorPublicKey` — `REG_SZ`, exactly 64 hexadecimal characters containing the trusted Ed25519 public key.
- `SignedSessionProvisionJson` — `REG_SZ`, the compact JSON response body of a valid `SignedSessionProvision` signed by the matching coordinator private key, with a short validity window and a relay endpoint/session key already provisioned on that relay.

Example PowerShell once a coordinator has issued a provision file:

```powershell
$publicKey = Read-Host 'Trusted coordinator public key (64 hex characters)'
$provisionJson = Get-Content -Raw -Path 'C:\\secure\\nolag-session-provision.json'
Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\NoLag' -Name 'CoordinatorPublicKey' -Type String -Value $publicKey
Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\NoLag' -Name 'SignedSessionProvisionJson' -Type String -Value $provisionJson
```

Keep the registry key writable only by SYSTEM and Administrators. Never put the coordinator private signing key in the desktop app, on the client PC, or in Git. A signed provision must match the selected game and region. The service currently binds one wildcard UDP socket; multiple adapters and multipath selection are not yet wired. This repository does not yet include the coordinator that issues the provision, so these values cannot be generated from the current app alone. Do not invent keys, reuse test PSKs, or treat the example relay policy as a production game allowlist.

## Native Windows game discovery

The native desktop's **Scan games** action asks the service to snapshot supported running game processes and their local UDP endpoints. Process names are matched against the supported game profiles. The service reads process metadata and UDP owner-PID tables only; it does not open game process handles or read game memory.

The Windows UDP table provides local address/port ownership. It does not give NoLag the remote server IP, so the UI reports only local endpoint counts and does not invent remote regions or game-server destinations. A game can show no UDP endpoints if it has not bound a UDP socket yet; start a match and scan again.

This is passive discovery, not packet capture. Although a NETWORK-layer bridge implementation exists behind an explicit API, the service IPC Connect command still fails closed because coordinator provisioning, signed driver packaging and tested rollback/recovery are not integrated.
