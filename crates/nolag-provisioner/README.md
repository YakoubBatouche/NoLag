# NoLag session provisioner

This is a controlled self-hosted operator utility, not a public account/licensing coordinator.

## Build

From the repository root:

    cargo build --release -p nolag-provisioner

## Create the coordinator signing keypair

On the trusted operator/relay machine, run:

    .\target\release\nolag-provisioner.exe keygen --private-key .\coordinator-private.hex --public-key .\coordinator-public.hex

Keep coordinator-private.hex on the operator machine only. Never copy it to a game PC or commit it. Configure the relay with the public key as NOLAG_COORDINATOR_PUBLIC_KEY. Use a protected directory for the private key and limit access to the operator account.

## Start the relay admin API

Set these values in the relay's protected environment file:

- NOLAG_RELAY_ADMIN_BIND=127.0.0.1:8090
- NOLAG_RELAY_ADMIN_TOKEN to a random value of at least 32 characters
- NOLAG_COORDINATOR_PUBLIC_KEY to the public key created above

The admin listener refuses non-loopback binds. Do not expose TCP 8090 to the Internet. Run the provisioner on the relay host or in an authenticated local operator session.

## Issue a one-path short-lived session

Example PowerShell:

    $env:NOLAG_RELAY_ADMIN_TOKEN = '<retrieve from the host secret store>'
    .\target\release\nolag-provisioner.exe issue-session --signing-key .\coordinator-private.hex --admin-url http://127.0.0.1:8090 --relay-address 203.0.113.10:4434 --game-id valorant --region-id frankfurt --lifetime-secs 3600 --output .\session-provision.json

Replace the documentation-only IP with the relay's real public IP. The relay allowlist must be populated only from verified live game UDP destination CIDRs and ports; the checked-in policy intentionally ships empty.

The CLI generates a fresh session ID and PSK, signs a maximum-24-hour provision, posts it to the loopback relay admin API, and writes the matching JSON provision. The admin URL is restricted to HTTP loopback, redirects are disabled and the bearer token is read from NOLAG_RELAY_ADMIN_TOKEN, not a command-line argument.

The provision file contains the session PSK. Treat it as a secret. Do not paste it into tickets, chat, Git or shared drives.

## Import on Windows

Copy the provision file securely to the Windows PC. From an elevated PowerShell running as the same Windows user who will run NoLag:

    .\tools\provision\Import-NoLagProvision.ps1 -ProvisionPath .\session-provision.json -CoordinatorPublicKey '<64-character-public-key-hex>'

The script writes InstallerUserSid, CoordinatorPublicKey and SignedSessionProvisionJson to HKLM\SOFTWARE\NoLag. It disables inherited registry ACLs and grants full control only to LocalSystem and local Administrators. The LocalSystem service independently verifies the Ed25519 signature and expiry. The installing user's SID is stored only to build the named-pipe DACL; the user is not granted direct registry read access. Securely delete the provision file after confirming import.

## Scope and limitations

- This provisions a single relay session. It is not an account service, licence system, hosted coordinator, node registry, automatic refresh client or customer-facing API.
- The Windows service currently opens one wildcard-bound local UDP socket. Multi-adapter routing and Always Multipath are unavailable.
- The relay policy must include verified live-game UDP destination ranges and ports. The checked-in policy is intentionally empty and cannot forward game traffic.
- A provision alone is not sufficient: the matching relay must be running, the session must be accepted, the relay policy must be valid, and the pinned WinDivert runtime must be installed.
