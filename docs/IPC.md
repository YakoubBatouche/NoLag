# NoLag Windows service and IPC

## Current status

The `nolag-service` crate implements a Windows Service Control Manager process and a versioned JSON named-pipe API. It runs separately from the Tauri UI. The named pipe has a protected DACL with full access for SYSTEM and read/write access only for the installer user's SID. Remote pipe clients are rejected.

The IPC `connect` command is now wired to the Windows connection orchestrator. When all prerequisites are present, the service verifies a signed session provision, authenticates the relay tunnel, selects a route, waits for the selected game's UDP flow metadata, then starts the WinDivert NETWORK bridge for that exact flow set. It stores the active connection in service memory, reports the actual session state, stops the bridge on `disconnect`, and stops it again during service shutdown.

This is not yet a ready-to-install public product. The service currently reads the coordinator verification key and signed session provision from protected machine registry values; there is not yet a coordinator API/client that obtains and refreshes those values automatically. No signed WinDivert runtime/driver package or installer is bundled, the relay is not deployed, and there is no end-to-end Windows 10/11 capture/recovery acceptance test. Only one wildcard-bound local UDP path is opened today; multiple physical-interface binding and true multipath remain disabled. Wintun is not implemented. Without the verified driver and a valid signed provision matching the chosen game and region, Connect fails closed and makes no routing changes.

## Registry value required by the service

During the elevated installation step, the installer must write:

- Key: `HKLM\SOFTWARE\NoLag`
- Value: `InstallerUserSid`
- Type: `REG_SZ`
- Data: the exact SID of the interactive user who installed NoLag, such as the SID returned by `whoami /user`.

The registry key must be writable only by SYSTEM and Administrators. A standard user must not be able to change the SID after installation, or they could grant another account access to the service pipe. Keep the provisioning values described below under the same protected key; do not grant standard users write access to them. The service validates the SID format and converts the SDDL using the Windows security descriptor API; startup fails closed if the value is missing or invalid.

The service pipe DACL is `D:P(A;;GA;;;SY)(A;;GRGW;;;<installer-user-SID>)`. It contains no Users or Everyone ACE. The service additionally enables the named-pipe remote-client rejection option. The option ordering is intentional: set the byte pipe mode first, then enable `reject_remote_clients`, so the setting is not reset by the mode setter.

## Signed session configuration

For a controlled Windows integration test, the service reads these additional `REG_SZ` values from `HKLM\SOFTWARE\NoLag`:

- `CoordinatorPublicKey`: the trusted coordinator Ed25519 public key as exactly 64 hexadecimal characters.
- `SignedSessionProvisionJson`: compact JSON for a coordinator-signed `SignedSessionProvision`, including its short-lived validity window, selected game/region, concrete relay endpoint, session ID and per-session PSK.

The service validates the signature and expiry before exposing the session to the tunnel client. The signed provision must match the game and region selected in the desktop app. Keep the private signing key on the coordinator only; never put it in the desktop app, Windows registry, or this repository. The registry values must be writable only by SYSTEM and Administrators. A controlled operator utility is now included at crates/nolag-provisioner. It can create an Ed25519 coordinator keypair and issue a short-lived single-path provision via the relay's loopback-only admin endpoint. It is not a hosted coordinator or account/licensing service and it does not automatically refresh sessions.

The current service opens one wildcard-bound local UDP socket. It does not yet bind multiple physical adapters. Manual routing is allowed only when the signed provision advertises a single path; multi-interface selection is intentionally refused until the UI and network binding implementation can identify a user-selected interface.

## IPC transport

Pipe: `\\.\pipe\NoLag.Control.v1`

- Transport: local Windows named pipe, byte mode, one JSON object per connection, newline terminated.
- Maximum request size: 16 KiB.
- Protocol version: `1`.
- Each request has `protocolVersion`, `requestId`, and a `command` object with a `type`.
- Unknown JSON fields are rejected. The service validates request IDs, game IDs, regions and routing modes.
- Commands: `ping`, `get_status`, `connect`, `disconnect`, `probe`.
- Replies always include a status snapshot and optionally a structured error with a stable code and plain-language message.

The service is designed for a caller running as the installing user. Do not expose this pipe through SMB or a network listener. The protocol never accepts arbitrary shell commands, file paths, driver paths or raw route commands.

## Connect semantics in this release

`connect` checks the selected game/region, the installed and verified WinDivert runtime, and the signed registry provision before it starts the tunnel. It does not silently fall back to Direct while implying that the selected game is routed. Connection establishment may wait up to 30 seconds for the selected game's UDP flow to appear. On failure, the service reports a stable error code and leaves normal Windows routing in place. `disconnect` is idempotent and stops the active NETWORK bridge. SCM stop/shutdown also stops the active connection before the service exits. `ping` and `get_status` return a live health/session snapshot.

## Local development

The IPC contract and validation tests compile on non-Windows hosts:

```powershell
cargo test -p nolag-service
```

On Windows, build the service binary with the target platform toolchain and test it under the Service Control Manager. It requires the registry value above, installed through the elevated installer step. Do not run it manually as an ordinary console process to infer that SCM registration works.


The control pipe now enforces a 5-second request read deadline, a 16 KiB request bound, 32 active clients plus one listening instance, and closes excess clients without blocking the listener. The FLOW observer state is returned separately from `captureAvailable` and `trafficRedirected`; an active observer never means packet routing is active.
