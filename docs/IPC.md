# NoLag Windows service and IPC

## Current status

The `nolag-service` crate implements a Windows Service Control Manager process and a versioned JSON named-pipe API. It runs separately from the Tauri UI. The named pipe has a protected DACL with full access for SYSTEM and read/write access only for the installer user's SID. Remote pipe clients are rejected.

**Packet redirection is deliberately unavailable in this milestone.** When a verified WinDivert package is installed, the service may start a receive-only FLOW observer to collect process-bound UDP flow metadata. That is not packet interception or routing. The service reports observer state separately and still rejects Connect without changing Windows routes, filters, adapters or traffic. This is safer than pretending a connection is active. The DivertBackend and TunBackend remain to be implemented and validated on Windows 10/11 with the appropriate signed driver packages.

## Registry value required by the service

During the elevated installation step, the installer must write:

- Key: `HKLM\SOFTWARE\NoLag`
- Value: `InstallerUserSid`
- Type: `REG_SZ`
- Data: the exact SID of the interactive user who installed NoLag, such as the SID returned by `whoami /user`.

The registry key must be writable only by SYSTEM and Administrators. A standard user must not be able to change the SID after installation, or they could grant another account access to the service pipe. The service validates the SID format and converts the SDDL using the Windows security descriptor API; startup fails closed if the value is missing or invalid.

The service pipe DACL is `D:P(A;;GA;;;SY)(A;;GRGW;;;<installer-user-SID>)`. It contains no Users or Everyone ACE. The service additionally enables the named-pipe remote-client rejection option. The option ordering is intentional: set the byte pipe mode first, then enable `reject_remote_clients`, so the setting is not reset by the mode setter.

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

`connect` returns `capture_backend_unavailable` until a signed, reviewed packet capture backend is installed. It does not silently fall back to Direct while implying that the selected game is routed. `disconnect` is idempotent and confirms that no capture session is active. `ping` and `get_status` return the service's current health snapshot.

## Local development

The IPC contract and validation tests compile on non-Windows hosts:

```powershell
cargo test -p nolag-service
```

On Windows, build the service binary with the target platform toolchain and test it under the Service Control Manager. It requires the registry value above, installed through the elevated installer step. Do not run it manually as an ordinary console process to infer that SCM registration works.


The control pipe now enforces a 5-second request read deadline, a 16 KiB request bound, 32 active clients plus one listening instance, and closes excess clients without blocking the listener. The FLOW observer state is returned separately from `captureAvailable` and `trafficRedirected`; an active observer never means packet routing is active.
