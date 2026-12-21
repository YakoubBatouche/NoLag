# NoLag architecture

## Product boundary

NoLag is a per-game UDP traffic optimizer, not a general VPN. The desktop UI runs as a normal user. A separately installed Windows service will own privileged packet operations. Only flows attributable to the selected game are eligible for redirection. TCP, DNS, browser traffic, voice applications and unrelated processes remain on the default network.

## Monorepo

- `apps/desktop`: Tauri 2 shell and React/TypeScript UI.
- `crates/nolag-proto`: shared wire, replay-window, routing and game-profile contracts.
- `crates/nolag-relay`: Linux UDP relay bootstrap with session authentication, AEAD, forwarding policy and metrics.
- `crates/nolag-core`: client route selection, rolling measurements and authenticated UDP path client.
- `crates/nolag-service`: Windows Service Control Manager, protected named-pipe IPC, passive FLOW observer, signed-session verification and exact-flow WinDivert NETWORK bridge.
- `crates/nolag-crypto`: shared X25519 handshake and ChaCha20-Poly1305 framing for relay and client.
- `crates/nolag-core`: client networking engine (next milestone).
- `crates/nolag-service`: Windows privileged service (later milestone).
- `crates/nolag-coordinator`: account, license, node and profile API (later milestone).
- `profiles/`: versioned game profiles; no game-specific branching belongs in the core.
- `deploy/`: relay and coordinator deployment assets.
- `tools/`: probe, simulator, profile verifier and load test.
- `docs/`: operational, security and user documentation.

## Process and trust boundaries

The Tauri process runs unelevated. The Windows service is a separate Service Control Manager process. The service reads the installing user's SID from HKLM\\SOFTWARE\\NoLag\\InstallerUserSid and creates a protected named-pipe DACL for SYSTEM and that user. It rejects remote clients and validates bounded versioned JSON messages. Game discovery uses process metadata and UDP owner-PID tables; it does not expose remote game-server destinations. The flow tracker builds exact inbound/outbound UDP 5-tuple filters, capped to 128 tuples and 16 KiB. Connect verifies an Ed25519-signed session provision, authenticates a relay tunnel, waits for the selected game's UDP flow, then starts the WinDivert NETWORK bridge. Disconnect and SCM shutdown stop the active bridge. The service uses one wildcard local UDP bind; multiple physical interfaces and continuous multipath adaptation are not available. Missing or untrusted drivers, invalid provisions, missing relay sessions or absent game flows fail closed.

The self-hosted nolag-provisioner utility can generate an Ed25519 signing keypair and issue short-lived single-path sessions through the relay's loopback-only admin API. It is not the future hosted coordinator/account/licensing service; automatic refresh, user authentication and signed profile distribution remain unimplemented.

## Client route-selection and measurement policy

The nolag-core crate consumes already measured path snapshots and returns a primary path plus the set of active paths. It implements the requested score formula, waits 10 seconds before switching to a merely better route, immediately abandons an unavailable or heavily loss-degraded primary, adds a second path in Smart mode when loss or jitter crosses configured limits, and removes duplication only after a quiet period. SingleBest, AlwaysMultipath and Manual modes are also represented. The adjacent measurement module aggregates timestamped probe sends/replies into a rolling window with RTT EWMA/median, p95 inter-sample jitter and packet loss. The client can establish a PSK-authenticated session, register additional source-bound paths with new IDs, probe them and duplicate outbound UDP payloads across selected IDs. It rejects duplicate/late replies and bounds retained samples. The client path module opens UDP sockets bound to supplied local source addresses and sends authenticated probes/data, but it does not yet receive/restore inbound game packets, force a Windows interface index, capture a game process flow or manipulate OS routes.

## Relay bootstrap

The relay crate currently contains:
- a PSK-authenticated ephemeral X25519 exchange (80-byte HELLO_INIT and HELLO_REPLY payloads);
- HKDF-SHA256 derivation of a session key;
- ChaCha20-Poly1305 encrypted data/probe/keepalive frames with the 64-byte header authenticated as associated data;
- a bounded replay window per client-to-relay session;
- per-session flow state with fixed remote destination binding;
- UDP-only forwarding subject to explicit CIDR and destination-port policies;
- packet-size, flow-count, session-idle, flow-idle and concurrent-handler bounds;
- loopback health and Prometheus metrics HTTP endpoints.

The relay accepts coordinator-signed session provisions and revocations through a loopback-only bearer-token admin API; the operator CLI is in crates/nolag-provisioner. A static environment PSK map remains a development bootstrap. The example policy is empty and fails closed. Production deployment requires verified per-game allowlists, signed profile distribution and independent protocol review.

## Protocol decisions

- The v1 public header is 64 bytes and includes original IPv4/IPv6 source and destination addresses, ports, session/path IDs, flow ID, sequence and monotonic timestamp. It uses explicit big-endian encoding.
- `ReplayWindow` is bounded to 128 sequence positions and rejects duplicate and stale sequence numbers.
- The protocol uses ChaCha20-Poly1305 to authenticate the complete header and encrypt packet payloads. Handshake details are in `docs/PROTOCOL.md`.
- Profiles are data-driven JSON and have a JSON Schema. Seed endpoints and real game port ranges are intentionally not fabricated. The relay rejects a discovery placeholder as an invalid CIDR.
- The desktop mock backend is local and non-invasive. Its synthetic measurements are labelled and never invoke OS networking APIs or imply real traffic has been optimized.

## Measurement policy

The product must display direct-path baselines beside optimized measurements. Seed estimates must be visibly distinguished from measurements against live game flows. A relay is useful only if its route differs materially from the ISP's direct path at the relevant time. NoLag must not promise a ping reduction before repeatable measurements from the target ISP, region and time window.

## Milestone sequence

1. Repository, shared protocol crate, game profile schema, mock mode, design tokens.
2. Relay, probe and deterministic simulator; test cryptographic handshake and policy.
3. Client tunnel, paths, probes, scoring, multipath and failover.
4. Privileged service and capture backends; profile verification utility.
5. Coordinator, licensing, signed lists and deployment.
6. Full desktop UI connected to service.
7. Night report, diagnostics, telemetry, tray, auto-connect and localization.
8. Installer, updater, CI and complete operational documentation.
9. Full requirement-by-requirement review and acceptance checklist.


## Windows service IPC status

The service runtime is in `crates/nolag-service`. It supports a dedicated SCM entry point, Stop/Shutdown handling, and local named-pipe server instances. The pipe uses byte mode, rejects remote clients, caps concurrent connections, enforces a 16 KiB line limit and applies a protected DACL granting access to SYSTEM and the SID written by the elevated installer. The shared JSON contract has protocol-version and request-ID validation plus tests.

The Windows service starts a receive-only WinDivert FLOW observer when the externally staged DLL and kernel driver pass the pinned hash and Authenticode checks. Connect validates the signed session provision, authenticates to the relay, waits for a selected game's UDP flow, and starts the exact-flow WinDivert NETWORK bridge. The service watchdog monitors the FLOW observer and both NETWORK workers; when it detects a stopped worker, it tears down the NETWORK handle so queued captured packets can return to the normal Windows route. This is an implemented recovery path, not a verified latency guarantee: physical Windows packet capture/reinjection, driver-crash behaviour, restoration timing, uninstall/reboot recovery and anti-cheat compatibility still require acceptance testing. A Wintun backend is not implemented.


## Network-layer tunnel bridge (Windows, explicit opt-in API)

The service contains a separate WinDivert NETWORK-layer bridge. It cannot start from the desktop UI by itself: its constructor requires a FLOW observer with a selected supported game and registered UDP flow tuples, an already authenticated TunnelSession with at least one active relay path, and an explicit active-path list from route selection.

The bridge opens a filter generated from the selected game's exact bidirectional UDP 5-tuples. It does not install default routes or capture all UDP traffic. Unmatched, unsupported, stale, ambiguous or malformed packets are reinjected unchanged. Outbound packets are sent through the authenticated tunnel; only after at least one relay-path send succeeds is the original packet withheld. Inbound direct copies are suppressed while the tunnel owns the flow. Authenticated tunnel replies are rebuilt as UDP/IP packets, checksummed, and injected on the interface/subinterface cached from the original outbound packet.

If a tunnel send or reply injection fails, that flow enters a five-second direct-fallback window for both outbound and inbound packets. Changing the OS endpoint tuple clears the cached interface and fallback state. Shutdown drains queued captured packets and reinjects them directly before closing the Network handle.

The bridge uses a snapshot of the current flow filter and must be restarted when the selected game's active FLOW set changes. It is wired to the service Connect/Disconnect commands and requires a provisioned authenticated session. The signed driver files are hash-pinned but not bundled; no relay deployment, production allowlist or physical Windows acceptance has been completed.
