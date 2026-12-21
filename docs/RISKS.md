# NoLag risks and mitigations

## Anti-cheat compatibility

No compatibility guarantee is possible for Riot Vanguard, Valve Anti-Cheat or other anti-cheat systems. NoLag must never inject into, read memory from, hook, or open process handles to a game or anti-cheat process. Identification is limited to operating-system process metadata and socket/flow tables. Even a correctly designed packet filter may be blocked or flagged by an anti-cheat or Windows security policy. Test with a throwaway account and obtain vendor guidance before broad release.

## Driver and service trust

WinDivert is a kernel-level component. Only a properly signed, current, trusted driver package may be distributed. The privileged service is a high-impact component: strict IPC ACLs, schema validation, least functionality, signed updates and prompt security updates are mandatory. The UI must never run elevated.

## Routing and recovery

A filter error can disrupt connectivity. Every capture session needs an explicit rollback path and watchdog. The service must restore normal networking within one second after disconnect, crash or uninstall. Direct routing remains a safe fallback. Never leave host routes, filters, adapters or diverted flows orphaned.

## Relay abuse

An open UDP relay can become an attack reflector or scanner. Authenticate every packet; never answer unauthenticated probes; restrict forwarding to signed profile destination ranges and ports; reject private, loopback, multicast and otherwise forbidden destinations; apply per-session and per-IP limits.

## Performance claims

A relay may worsen latency when the ISP's direct route is already better, or when congestion is on a shared first hop, local Wi-Fi, the home access link or the game server itself. Publish measured direct-versus-relay results, include jitter and loss, and never present mock values as actual network measurements.

## Profile accuracy

Game process names, UDP ports and endpoint discovery are best-effort until verified on real installs. A profile with placeholder discovery data must not authorize relay forwarding. CS2 uses Valve Steam Datagram Relay; route selection should optimize the relevant Valve relay path, not assume a direct match-server connection.

## Privacy

Telemetry is opt-in. Never collect packet payloads or other players' addresses. Tokens belong in Windows Credential Manager. Diagnostic exports must redact personal data and secrets.
