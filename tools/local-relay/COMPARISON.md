# Local comparison checkpoint

League > Compare local relays sends only game and region IDs. The Windows service reads LocalProbePairJson, a single JSON array of two signed League provisions in the existing protected NoLag machine key. Array order selects which diagnostic identity is A and which is B. Both must verify against the same existing coordinator pin. The importer cannot change that pin or the normal game provision.

## Import and verification

The operator tool is tools/provision/Import-NoLagLocalPair.ps1. RelayA and RelayB take absolute local file paths. Protect the inputs as credentials. InspectOnly checks input structure without elevation and never writes settings or authenticates entries. The full import requires an administrator, a protected registry key owned by SYSTEM or Administrators, and the matching service verifier in the default per-machine NoLag installation. Replace is required to replace a previous pair.

The importer passes the original bytes as a bounded JSON array on stdin. The installed verifier authenticates both signatures, time windows, loopback scope, one-path limits, matching regions and independent credentials. Its receipt binds the checked bytes. Only then can the importer write one registry value. The service revalidates on each comparison and status refresh. No user-supplied endpoint or key is accepted over desktop IPC.

The Windows fixture tools/provision/check_local_pair.py takes the trusted relay tools directory as its sole argument. It starts two disposable relays on loopback, uses the real provisioner for two one-minute sessions, checks rejection of a modified endpoint and invokes InspectOnly. It leaves the machine registry alone. This does not exercise installed verifier execution or protected persistence.

An operator fixture must supply two separate relay processes on 127.0.0.1 with distinct ports, session IDs and PSKs for the same game and region. Each measurement uses a new authenticated tunnel with its own loopback socket. A single relay with multiple ports cannot be distinguished by address alone. No endpoint is inferred from a city label.

Each candidate gets one initial authenticated probe and four follow-ups, 25 ms apart with a 500 ms reply timeout and a four-second overall deadline. A failed initial handshake or probe is unavailable. It cannot establish a loss rate. The display expires after 30 seconds from dispatch or when a status refresh detects expired or replaced signed credentials. Timing is PC to relay only. No game traffic is switched.

## Release gate

The original pipe timeout is six seconds while game-flow observation can wait thirty seconds. A pending connect also disabled Disconnect. Before any installation or League test, verify delayed flow, cancel, transport loss, reconciliation and absence of late capture on Windows. A fixture alone cannot clear this gate.

The cancellation checkpoint limits pipe opening to six seconds, service connection work to 38 seconds and the overall Connect request to 45 seconds. Cancel interrupts the pipe and sends Disconnect. The desktop waits for settlement and checks authoritative status before announcing cancellation. An interrupted server request drops pending work and rolls back only its own active connection on a failed reply.

The desktop state tests cover a delayed Connect completion and timeout reconciliation. Windows-only tests exercise request abandonment with in-memory duplex streams. Real Windows service and driver acceptance remains open.

Use private inputs readable only by the operator and trusted system principals. The importer rejects reparse
points along either input or verifier path. Use stable local directories controlled by the operator or system.
Path checks do not lock the entire directory tree. The verifier must reside in the protected installation.
A machine-wide gate excludes other copies of this importer. The importer checks the previous value and pin
again before writing. External registry editors do not participate in this lock. Success reports readback,
without guaranteeing crash durability or an atomic transaction with the pin. After a write, flush or readback
error, inspect the protected settings before retrying. There is no automatic rollback.
