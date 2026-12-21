# Local comparison checkpoint

Games > Compare local relays sends only game and region IDs. The Windows service reads two dedicated signed provision JSON values, LocalProbeAJson and LocalProbeBJson, from the existing protected NoLag machine key. The coordinator public key must verify both. The normal game provision stays separate. No importer for the pair is included yet.

An operator fixture must supply two separate relay processes on 127.0.0.1 with distinct ports, session IDs and PSKs for the same game and region. Each measurement uses a new authenticated tunnel with its own loopback socket. A single relay with multiple ports cannot be distinguished by address alone. No endpoint is inferred from a city label.

Each candidate gets one initial authenticated probe and four follow-ups, 25 ms apart with a 500 ms reply timeout and a four-second overall deadline. A failed initial handshake or probe is unavailable. It cannot establish a loss rate. The display expires after 30 seconds from dispatch or when a status refresh detects expired or replaced signed credentials. Timing is PC to relay only. No game traffic is switched.

## Release gate

The original pipe timeout is six seconds while game-flow observation can wait thirty seconds. A pending connect also disabled Disconnect. Before any installation or League test, verify delayed flow, cancel, transport loss, reconciliation and absence of late capture on Windows. A fixture alone cannot clear this gate.
