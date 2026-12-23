# Private Windows trial — operator acceptance

The normal service build has no manifest pin. The packaged private trial is
one use, for one owned private IPv4 destination across all applications.
It automatically disconnects after the nonce test. The Windows service owns
a single demand-start tunnel. The unelevated desktop can start, cancel or
request cleanup but cannot provide a route, path, key or command.

This test does not forward to a game server. A League backend would require
separately approved destinations and forwarding policy, as well as a direct
versus routed comparison with the player present. Do not infer those results
from private echo measurements.

## Prepare without elevation

1. Use a clean x64 Windows build workspace with MSVC, Rust, WebView2 and
   the project frontend dependencies. Keep the operator input and output
   outside the checkout and out of CI. Confirm both WireGuard executables
   have valid WireGuard LLC signatures. Use a trusted service and desktop
   source revision. Do not use the WinDivert installer or test placeholders.
2. Confirm the existing VM identity, approval and source-only firewall scope
   first. Reserve the peer for the owner-present window. Obtain a fresh
   server public key and internal echo port over the authenticated operator
   channel. Keep private keys on their originating hosts. Do not reuse the
   previous trial key or listener. No forwarding, NAT or public echo.
3. The trusted operator supplies approved.json and its independent SHA-256.
   Use UTF-8 without BOM, at most 4096 bytes. No extra keys. Fields are
   relay_id (slug), endpoint (approved public IPv4 and UDP 4434),
   peer_public_key (32 byte array), destination and local (distinct private
   IPv4 strings), port (private echo port 1024–65535), expires_at (Unix
   seconds with 60–3600 seconds remaining at install), executable and tool
   (32 byte SHA-256 arrays of signed wireguard.exe and wg.exe respectively).
   Recheck address conflicts, agent identity and expiry. The pin binds the
   approved bytes, it does not authenticate the operator who supplies them.
4. Run tools/package/Build-NoLagPrivateTrial.ps1 with -Manifest,
   -ExpectedManifestSha256 and a new absolute -OutputDirectory. This embeds
   the pin in the service at compile time. Keep the installer SHA-256 and
   package digest independently, verify the installer itself before invoking
   it and use 64-bit Windows PowerShell. Run Install-NoLagPrivateTrial.ps1
   with -Mode Check and -ExpectedPackage first. Check mode verifies package
   integrity and publisher, without running the packaged programs.
   Abort if Windows or publisher verification blocks any step.

## Owner present

1. Review the exact package and elevation with the owner. Use the same
   desktop account. In a normally approved admin session run the verified
   installer with -Mode Install and -ExpectedPackage. This reserves two
   demand-start services and starts only NoLagNetworkService. It will not
   replace an existing NoLag installation. The service independently checks
   the pin, expiry and binaries, creates a DPAPI profile under LocalSystem,
   and writes the protected baseline, receipt and single-use claim.
2. Use only the client.pub public key in the protected Private directory
   under the NoLag Private Trial installation to authorize the peer over the
   approved private operator channel. Keep the server watchdog bounded.
   No key, provisioning JSON or machine output belongs in a public report.
3. Launch nolag-desktop.exe normally, not from the administrator session.
   Confirm the private trial scope, select Connect for private test once
   and observe the real status. Require current peer handshake, increasing
   counters, ten valid echoes, unchanged default paths and DNS by family,
   one private /32, and no IPv6 transit. The only allowed placeholders are
   the exact Windows trio with no configured DNS and only local IPv6 routes.
4. Verify automatic disconnect and baseline restoration. If cleanup is
   required, retry cleanup only. A restarted service reconciles a claimed
   trial without starting it again. Use a separate approved fresh fixture
   for cancellation and interruption acceptance. Keep the gate closed on
   unknown state. Check the remote watchdog removed the echo and interface.
5. With the owner present close the desktop and run the same verified
   installer with -Mode Remove and -ExpectedPackage in the approved admin
   session. Verify services, private files and test adapter are absent and
   the original routes, DNS and separately installed client are unchanged.
   Preserve recovery evidence if any ownership check or teardown fails.
   This is a multi-step rollback, not an atomic Windows transaction.

## Tests

The standalone Test-PrivateTrialManifest.ps1 exercises only an isolated
offline build and in-memory fixture. Its verifier checks the exact bytes,
tampering, oversize and runtime pin override. The desktop smoke test uses
a synthetic pipe on a disposable hosted runner. Hosted package assembly
uses an invalid manifest and verifies rejection. It does not publish an
installer, request elevation or perform the owner-present acceptance.
