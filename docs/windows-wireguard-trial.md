# Windows private-destination trial

Status is disabled. This is a release checklist for a future owner-present build.
The current installer does not provision a WireGuard trial. Do not run the CI
placeholder installer. One private destination applies to all applications.
No League routing or seamless handover has been validated.

## Before packaging

- Implement the service monitor using per-interface Windows route and DNS reads.
  Capture the original default routes, existing DNS by family and interface,
  endpoint path and forwarding state before installation. Persist the recovery
  baseline in a protected store before starting. Reject unavailable data.
- Verify the peer key, endpoint, allowed host, current handshake, counter growth
  and fresh nonce replies using the owned socket. Sample isolation before and
  after. Report missing replies separately. Discard expired measurements.
- Bind the trusted provision to the approved peer and single private host.
  Authenticate the operator and expiry independently of the desktop request.
  Reject overlapping addresses and unknown relay identities. Keep private
  keys, authorization records and local diagnostics off the UI and CI.
- Expose only status, start, cancellation and stop for the installed profile
  over the existing installer-SID pipe. Reject concurrent capture or tests.
  Never accept service names, file paths, commands, secret material or
  arbitrary destination addresses from the UI.

## One owner-present installer operation

1. Verify the signed x64 client and independently pinned executable digest.
   Abort on any protection warning. Use an elevated installer for provisioning
   and a standard-user desktop. No standing administrator UI or helper.
2. Reserve the dedicated WireGuardTunnel$NoLagPrivateTrial service only.
   Reject collisions. Require demand start, own process and LocalSystem,
   with the exact signed binary and protected profile command in host.rs.
   Explicitly validate this command against the installed WireGuard version.
   No auto-start, arbitrary hooks or service-control rights for the desktop.
3. Issue the DPAPI profile under the actual service identity. Protect parent
   directories, reject junctions and untrusted writers, create exclusively
   and atomically commit the protected receipt and ownership journal. The
   receipt checksum alone provides no authentication. Recover or roll back
   incomplete installs before reporting readiness.

## Acceptance and removal

- Reconcile interrupted work before accepting requests. Never stop a service
  whose ownership cannot be verified. If a transition times out, retain the
  pending operation and block reuse until cleanup is confirmed.
- From the packaged desktop run one private echo against an owned test peer.
  Verify one IPv4 host route, unchanged default paths and resolvers, no
  configured tunnel DNS, no IPv6 transit and no forwarding. Accept only the
  exact Windows placeholder trio on an isolated interface. Reject missing
  family data, extra routes or a changed peer. Require ten matched samples.
- Exercise cancellation during start, peer failure, disconnect and service
  restart. Confirm the original network baseline and no active tunnel after
  each. On uninstall, remove only installer-owned objects and key material.
  Leave the independently installed WireGuard client intact.
- Keep native activation disabled until the full path passes. A later
  owner-present Practice Tool comparison requires separate approval.
