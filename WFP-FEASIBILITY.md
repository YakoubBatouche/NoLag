# Windows filtering feasibility gate

Current verdict � unavailable. Keep automatic identity verification unchanged.
The offline test calls FwpmGetAppIdFromFileName0 on two ordinary system files and
checks an abstract ordering invariant. Neither test installs policy or proves isolation.

## Proposed isolated lab work

1. In a separate opt-in test mode, verify a canonical on-disk publisher signature,
   protected ancestry and file identity before deriving an app ID. Reject replacement,
   aliases, reparse points and unknown identity. A path ID alone authenticates neither
   a signer nor a particular running instance. Never inspect protected processes.
2. Require new scoped consent and a separately signed single-use tuple lease. In a
   disposable Windows lab only, test block-only ALE_AUTH_CONNECT_V4 rules for
   mismatched app ID, protocol, local port and remote port at the destination.
   No permit overrides. Check existing denies remain effective. Fail on unsupported
   conditions. ALE authorization does not itself steer traffic. Blocking other apps
   would interrupt them and does not meet the original direct-routing requirement.
3. Use two owned senders and instrument only synthetic counters at the tunnel and
   direct receiver. Exercise pre-existing connected and unconnected UDP, TCP,
   port reuse, another app at the same IP, fragmented traffic, mapped IPv6,
   route churn and simultaneous sends. Check inbound replies too. Require proof
   of reauthorization before enabling a route, zero foreign tunnel packets and
   uninterrupted direct delivery for unrelated traffic. Never record payloads.
4. Kill UI, service, policy owner and tunnel independently in each transition,
   including filter commit failure, BFE restart, sleep, expiry and reboot.
   A dynamic filter session can vanish while a WireGuard route survives.
   A polling watchdog cannot close this race. Require a supported failure-atomic
   mechanism or reject the architecture. Verify original DNS, routes, policies,
   direct reachability, no residual objects and no automatic restart of the lease.
5. If ALE cannot meet those tests, evaluate a supported application-aware VPN
   platform with per-flow steering in an isolated lab. Do not enable this mode
   or request live approval until the full negative matrix passes.

Microsoft references

- https://learn.microsoft.com/windows/win32/api/fwpmu/nf-fwpmu-fwpmgetappidfromfilename0
- https://learn.microsoft.com/windows/win32/fwp/filtering-conditions-available-at-each-filtering-layer
- https://learn.microsoft.com/windows/win32/fwp/object-management

## Focused checks

Run python -B -m unittest tools.test_wfp_feasibility and on Windows run
cargo test -p nolag-service --test socket_isolation. The first enumerates
12 setup/teardown orders and 128 flow/guard combinations under the explicit
shared-route assumption. Only one order meets the ordering invariant. Even
then a non-target datagram is blocked or follows the tunnel, never direct.

The second test uses real sockets and two separate Windows executables.
An opt-in sender binds a distinct IPv4 loopback source. The other program
retains a connected socket created earlier, opens another to the same endpoint
and uses a different destination port. The receiver checks source endpoints
and reply delivery. Forced termination of only the owned sender must release
its port while unrelated sockets continue. No live interface, route, DNS
or filtering policy is configured. This verifies cooperative binding and
socket lifetime only. League has no verified opt-in binding integration here.

A file-derived WFP identifier can be resolved without opening the running
game process. It does not establish a routing capability. For the next lab,
require a documented per-flow routing primitive that can select egress and
bind its lifetime to the flow. Reject any design relying on an IP-wide
route plus dynamic blocking filters or a periodic cleanup race.
