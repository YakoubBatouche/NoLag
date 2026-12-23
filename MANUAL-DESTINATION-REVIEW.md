# Manual Practice Tool destination review

Decision at 04dd079e — keep activation unavailable.

Windows WireGuard AllowedIPs selects an IP prefix. It cannot select one UDP port. Other applications sending to that address could enter the tunnel even if the isolated relay later drops those packets. The two nft rules in tools/league_namespace.py enforce the outer relay boundary only. The League log shows the remote peer. Get-NetUDPEndpoint reports a local binding. These observations cannot prove a specific connection or prevent port reuse between checks.

The existing service requires a trusted executable in host/monitor.rs. Keep that check mandatory and never fall back from failed automatic verification to manual routing. The current game profile uses an exact build-time digest in league_profile.rs. A manual profile needs its own independently verified signature and distinct consent. Never reuse a private echo, automatic approval or previous match.

## Requirements before considering a separate manual action

1. Obtain a fresh owner-confirmed endpoint and unique live local UDP binding. Show the destination, ports, duration, risk of interruption and destination-wide impact. Explicitly disclaim process identity. Require separate confirmation for this exact session.
2. Verify an independently signed, single-use manual lease against a protected public key. Bind mode, relay keys, observed tuple, expiry, nonce and observation time. Reject replay, ambiguity and drift. Cap activation at ten minutes.
3. Require a supported client enforcement mechanism before traffic enters the tunnel. Test with owned concurrent sockets to the same IP on other ports and protocols. Verify unrelated traffic stays direct. Include socket reuse, cancellation, controller crash and disconnect. No host-wide route alone satisfies this.
4. Verify separate external watchdogs on both hosts before activation. Confirm rollback of route, DNS, tunnel, worker, keys and namespace on timeout or loss of control.

Until that mechanism exists, use ordinary direct League log analysis and separately labeled private relay diagnostics. Neither provides a routed League result.
