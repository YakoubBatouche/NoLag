# NoLag client route selector

The selector consumes measured route snapshots and produces a primary route plus one or more paths for the tunnel to use. It has no networking side effects.

Implemented policies:
- Score candidates using the shared RouteSample formula.
- Do not switch to a merely better route until it stays at least the configured margin better for the hysteresis interval (10 seconds by default).
- Switch immediately when the active route is unavailable or exceeds the configured degraded-loss threshold.
- Smart mode duplicates over a second path when active loss or jitter crosses its threshold, then stops duplication only after the configured quiet period.
- AlwaysMultipath selects the best N available paths; Manual pins the requested route and falls back to Direct if that route disappears.

The caller must keep a Direct snapshot in the list whenever the normal ISP route is usable. Real probing, socket binding per network interface, encrypted tunnel I/O, relay path verification and packet capture are separate milestones.

ProbeWindow in measurement.rs aggregates externally generated probe events. The caller sends probes using an interface-bound socket, then calls record_sent and record_reply. snapshot expires overdue probes and returns the current rolling RTT, jitter and loss measurements. This module does not perform network I/O itself.
