# UDP route probe

This small tool measures PC-to-VPS UDP round-trip time and packet loss. It is not the NoLag encrypted tunnel, does not identify game processes, and does not forward or modify game traffic.

## Start an echo endpoint on a VPS

Use a random shared secret of at least 16 characters. The tool uses HMAC authentication and silently ignores invalid frames so it is not an unauthenticated UDP reflector.

```bash
export NOLAG_PROBE_TOKEN="$(openssl rand -hex 24)"
python -m tools.probe.probe --serve --bind 0.0.0.0 --port 4435
```

Allow UDP port 4435 only from the IP address you will probe from, if your provider firewall supports source restrictions.

## Probe it from the gaming PC

Set the same token in the environment and run:

```powershell
$env:NOLAG_PROBE_TOKEN = "paste-the-same-random-token-here"
python -m tools.probe.probe --target marseille=YOUR_VPS_IP:4435 --count 240 --interval-ms 500 --timeout-ms 1000 --csv marseille.csv
```

Repeat with one target per VPS. Use different providers and cities when comparing routes. To isolate each physical uplink, connect through one interface at a time; multi-interface socket binding is not implemented in this utility yet.

## Interpretation

The report shows median and p95 RTT, p95 absolute difference between sequential received samples, and packet loss. This is only the path from this PC to the echo endpoint. It does not include relay-to-game-server latency and is not evidence that a game will improve. Repeat at the hours when the problem occurs and compare the direct route with each VPS. If no VPS path remains stable, a relay cannot solve a shared local/first-hop bottleneck.
