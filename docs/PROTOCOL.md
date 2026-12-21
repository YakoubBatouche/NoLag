# NoLag protocol foundation

## Versioning

The current protocol version is `1`. The fixed public header is 64 bytes. Integers are network byte order (big-endian). IPv4 addresses are encoded as IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`); native IPv6 addresses retain their 16-byte representation. Unknown versions, packet kinds and non-zero reserved flags are rejected. Bytes following the 64-byte header are payload and are not interpreted by this codec.

## Header layout

| Offset | Size | Field |
|---:|---:|---|
| 0 | 1 | Protocol version |
| 1 | 1 | Packet kind |
| 2 | 8 | Session ID |
| 10 | 1 | Path ID |
| 11 | 1 | Flags (must be zero in v1) |
| 12 | 4 | Sequence number |
| 16 | 4 | Flow ID |
| 20 | 8 | Monotonic send timestamp in microseconds |
| 28 | 16 | Original source IP |
| 44 | 16 | Original destination IP |
| 60 | 2 | Original source port |
| 62 | 2 | Original destination port |

Packet kinds: DATA=1, PROBE=2, PROBE_REPLY=3, KEEPALIVE=4, PATH_STATE=5, FEC_PARITY=6, CLOSE=7.

The header codec is not itself an authenticated transport. A production data packet must be encrypted and authenticated before relay forwarding. Header fields must not be trusted until the AEAD tag has been verified.

## Security requirements for the completed transport

The production handshake uses an authenticated X25519/Noise-style exchange bound to a valid license token. Derive per-session keys and authenticate/encrypt packets with ChaCha20-Poly1305. Sequence numbers are per direction and protected by a bounded replay window. The relay must silently discard unauthenticated datagrams to avoid reflection. Session keys and nonce construction must be reviewed before public deployment.

## Replay window

`ReplayWindow` tracks the newest accepted 32-bit sequence number and the previous 127 positions. It accepts out-of-order packets once, rejects duplicates and packets outside the window, and uses wrapping arithmetic for sequence rollover. Use a separate instance for each authenticated direction and session. Do not share replay state across paths when they belong to the same logical packet-number space.

## Shared route scoring contract

`RouteSample::score()` implements the specified starting formula:

`rtt_ewma_ms + 2 * jitter_p95_ms + 50 * loss_percent + stability_penalty`

Lower is better. Weights must become configurable in the network-engine milestone and be validated with the deterministic simulator. UI quality thresholds are a separate presentation policy, not a substitute for route scoring.

## Profile trust

Game profiles are JSON documents validated against `profiles/schema/game-profile.schema.json`. Production profiles must be signed, versioned, expiry-checked and populated with verified UDP destinations. The current sample files intentionally do not contain guessed IP addresses or port ranges; their discovery-only marker is not an allowlist and must never be accepted by a production relay.
