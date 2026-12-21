# NoLag protocol (version 1 foundation)

## Version and framing

The fixed public header is 64 bytes. All integer fields use network byte order (big-endian). IPv4 addresses are encoded as IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`); native IPv6 addresses retain their 16-byte representation. Unknown versions, packet kinds and non-zero reserved flags are rejected.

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

Packet kinds: DATA=1, PROBE=2, PROBE_REPLY=3, KEEPALIVE=4, PATH_STATE=5, FEC_PARITY=6, CLOSE=7, HANDSHAKE_INIT=8, HANDSHAKE_REPLY=9.

## Bootstrap handshake payloads

The relay bootstrap currently authenticates pre-provisioned 32-byte session PSKs. This environment-variable provisioning is not the eventual coordinator/licence flow.

- HELLO_INIT has an 80-byte payload: client X25519 public key (32 bytes), fresh client nonce (16 bytes), and HMAC-SHA256 proof (32 bytes).
- The client proof is keyed by the provisioned PSK over a domain separator, session ID, client public key and client nonce.
- HELLO_REPLY has an 80-byte payload: server ephemeral X25519 public key (32 bytes), fresh server nonce (16 bytes), and HMAC-SHA256 proof (32 bytes) keyed by the derived session key.
- Both sides derive the same 32-byte session key using HKDF-SHA256 over the X25519 shared secret concatenated with the PSK, salted with both nonces and a fixed protocol-specific info string.
- The server remembers a bounded set of recent client nonces per provisioned session to reject duplicate handshake attempts.

This is a custom bootstrap exchange, not a claim of formal Noise protocol conformance. It needs an independent cryptographic review and key zeroization/session expiry work before public production service.

## Encrypted tunnel frames

For DATA, PROBE, PROBE_REPLY and KEEPALIVE, the on-wire datagram is:

`64-byte header || ChaCha20-Poly1305 ciphertext || 16-byte authentication tag`

The exact 64-byte header is AEAD associated data. The encrypted payload is not interpreted until authentication succeeds. Unauthenticated datagrams are silently discarded.

Nonce layout is 12 bytes: a 4-byte direction domain (`CLNT` for client-to-relay or `RLY1` for relay-to-client), one path ID byte, three reserved zero bytes, and the 32-bit sequence number. Each session key must use a monotonically unique sequence for each direction/path combination. Duplicating the same logical game packet over multiple paths keeps the sequence equal and uses a distinct path ID, yielding a distinct nonce. Never reuse a nonce for different plaintext.

## Replay and multipath

The relay maintains a 128-packet sliding replay window for client-to-relay traffic, shared across all client paths in one session. Server-to-client frames use a separate monotonic sequence space shared by PROBE_REPLY and game DATA replies; probe correlation is carried in the encrypted probe payload, not by reusing the client request sequence. It accepts out-of-order packets once, rejects duplicates and packets outside the window, and handles sequence rollover using wrapping arithmetic. The future client uses a corresponding independent window for relay-to-client traffic.

## UDP forwarding policy

A relay flow binds the authenticated flow ID to one original source tuple and one destination tuple. Only UDP data frames whose destination IP matches a configured CIDR and whose destination port matches a configured range can be forwarded. Private, loopback, link-local, shared-address-space, multicast, broadcast and unspecified addresses are always rejected. A placeholder game profile is not an allowlist.

## Route scoring

`RouteSample::score()` implements the specified starting formula:

`rtt_ewma_ms + 2 * jitter_p95_ms + 50 * loss_percent + stability_penalty`

Lower is better. Weights must become configurable and be validated in the client network-engine milestone.
