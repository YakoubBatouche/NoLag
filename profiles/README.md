# Game profiles

Profiles are versioned data, not game-specific branches in the networking core.

The initial League of Legends, VALORANT and Counter-Strike 2 profiles contain process-name and region seeds from the product specification. Real ports, server ranges and endpoint seeds are intentionally not guessed. Verify real installations using the later `tools/profile-verify` utility and populate destination allowlists from authoritative discovery before signing a production profile.

`PROFILE_DISCOVERY_REQUIRED` is a deliberate fail-closed marker, not a network range. A production relay must reject it.
