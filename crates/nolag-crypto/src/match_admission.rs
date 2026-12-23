//! Offline admission proof only. This module cannot install a profile or open a route.
//! The service must still validate the observed tuple, signed binary and relay policy.
//! The coordinator must independently authorize the exact profile before signing.
use ed25519_dalek::{Signature, VerifyingKey};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const DOMAIN: &[u8] = b"NoLag\0league-of-legends\0stockholm\0wireguard\0manual-udp-v4-single-flow\0v1\0";
const WINDOW: u64 = 60;

fn pinned_key(raw: Option<&str>) -> Option<VerifyingKey> {
    let raw = raw?;
    if raw.len() != 64 || !raw.is_ascii() { return None; }
    let mut bytes = [0; 32];
    for (i, byte) in bytes.iter_mut().enumerate() {
        let pair = &raw[2*i..2*i+2];
        if !pair.bytes().all(|v| v.is_ascii_hexdigit()) { return None; }
        *byte = u8::from_str_radix(pair, 16).ok()?;
    }
    VerifyingKey::from_bytes(&bytes).ok().filter(|k| !k.is_weak())
}

fn unix() -> Option<u64> {
    Some(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs())
}

/// One per local owner-confirmed observation. Never deserialize or persist this
/// state. A restart discards the outstanding request and generates a fresh nonce.
pub struct PendingMatch {
    nonce: [u8; 32],
    digest: [u8; 32],
    observed: u64,
    started: Instant,
    key: VerifyingKey,
}

impl PendingMatch {
    /// Supply exact locally validated profile bytes, never a digest from IPC.
    /// Missing build-time coordinator public key disables this path.
    pub fn begin(profile: &[u8]) -> Option<Self> {
        let key = pinned_key(option_env!("NOLAG_MATCH_AUTHORITY_ED25519_HEX"))?;
        Self::new(profile, key, unix()?)
    }

    fn new(profile: &[u8], key: VerifyingKey, observed: u64) -> Option<Self> {
        if !(1..=2048).contains(&profile.len()) { return None; }
        let mut nonce = [0; 32];
        OsRng.try_fill_bytes(&mut nonce).ok()?;
        Some(Self { nonce, digest: Sha256::digest(profile).into(), observed,
            started: Instant::now(), key })
    }

    /// Only public request data. The authority appends issued and expires as
    /// two big-endian u64 Unix seconds. This bounds admission, not tunnel life.
    pub fn request(&self) -> Vec<u8> {
        let mut out = DOMAIN.to_vec();
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.digest);
        out.extend_from_slice(&self.observed.to_be_bytes());
        out
    }

    /// Consume on success AND failure. There is no reusable bearer token.
    pub fn verify_once(self, current: &[u8], issued: u64, expires: u64, signature: &[u8; 64]) -> bool {
        unix().is_some_and(|now| self.verify_at(current, issued, expires, signature, now))
    }

    fn verify_at(self, current: &[u8], issued: u64, expires: u64, signature: &[u8; 64], now: u64) -> bool {
        if self.started.elapsed().as_secs() >= WINDOW || issued < self.observed
            || issued > now || expires <= now || expires > self.observed.saturating_add(WINDOW)
            || !(1..=2048).contains(&current.len())
            || <[u8; 32]>::from(Sha256::digest(current)) != self.digest { return false; }
        let mut message = self.request();
        message.extend_from_slice(&issued.to_be_bytes());
        message.extend_from_slice(&expires.to_be_bytes());
        self.key.verify_strict(&message, &Signature::from_bytes(signature)).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn fail_closed_anchor() {
        for bad in [None, Some("bad"), Some(&"00".repeat(32)), Some(&"xy".repeat(32))] {
            assert!(pinned_key(bad).is_none());
        }
    }

    #[test]
    fn strict_scope_time_and_replay() {
        let signer = SigningKey::from_bytes(&[17;32]);
        let key = signer.verifying_key();
        let make = || PendingMatch::new(b"fixture", key, 100).unwrap();
        assert!(PendingMatch::new(&[], key, 100).is_none());
        assert!(PendingMatch::new(&[1;2049], key, 100).is_none());
        for (issued, expires, now, ok) in [(100u64,160u64,100,true),(101,160,159,true),
            (99,150,110,false),(111,150,110,false),(101,110,110,false),(100,161,110,false)] {
            let pending = make();
            let mut msg = pending.request();
            msg.extend_from_slice(&issued.to_be_bytes());
            msg.extend_from_slice(&expires.to_be_bytes());
            let sig = signer.sign(&msg).to_bytes();
            assert_eq!(pending.verify_at(b"fixture",issued,expires,&sig,now),ok);
            assert!(!make().verify_at(b"fixture",issued,expires,&sig,now));
        }
        for case in 0..4 {
            let pending = make();
            let mut msg = pending.request();
            msg.extend_from_slice(&100u64.to_be_bytes());
            msg.extend_from_slice(&150u64.to_be_bytes());
            if case == 0 { msg[DOMAIN.len()-2] ^= 1; }
            let other = SigningKey::from_bytes(&[19;32]);
            let sig = (if case == 1 { &other } else { &signer }).sign(&msg).to_bytes();
            let current: &[u8] = if case == 2 { b"changed" } else { b"fixture" };
            assert!(!pending.verify_at(current,100,if case == 3 {149} else {150},&sig,110));
        }
    }
}
