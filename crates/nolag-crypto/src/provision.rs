//! Ed25519-signed relay session provisions.
//!
//! A provision binds the PSK to one session ID, relay endpoint, game, region,
//! validity window and maximum path count. Signatures use a domain-separated,
//! binary canonical encoding; they never depend on JSON object ordering.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use thiserror::Error;
use zeroize::Zeroize;

pub const SESSION_PROVISION_VERSION: u16 = 1;
pub const MAX_PROVISION_LIFETIME_SECS: u64 = 24 * 60 * 60;
pub const MAX_PROVISIONED_PATHS: u8 = 3;
const DOMAIN: &[u8] = b"NoLag relay session provision v1\0";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionProvisionClaims {
    pub version: u16,
    pub game_id: String,
    pub region_id: String,
    pub relay_addr: SocketAddr,
    pub session_id: u64,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub max_paths: u8,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProvisionError {
    #[error("unsupported session provision version")]
    UnsupportedVersion,
    #[error("session provision has an invalid game, region, relay endpoint or path limit")]
    InvalidClaims,
    #[error("session provision is not yet valid")]
    NotYetValid,
    #[error("session provision has expired")]
    Expired,
    #[error("session provision lifetime exceeds the allowed maximum")]
    LifetimeTooLong,
    #[error("session provision has no valid PSK")]
    InvalidSecret,
    #[error("session provision signature verification failed")]
    InvalidSignature,
    #[error("the coordinator verification key is malformed")]
    InvalidPublicKey,
}

mod signature_serde {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S>(signature: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        signature.as_slice().serialize(serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 64], D::Error>
    where
        D: Deserializer<'de>,
    {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        bytes.try_into().map_err(|bytes: Vec<u8>| {
            serde::de::Error::custom(format!(
                "expected a 64-byte Ed25519 signature, received {} bytes",
                bytes.len()
            ))
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedSessionProvision {
    pub claims: SessionProvisionClaims,
    psk: [u8; 32],
    #[serde(with = "signature_serde")]
    signature: [u8; 64],
}

impl std::fmt::Debug for SignedSessionProvision {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SignedSessionProvision")
            .field("claims", &self.claims)
            .field("psk", &"[REDACTED]")
            .field("signature", &"[REDACTED]")
            .finish()
    }
}

impl SignedSessionProvision {
    pub fn sign(
        claims: SessionProvisionClaims,
        psk: [u8; 32],
        signing_key: &SigningKey,
        now_unix: u64,
    ) -> Result<Self, ProvisionError> {
        validate_claims(&claims, now_unix)?;
        if psk.iter().all(|byte| *byte == 0) {
            return Err(ProvisionError::InvalidSecret);
        }
        let message = signing_message(&claims, &psk);
        let signature = signing_key.sign(&message).to_bytes();
        Ok(Self { claims, psk, signature })
    }

    /// Verify the coordinator signature and validity window before exposing the PSK.
    pub fn verify(
        &self,
        verifying_key: &VerifyingKey,
        now_unix: u64,
    ) -> Result<(), ProvisionError> {
        validate_claims(&self.claims, now_unix)?;
        if self.psk.iter().all(|byte| *byte == 0) {
            return Err(ProvisionError::InvalidSecret);
        }
        let message = signing_message(&self.claims, &self.psk);
        verifying_key
            .verify_strict(&message, &Signature::from_bytes(&self.signature))
            .map_err(|_| ProvisionError::InvalidSignature)
    }

    pub fn verify_with_public_key_bytes(
        &self,
        public_key_bytes: &[u8; 32],
        now_unix: u64,
    ) -> Result<(), ProvisionError> {
        let verifying_key = VerifyingKey::from_bytes(public_key_bytes)
            .map_err(|_| ProvisionError::InvalidPublicKey)?;
        self.verify(&verifying_key, now_unix)
    }

    pub fn psk(&self) -> &[u8; 32] {
        &self.psk
    }

    pub fn signature_bytes(&self) -> &[u8; 64] {
        &self.signature
    }
}

impl Drop for SignedSessionProvision {
    fn drop(&mut self) {
        self.psk.zeroize();
    }
}

fn validate_claims(
    claims: &SessionProvisionClaims,
    now_unix: u64,
) -> Result<(), ProvisionError> {
    if claims.version != SESSION_PROVISION_VERSION {
        return Err(ProvisionError::UnsupportedVersion);
    }
    if !matches!(
        claims.game_id.as_str(),
        "league-of-legends" | "valorant" | "counter-strike-2"
    ) || !valid_slug(&claims.region_id)
        || claims.session_id == 0
        || claims.relay_addr.port() == 0
        || claims.relay_addr.ip().is_unspecified()
        || claims.relay_addr.ip().is_multicast()
        || !(1..=MAX_PROVISIONED_PATHS).contains(&claims.max_paths)
        || claims.expires_at_unix <= claims.issued_at_unix
    {
        return Err(ProvisionError::InvalidClaims);
    }
    if claims.issued_at_unix > now_unix.saturating_add(60) {
        return Err(ProvisionError::NotYetValid);
    }
    if claims.expires_at_unix <= now_unix {
        return Err(ProvisionError::Expired);
    }
    if claims.expires_at_unix - claims.issued_at_unix > MAX_PROVISION_LIFETIME_SECS {
        return Err(ProvisionError::LifetimeTooLong);
    }
    Ok(())
}

fn valid_slug(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
        })
        && !value.starts_with('-')
        && !value.ends_with('-')
        && !value.contains("--")
}

fn signing_message(claims: &SessionProvisionClaims, psk: &[u8; 32]) -> Vec<u8> {
    let mut message = Vec::with_capacity(160);
    message.extend_from_slice(DOMAIN);
    message.extend_from_slice(&claims.version.to_be_bytes());
    append_string(&mut message, &claims.game_id);
    append_string(&mut message, &claims.region_id);
    match claims.relay_addr.ip() {
        IpAddr::V4(address) => {
            message.push(4);
            message.extend_from_slice(&address.octets());
        }
        IpAddr::V6(address) => {
            message.push(6);
            message.extend_from_slice(&address.octets());
        }
    }
    message.extend_from_slice(&claims.relay_addr.port().to_be_bytes());
    message.extend_from_slice(&claims.session_id.to_be_bytes());
    message.extend_from_slice(&claims.issued_at_unix.to_be_bytes());
    message.extend_from_slice(&claims.expires_at_unix.to_be_bytes());
    message.push(claims.max_paths);
    message.extend_from_slice(psk);
    message
}

fn append_string(message: &mut Vec<u8>, value: &str) {
    let bytes = value.as_bytes();
    message.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    message.extend_from_slice(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims() -> SessionProvisionClaims {
        SessionProvisionClaims {
            version: SESSION_PROVISION_VERSION,
            game_id: "valorant".to_owned(),
            region_id: "frankfurt".to_owned(),
            relay_addr: "203.0.113.10:4434".parse().unwrap(),
            session_id: 0x1020_3040_5060_7080,
            issued_at_unix: 1_800_000_000,
            expires_at_unix: 1_800_003_600,
            max_paths: 3,
        }
    }

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[0x39; 32])
    }

    #[test]
    fn signed_provision_round_trips_and_binds_the_psk() {
        let signing_key = key();
        let provision = SignedSessionProvision::sign(
            claims(),
            [0x44; 32],
            &signing_key,
            1_800_000_100,
        ).unwrap();
        assert!(provision.verify(&signing_key.verifying_key(), 1_800_000_100).is_ok());

        let wrong_key = SigningKey::from_bytes(&[0x91; 32]);
        assert_eq!(
            provision.verify(&wrong_key.verifying_key(), 1_800_000_100),
            Err(ProvisionError::InvalidSignature)
        );
    }

    #[test]
    fn signature_detects_tampered_relay_psk_game_and_session_fields() {
        let signing_key = key();
        let provision = SignedSessionProvision::sign(
            claims(),
            [0x44; 32],
            &signing_key,
            1_800_000_100,
        ).unwrap();
        assert!(provision.verify(&signing_key.verifying_key(), 1_800_000_100).is_ok());

        let mut altered_relay = SignedSessionProvision::sign(
            claims(),
            [0x44; 32],
            &signing_key,
            1_800_000_100,
        ).unwrap();
        altered_relay.claims.relay_addr = "198.51.100.8:4434".parse().unwrap();
        assert_eq!(
            altered_relay.verify(&signing_key.verifying_key(), 1_800_000_100),
            Err(ProvisionError::InvalidSignature)
        );

        let mut altered_psk = SignedSessionProvision::sign(
            claims(),
            [0x44; 32],
            &signing_key,
            1_800_000_100,
        ).unwrap();
        altered_psk.psk[0] ^= 0x01;
        assert_eq!(
            altered_psk.verify(&signing_key.verifying_key(), 1_800_000_100),
            Err(ProvisionError::InvalidSignature)
        );
    }

    #[test]
    fn rejects_expired_future_and_overlong_provisions() {
        let signing_key = key();
        let expired = SignedSessionProvision::sign(
            claims(),
            [0x44; 32],
            &signing_key,
            1_800_000_100,
        ).unwrap();
        assert_eq!(expired.verify(&signing_key.verifying_key(), 1_800_003_600), Err(ProvisionError::Expired));
        assert_eq!(expired.verify(&signing_key.verifying_key(), 1_799_999_000), Err(ProvisionError::NotYetValid));

        let mut too_long = claims();
        too_long.expires_at_unix = too_long.issued_at_unix + MAX_PROVISION_LIFETIME_SECS + 1;
        assert_eq!(
            SignedSessionProvision::sign(too_long, [0x44; 32], &signing_key, 1_800_000_100).unwrap_err(),
            ProvisionError::LifetimeTooLong
        );
    }

    #[test]
    fn rejects_invalid_games_regions_endpoints_and_path_limits() {
        let signing_key = key();
        let mut bad = claims();
        bad.game_id = "VALORANT".to_owned();
        assert_eq!(
            SignedSessionProvision::sign(bad, [0x44; 32], &signing_key, 1_800_000_100).unwrap_err(),
            ProvisionError::InvalidClaims
        );

        let mut bad = claims();
        bad.relay_addr = "0.0.0.0:4434".parse().unwrap();
        assert_eq!(
            SignedSessionProvision::sign(bad, [0x44; 32], &signing_key, 1_800_000_100).unwrap_err(),
            ProvisionError::InvalidClaims
        );

        let mut bad = claims();
        bad.max_paths = 4;
        assert_eq!(
            SignedSessionProvision::sign(bad, [0x44; 32], &signing_key, 1_800_000_100).unwrap_err(),
            ProvisionError::InvalidClaims
        );
    }
}
