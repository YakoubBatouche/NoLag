//! PSK-authenticated ephemeral X25519 handshake used to establish per-session keys.
//! The coordinator provisions each high-entropy PSK. The PSK authenticates the client;
//! ephemeral X25519 provides forward secrecy for packets after the handshake.

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use sha2::Sha256;
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use subtle::ConstantTimeEq;
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};

type HmacSha256 = Hmac<Sha256>;

pub const HELLO_INIT_LEN: usize = 80;
pub const HELLO_REPLY_LEN: usize = 80;
const MAX_REMEMBERED_NONCES: usize = 512;
const HELLO_INIT_DOMAIN: &[u8] = b"NOLAG-HELLO1-v1";
const HELLO_REPLY_DOMAIN: &[u8] = b"NOLAG-HELLO2-v1";
const SESSION_KEY_INFO: &[u8] = b"NoLag tunnel session key v1";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum HandshakeError {
    #[error("session is not provisioned")]
    UnknownSession,
    #[error("invalid handshake payload length")]
    InvalidLength,
    #[error("client authentication failed")]
    AuthenticationFailed,
    #[error("client nonce was already used")]
    ReplayedNonce,
    #[error("session key derivation failed")]
    KeyDerivationFailed,
}

#[derive(Debug, Clone)]
pub struct HandshakeResult {
    pub reply_payload: [u8; HELLO_REPLY_LEN],
    pub session_key: [u8; 32],
    pub client_public_key: [u8; 32],
    pub server_public_key: [u8; 32],
}

pub struct HandshakeServer {
    secrets: HashMap<u64, [u8; 32]>,
    used_nonces: Mutex<HashMap<u64, VecDeque<[u8; 16]>>>,
}

impl HandshakeServer {
    pub fn new(secrets: HashMap<u64, [u8; 32]>) -> Self {
        Self { secrets, used_nonces: Mutex::new(HashMap::new()) }
    }

    pub fn accept(&self, session_id: u64, payload: &[u8]) -> Result<HandshakeResult, HandshakeError> {
        if payload.len() != HELLO_INIT_LEN {
            return Err(HandshakeError::InvalidLength);
        }
        let psk = self.secrets.get(&session_id).ok_or(HandshakeError::UnknownSession)?;
        let client_public: [u8; 32] = payload[0..32].try_into().expect("fixed hello slice");
        let client_nonce: [u8; 16] = payload[32..48].try_into().expect("fixed hello slice");
        let proof: [u8; 32] = payload[48..80].try_into().expect("fixed hello slice");
        verify_client_proof(session_id, psk, &client_public, &client_nonce, &proof)?;

        {
            let mut nonce_map = self.used_nonces.lock().expect("handshake nonce mutex poisoned");
            let recent = nonce_map.entry(session_id).or_default();
            if recent.iter().any(|nonce| nonce == &client_nonce) {
                return Err(HandshakeError::ReplayedNonce);
            }
            recent.push_back(client_nonce);
            while recent.len() > MAX_REMEMBERED_NONCES {
                recent.pop_front();
            }
        }

        let server_secret = StaticSecret::random_from_rng(OsRng);
        let server_public = PublicKey::from(&server_secret);
        let client_public_key = PublicKey::from(client_public);
        let shared = server_secret.diffie_hellman(&client_public_key);
        let mut server_nonce = [0_u8; 16];
        use rand::RngCore;
        OsRng.fill_bytes(&mut server_nonce);

        let session_key = derive_session_key(psk, shared.as_bytes(), &client_nonce, &server_nonce)?;
        let server_public_bytes = server_public.to_bytes();
        let reply_proof = server_reply_proof(
            session_id, &session_key, &client_public, &server_public_bytes, &client_nonce, &server_nonce
        );
        let mut reply_payload = [0_u8; HELLO_REPLY_LEN];
        reply_payload[0..32].copy_from_slice(&server_public_bytes);
        reply_payload[32..48].copy_from_slice(&server_nonce);
        reply_payload[48..80].copy_from_slice(&reply_proof);

        Ok(HandshakeResult {
            reply_payload,
            session_key,
            client_public_key: client_public,
            server_public_key: server_public_bytes,
        })
    }
}

pub fn create_client_hello(
    session_id: u64,
    psk: &[u8; 32],
    client_secret: &StaticSecret,
    client_nonce: [u8; 16],
) -> [u8; HELLO_INIT_LEN] {
    let client_public = PublicKey::from(client_secret).to_bytes();
    let proof = client_proof(session_id, psk, &client_public, &client_nonce);
    let mut payload = [0_u8; HELLO_INIT_LEN];
    payload[0..32].copy_from_slice(&client_public);
    payload[32..48].copy_from_slice(&client_nonce);
    payload[48..80].copy_from_slice(&proof);
    payload
}

pub fn verify_server_hello(
    session_id: u64,
    psk: &[u8; 32],
    client_secret: &StaticSecret,
    client_nonce: &[u8; 16],
    payload: &[u8],
) -> Result<[u8; 32], HandshakeError> {
    if payload.len() != HELLO_REPLY_LEN {
        return Err(HandshakeError::InvalidLength);
    }
    let server_public: [u8; 32] = payload[0..32].try_into().expect("fixed hello slice");
    let server_nonce: [u8; 16] = payload[32..48].try_into().expect("fixed hello slice");
    let proof: [u8; 32] = payload[48..80].try_into().expect("fixed hello slice");
    let client_public = PublicKey::from(client_secret).to_bytes();
    let shared = client_secret.diffie_hellman(&PublicKey::from(server_public));
    let session_key = derive_session_key(psk, shared.as_bytes(), client_nonce, &server_nonce)?;
    let expected = server_reply_proof(
        session_id, &session_key, &client_public, &server_public, client_nonce, &server_nonce
    );
    if bool::from(proof.ct_eq(&expected)) {
        Ok(session_key)
    } else {
        Err(HandshakeError::AuthenticationFailed)
    }
}

fn client_proof(
    session_id: u64, psk: &[u8; 32], client_public: &[u8; 32], client_nonce: &[u8; 16]
) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(psk).expect("HMAC accepts 32-byte key");
    mac.update(HELLO_INIT_DOMAIN);
    mac.update(&session_id.to_be_bytes());
    mac.update(client_public);
    mac.update(client_nonce);
    mac.finalize().into_bytes().into()
}

fn verify_client_proof(
    session_id: u64, psk: &[u8; 32], client_public: &[u8; 32],
    client_nonce: &[u8; 16], proof: &[u8; 32]
) -> Result<(), HandshakeError> {
    let expected = client_proof(session_id, psk, client_public, client_nonce);
    if bool::from(proof.ct_eq(&expected)) { Ok(()) } else { Err(HandshakeError::AuthenticationFailed) }
}

fn server_reply_proof(
    session_id: u64, session_key: &[u8; 32], client_public: &[u8; 32],
    server_public: &[u8; 32], client_nonce: &[u8; 16], server_nonce: &[u8; 16]
) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(session_key).expect("HMAC accepts 32-byte key");
    mac.update(HELLO_REPLY_DOMAIN);
    mac.update(&session_id.to_be_bytes());
    mac.update(client_public);
    mac.update(server_public);
    mac.update(client_nonce);
    mac.update(server_nonce);
    mac.finalize().into_bytes().into()
}

fn derive_session_key(
    psk: &[u8; 32], shared_secret: &[u8; 32],
    client_nonce: &[u8; 16], server_nonce: &[u8; 16]
) -> Result<[u8; 32], HandshakeError> {
    let mut input_key_material = [0_u8; 64];
    input_key_material[0..32].copy_from_slice(shared_secret);
    input_key_material[32..64].copy_from_slice(psk);
    let mut salt = [0_u8; 32];
    salt[0..16].copy_from_slice(client_nonce);
    salt[16..32].copy_from_slice(server_nonce);
    let hkdf = Hkdf::<Sha256>::new(Some(&salt), &input_key_material);
    let mut output = [0_u8; 32];
    hkdf.expand(SESSION_KEY_INFO, &mut output).map_err(|_| HandshakeError::KeyDerivationFailed)?;
    input_key_material.fill(0);
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_and_server_derive_the_same_authenticated_key() {
        let session_id = 0x1020_3040_5060_7080;
        let psk = [0x42; 32];
        let client_secret = StaticSecret::from([0x24; 32]);
        let client_nonce = [0x55; 16];
        let hello = create_client_hello(session_id, &psk, &client_secret, client_nonce);
        let server = HandshakeServer::new(HashMap::from([(session_id, psk)]));
        let accepted = server.accept(session_id, &hello).unwrap();
        let client_key = verify_server_hello(
            session_id, &psk, &client_secret, &client_nonce, &accepted.reply_payload
        ).unwrap();
        assert_eq!(client_key, accepted.session_key);
    }

    #[test]
    fn wrong_psk_is_rejected() {
        let session_id = 7;
        let client_secret = StaticSecret::from([1; 32]);
        let hello = create_client_hello(session_id, &[1; 32], &client_secret, [2; 16]);
        let server = HandshakeServer::new(HashMap::from([(session_id, [9; 32])]));
        assert_eq!(server.accept(session_id, &hello).unwrap_err(), HandshakeError::AuthenticationFailed);
    }

    #[test]
    fn repeated_client_nonce_is_rejected() {
        let session_id = 8;
        let psk = [3; 32];
        let client_secret = StaticSecret::from([4; 32]);
        let hello = create_client_hello(session_id, &psk, &client_secret, [5; 16]);
        let server = HandshakeServer::new(HashMap::from([(session_id, psk)]));
        assert!(server.accept(session_id, &hello).is_ok());
        assert_eq!(server.accept(session_id, &hello).unwrap_err(), HandshakeError::ReplayedNonce);
    }
}
