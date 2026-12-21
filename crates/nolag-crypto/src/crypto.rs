//! AEAD framing for data, probe and keepalive packets.
//! A sequence number must not be reused for different plaintext on the same
//! direction/path/session key. Multipath copies use distinct path IDs.

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use nolag_proto::{TunnelHeader, WireError, HEADER_LEN};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction { ClientToRelay, RelayToClient }

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error(transparent)]
    Header(#[from] WireError),
    #[error("tunnel frame has no authentication tag")]
    ShortCiphertext,
    #[error("tunnel authentication failed")]
    Authentication,
}

pub fn frame_nonce(direction: Direction, path_id: u8, sequence: u32) -> [u8; 12] {
    let mut nonce = [0_u8; 12];
    match direction {
        Direction::ClientToRelay => nonce[0..4].copy_from_slice(b"CLNT"),
        Direction::RelayToClient => nonce[0..4].copy_from_slice(b"RLY1"),
    }
    nonce[4] = path_id;
    nonce[8..12].copy_from_slice(&sequence.to_be_bytes());
    nonce
}

pub fn seal(
    session_key: &[u8; 32], header: &TunnelHeader, plaintext: &[u8], direction: Direction
) -> Result<Vec<u8>, CryptoError> {
    let header_bytes = header.encode();
    let nonce_bytes = frame_nonce(direction, header.path_id, header.sequence);
    let cipher = ChaCha20Poly1305::new_from_slice(session_key).expect("32-byte ChaCha20 key");
    let encrypted = cipher.encrypt(
        Nonce::from_slice(&nonce_bytes),
        Payload { msg: plaintext, aad: &header_bytes },
    ).map_err(|_| CryptoError::Authentication)?;
    let mut frame = Vec::with_capacity(HEADER_LEN + encrypted.len());
    frame.extend_from_slice(&header_bytes);
    frame.extend_from_slice(&encrypted);
    Ok(frame)
}

pub fn open(
    session_key: &[u8; 32], frame: &[u8], direction: Direction
) -> Result<(TunnelHeader, Vec<u8>), CryptoError> {
    if frame.len() < HEADER_LEN + 16 { return Err(CryptoError::ShortCiphertext); }
    let header_bytes = &frame[..HEADER_LEN];
    let header = TunnelHeader::decode(header_bytes)?;
    let nonce_bytes = frame_nonce(direction, header.path_id, header.sequence);
    let cipher = ChaCha20Poly1305::new_from_slice(session_key).expect("32-byte ChaCha20 key");
    let plaintext = cipher.decrypt(
        Nonce::from_slice(&nonce_bytes),
        Payload { msg: &frame[HEADER_LEN..], aad: header_bytes },
    ).map_err(|_| CryptoError::Authentication)?;
    Ok((header, plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nolag_proto::PacketKind;

    fn header(path_id: u8) -> TunnelHeader {
        TunnelHeader {
            version: 1,
            kind: PacketKind::Data,
            session_id: 42,
            path_id,
            flags: 0,
            sequence: 7,
            flow_id: 99,
            sent_at_micros: 123,
            source_ip: "192.0.2.1".parse().unwrap(),
            destination_ip: "198.51.100.2".parse().unwrap(),
            source_port: 50000,
            destination_port: 27015,
        }
    }

    #[test]
    fn encrypted_frame_round_trips_and_authenticates_header() {
        let key = [8; 32];
        let frame = seal(&key, &header(1), b"test payload", Direction::ClientToRelay).unwrap();
        let (decoded, payload) = open(&key, &frame, Direction::ClientToRelay).unwrap();
        assert_eq!(decoded, header(1));
        assert_eq!(payload, b"test payload");
        let mut tampered = frame;
        tampered[60] ^= 1;
        assert!(matches!(open(&key, &tampered, Direction::ClientToRelay), Err(CryptoError::Authentication)));
    }

    #[test]
    fn path_ids_produce_distinct_nonces_for_multipath_copies() {
        assert_ne!(frame_nonce(Direction::ClientToRelay, 0, 9), frame_nonce(Direction::ClientToRelay, 1, 9));
        assert_ne!(frame_nonce(Direction::ClientToRelay, 0, 9), frame_nonce(Direction::RelayToClient, 0, 9));
    }

    #[test]
    fn frame_too_short_is_rejected() {
        assert!(matches!(open(&[1; 32], &[0; 70], Direction::ClientToRelay), Err(CryptoError::ShortCiphertext)));
    }
}
