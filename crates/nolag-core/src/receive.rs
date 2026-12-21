//! Authenticated receive-side frame validation and cross-path duplicate suppression.
//!
//! The Windows service can run one UDP receive loop per relay path and feed every datagram
//! into one shared InboundPacketDecoder. It returns the first authenticated copy of a logical
//! packet and suppresses later copies that arrive via other paths.

use nolag_crypto::crypto::{open, CryptoError, Direction};
use nolag_proto::{PacketKind, ReplayWindow, TunnelHeader, WireError, HEADER_LEN};
use std::net::IpAddr;
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedGamePacket {
    pub path_id: u8,
    pub sequence: u32,
    pub flow_id: u32,
    pub source_ip: IpAddr,
    pub source_port: u16,
    pub destination_ip: IpAddr,
    pub destination_port: u16,
    pub payload: Vec<u8>,
}

#[derive(Debug, Error)]
pub enum ReceiveError {
    #[error("received frame is too short to contain an authenticated tunnel packet")]
    ShortFrame,
    #[error("received frame exceeds the maximum supported tunnel datagram")]
    OversizeFrame,
    #[error("received frame has an invalid header: {0}")]
    Header(#[from] WireError),
    #[error("received frame failed authentication: {0}")]
    Crypto(#[from] CryptoError),
    #[error("received frame belongs to a different session")]
    WrongSession,
    #[error("received frame arrived on a path ID different from its authenticated header")]
    WrongPath,
    #[error("received a non-game packet through the game receive handler")]
    WrongPacketKind,
    #[error("received frame has an invalid source or destination tuple")]
    InvalidTuple,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedTunnelPacket {
    pub header: TunnelHeader,
    pub payload: Vec<u8>,
}

pub struct InboundPacketDecoder {
    session_id: u64,
    session_key: [u8; 32],
    replay: ReplayWindow,
}

impl InboundPacketDecoder {
    pub fn new(session_id: u64, session_key: [u8; 32]) -> Self {
        Self { session_id, session_key, replay: ReplayWindow::default() }
    }

    /// Authenticate and decrypt any relay-to-client frame. All packet kinds share one
    /// replay window because the relay uses one server-to-client sequence space.
    pub fn decode_authenticated(
        &mut self,
        receiving_path_id: u8,
        frame: &[u8],
    ) -> Result<Option<AuthenticatedTunnelPacket>, ReceiveError> {
        if frame.len() < HEADER_LEN + 16 {
            return Err(ReceiveError::ShortFrame);
        }
        if frame.len() > super::client::MAX_TUNNEL_DATAGRAM {
            return Err(ReceiveError::OversizeFrame);
        }
        let header = TunnelHeader::decode(frame)?;
        if header.session_id != self.session_id {
            return Err(ReceiveError::WrongSession);
        }
        if header.path_id != receiving_path_id {
            return Err(ReceiveError::WrongPath);
        }
        let (authenticated, payload) = open(
            &self.session_key,
            frame,
            Direction::RelayToClient,
        )?;
        if !self.replay.accept(authenticated.sequence) {
            return Ok(None);
        }
        Ok(Some(AuthenticatedTunnelPacket {
            header: authenticated,
            payload,
        }))
    }

    /// Decode one game datagram. Returns None for authenticated duplicates/replays.
    pub fn decode(
        &mut self,
        receiving_path_id: u8,
        frame: &[u8],
    ) -> Result<Option<ReceivedGamePacket>, ReceiveError> {
        let Some(packet) = self.decode_authenticated(receiving_path_id, frame)? else {
            return Ok(None);
        };
        if packet.header.kind != PacketKind::Data {
            return Err(ReceiveError::WrongPacketKind);
        }
        if packet.header.source_port == 0 || packet.header.destination_port == 0 {
            return Err(ReceiveError::InvalidTuple);
        }
        Ok(Some(ReceivedGamePacket {
            path_id: packet.header.path_id,
            sequence: packet.header.sequence,
            flow_id: packet.header.flow_id,
            source_ip: packet.header.source_ip,
            source_port: packet.header.source_port,
            destination_ip: packet.header.destination_ip,
            destination_port: packet.header.destination_port,
            payload: packet.payload,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nolag_crypto::crypto::{seal, Direction};

    fn reply(session_id: u64, path_id: u8, sequence: u32, key: &[u8; 32]) -> Vec<u8> {
        let header = TunnelHeader {
            version: 1,
            kind: PacketKind::Data,
            session_id,
            path_id,
            flags: 0,
            sequence,
            flow_id: 22,
            sent_at_micros: 1234,
            source_ip: "198.51.100.20".parse().unwrap(),
            destination_ip: "192.0.2.10".parse().unwrap(),
            source_port: 27015,
            destination_port: 50000,
        };
        seal(key, &header, b"server-reply", Direction::RelayToClient).unwrap()
    }

    #[test]
    fn accepts_first_path_copy_and_suppresses_second_path_duplicate() {
        let key = [9; 32];
        let mut decoder = InboundPacketDecoder::new(77, key);
        let from_path_a = reply(77, 0, 1, &key);
        let from_path_b = reply(77, 1, 1, &key);
        let first = decoder.decode(0, &from_path_a).unwrap().unwrap();
        assert_eq!(first.flow_id, 22);
        assert_eq!(first.source_ip, "198.51.100.20".parse::<IpAddr>().unwrap());
        assert_eq!(first.destination_port, 50000);
        assert_eq!(first.payload, b"server-reply");
        assert!(decoder.decode(1, &from_path_b).unwrap().is_none());
    }

    #[test]
    fn rejects_wrong_path_session_tampering_and_non_game_frames() {
        let key = [8; 32];
        let mut decoder = InboundPacketDecoder::new(10, key);
        let frame = reply(10, 2, 1, &key);
        assert!(matches!(decoder.decode(1, &frame), Err(ReceiveError::WrongPath)));
        assert!(matches!(decoder.decode(2, &reply(11, 2, 2, &key)), Err(ReceiveError::WrongSession)));
        let mut tampered = reply(10, 2, 3, &key);
        tampered[61] ^= 1;
        assert!(matches!(decoder.decode(2, &tampered), Err(ReceiveError::Crypto(_))));

        let mut probe_header = TunnelHeader::default();
        probe_header.kind = PacketKind::ProbeReply;
        probe_header.session_id = 10;
        probe_header.path_id = 2;
        probe_header.sequence = 4;
        let probe = seal(&key, &probe_header, b"probe", Direction::RelayToClient).unwrap();
        assert!(matches!(decoder.decode(2, &probe), Err(ReceiveError::WrongPacketKind)));
    }

    #[test]
    fn replayed_sequence_is_never_delivered_twice_on_same_path() {
        let key = [7; 32];
        let mut decoder = InboundPacketDecoder::new(3, key);
        let frame = reply(3, 1, 7, &key);
        assert!(decoder.decode(1, &frame).unwrap().is_some());
        assert!(decoder.decode(1, &frame).unwrap().is_none());
    }
}
