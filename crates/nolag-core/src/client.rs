//! Authenticated UDP relay client for path establishment, probing and packet duplication.
//!
//! One session key is established over its first path. Additional interfaces attach to that
//! same session by sending an authenticated probe with a new path ID. local_bind selects the
//! source address; Windows interface-index pinning is reserved for the privileged service.

use crate::measurement::{ProbeStats, ProbeWindow};
use crate::selector::PathSnapshot;
use nolag_crypto::crypto::{open, seal, CryptoError, Direction};
use nolag_crypto::handshake::{create_client_hello, verify_server_hello, HandshakeError, HELLO_REPLY_LEN};
use nolag_proto::{
    PacketKind, PathKind, ReplayWindow, RouteSample, TunnelHeader, WireError,
    HEADER_LEN, PROTOCOL_VERSION,
};
use rand::rngs::OsRng;
use rand::RngCore;
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::net::UdpSocket;
use tokio::time::timeout;
use x25519_dalek::StaticSecret;

pub const MAX_TUNNEL_DATAGRAM: usize = 1400;
const MAX_RECEIVE_BUFFER: usize = 2048;
const REKEY_SEQUENCE_LIMIT: u32 = u32::MAX - 1024;

#[derive(Debug, Error)]
pub enum TunnelClientError {
    #[error("socket I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("protocol header is invalid: {0}")]
    Header(#[from] WireError),
    #[error("session handshake failed: {0}")]
    Handshake(#[from] HandshakeError),
    #[error("tunnel frame authentication failed: {0}")]
    Crypto(#[from] CryptoError),
    #[error("timed out waiting for the relay handshake reply")]
    HandshakeTimeout,
    #[error("relay handshake reply did not match the requested session or path")]
    InvalidHandshakeReply,
    #[error("relay did not answer an authenticated probe on the new path")]
    ProbeTimeout,
    #[error("path ID is already used by this session")]
    DuplicatePathId,
    #[error("path ID is not active")]
    UnknownPath,
    #[error("session sequence is near wrap; establish a fresh session before continuing")]
    RekeyRequired,
    #[error("probe sequence was already pending in the measurement window")]
    ProbeSequenceCollision,
    #[error("game datagram exceeds the no-fragment tunnel payload limit")]
    PayloadTooLarge,
    #[error("game flow source and destination ports must be non-zero")]
    InvalidFlowTuple,
    #[error("path list is empty or contains duplicate path IDs")]
    InvalidPathList,
}

struct RelayPath {
    socket: UdpSocket,
    local_addr: SocketAddr,
    relay_addr: SocketAddr,
    measurements: ProbeWindow,
}

pub struct TunnelSession {
    session_id: u64,
    session_key: [u8; 32],
    next_sequence: u32,
    inbound_replay: ReplayWindow,
    paths: HashMap<u8, RelayPath>,
    used_path_ids: HashSet<u8>,
}

impl TunnelSession {
    /// Establish an authenticated session over the first UDP path and verify it with a probe.
    pub async fn connect(
        local_bind: SocketAddr,
        relay_addr: SocketAddr,
        session_id: u64,
        psk: &[u8; 32],
        path_id: u8,
        request_timeout: Duration,
    ) -> Result<Self, TunnelClientError> {
        let socket = UdpSocket::bind(local_bind).await?;
        socket.connect(relay_addr).await?;
        let client_secret = StaticSecret::random_from_rng(OsRng);
        let mut client_nonce = [0_u8; 16];
        let mut rng = OsRng;
        rng.fill_bytes(&mut client_nonce);
        let hello = create_client_hello(session_id, psk, &client_secret, client_nonce);

        let mut header = TunnelHeader::default();
        header.kind = PacketKind::HandshakeInit;
        header.session_id = session_id;
        header.path_id = path_id;
        let mut request = Vec::with_capacity(HEADER_LEN + hello.len());
        request.extend_from_slice(&header.encode());
        request.extend_from_slice(&hello);
        socket.send(&request).await?;

        let mut buffer = [0_u8; MAX_RECEIVE_BUFFER];
        let session_key = timeout(request_timeout, async {
            loop {
                let length = socket.recv(&mut buffer).await?;
                if length != HEADER_LEN + HELLO_REPLY_LEN { continue; }
                let reply_header = match TunnelHeader::decode(&buffer[..HEADER_LEN]) {
                    Ok(value) => value,
                    Err(_) => continue,
                };
                if reply_header.kind != PacketKind::HandshakeReply
                    || reply_header.session_id != session_id
                    || reply_header.path_id != path_id
                {
                    continue;
                }
                let key = verify_server_hello(
                    session_id, psk, &client_secret, &client_nonce, &buffer[HEADER_LEN..length]
                )?;
                return Ok::<[u8; 32], TunnelClientError>(key);
            }
        }).await.map_err(|_| TunnelClientError::HandshakeTimeout)??;

        let local_addr = socket.local_addr()?;
        let mut session = Self {
            session_id,
            session_key,
            next_sequence: 1,
            inbound_replay: ReplayWindow::default(),
            paths: HashMap::new(),
            used_path_ids: HashSet::from([path_id]),
        };
        session.paths.insert(path_id, RelayPath {
            socket, local_addr, relay_addr, measurements: ProbeWindow::default()
        });

        let stats = session.probe_path(path_id, request_timeout).await?;
        if stats.received == 0 { return Err(TunnelClientError::ProbeTimeout); }
        Ok(session)
    }

    /// Attach another local interface to the existing session key with a fresh path ID.
    pub async fn add_path(
        &mut self,
        local_bind: SocketAddr,
        path_id: u8,
        request_timeout: Duration,
    ) -> Result<ProbeStats, TunnelClientError> {
        if !self.used_path_ids.insert(path_id) {
            return Err(TunnelClientError::DuplicatePathId);
        }
        let relay_addr = self.paths.values().next()
            .map(|path| path.relay_addr)
            .ok_or(TunnelClientError::UnknownPath)?;
        let socket = UdpSocket::bind(local_bind).await?;
        socket.connect(relay_addr).await?;
        let local_addr = socket.local_addr()?;
        let mut candidate = RelayPath {
            socket, local_addr, relay_addr, measurements: ProbeWindow::default()
        };
        let sequence = self.allocate_sequence()?;
        let stats = probe_on_socket(
            self.session_id, &self.session_key, sequence, path_id,
            &candidate.socket, &mut candidate.measurements,
            &mut self.inbound_replay, request_timeout,
        ).await?;
        if stats.received == 0 { return Err(TunnelClientError::ProbeTimeout); }
        self.paths.insert(path_id, candidate);
        Ok(stats)
    }

    /// Send an authenticated probe over one path and update its rolling measurements.
    pub async fn probe_path(
        &mut self,
        path_id: u8,
        request_timeout: Duration,
    ) -> Result<ProbeStats, TunnelClientError> {
        let sequence = self.allocate_sequence()?;
        let path = self.paths.get_mut(&path_id).ok_or(TunnelClientError::UnknownPath)?;
        probe_on_socket(
            self.session_id, &self.session_key, sequence, path_id,
            &path.socket, &mut path.measurements,
            &mut self.inbound_replay, request_timeout,
        ).await
    }

    pub async fn probe_all_paths(
        &mut self,
        request_timeout: Duration,
    ) -> Result<HashMap<u8, ProbeStats>, TunnelClientError> {
        let mut result = HashMap::new();
        for path_id in self.path_ids() {
            result.insert(path_id, self.probe_path(path_id, request_timeout).await?);
        }
        Ok(result)
    }

    /// Duplicate one original game UDP packet over selected paths. Every copy shares one
    /// logical sequence and has a path-specific nonce. The relay's replay window forwards
    /// only the first arrived copy to the real game endpoint.
    pub async fn send_game_packet(
        &mut self,
        flow_id: u32,
        source_ip: IpAddr,
        source_port: u16,
        destination_ip: IpAddr,
        destination_port: u16,
        payload: &[u8],
        path_ids: &[u8],
    ) -> Result<usize, TunnelClientError> {
        if source_port == 0 || destination_port == 0 {
            return Err(TunnelClientError::InvalidFlowTuple);
        }
        if payload.len() > MAX_TUNNEL_DATAGRAM - HEADER_LEN - 16 {
            return Err(TunnelClientError::PayloadTooLarge);
        }
        if path_ids.is_empty() || path_ids.iter().copied().collect::<HashSet<_>>().len() != path_ids.len() {
            return Err(TunnelClientError::InvalidPathList);
        }
        if path_ids.iter().any(|path_id| !self.paths.contains_key(path_id)) {
            return Err(TunnelClientError::UnknownPath);
        }

        let sequence = self.allocate_sequence()?;
        let mut sent = 0;
        for path_id in path_ids {
            let header = TunnelHeader {
                version: PROTOCOL_VERSION,
                kind: PacketKind::Data,
                session_id: self.session_id,
                path_id: *path_id,
                flags: 0,
                sequence,
                flow_id,
                sent_at_micros: monotonic_micros(),
                source_ip,
                destination_ip,
                source_port,
                destination_port,
            };
            let frame = seal(&self.session_key, &header, payload, Direction::ClientToRelay)?;
            let path = self.paths.get(path_id).ok_or(TunnelClientError::UnknownPath)?;
            path.socket.send(&frame).await?;
            sent += 1;
        }
        Ok(sent)
    }

    pub fn path_ids(&self) -> Vec<u8> {
        let mut ids: Vec<u8> = self.paths.keys().copied().collect();
        ids.sort_unstable();
        ids
    }

    pub fn local_addr(&self, path_id: u8) -> Option<SocketAddr> {
        self.paths.get(&path_id).map(|path| path.local_addr)
    }

    pub fn path_snapshot(
        &mut self,
        path_id: u8,
        now: Instant,
        request_timeout: Duration,
        stability_penalty: f64,
    ) -> Result<PathSnapshot, TunnelClientError> {
        let path = self.paths.get_mut(&path_id).ok_or(TunnelClientError::UnknownPath)?;
        let stats = path.measurements.snapshot(now, request_timeout);
        Ok(PathSnapshot {
            id: path_id.to_string(),
            kind: PathKind::Relay,
            metrics: RouteSample::new(
                stats.rtt_ewma_ms, stats.jitter_p95_ms, stats.loss_percent, stability_penalty
            ),
            available: stats.received > 0,
        })
    }

    fn allocate_sequence(&mut self) -> Result<u32, TunnelClientError> {
        if self.next_sequence >= REKEY_SEQUENCE_LIMIT {
            return Err(TunnelClientError::RekeyRequired);
        }
        let sequence = self.next_sequence;
        self.next_sequence += 1;
        Ok(sequence)
    }
}

async fn probe_on_socket(
    session_id: u64,
    session_key: &[u8; 32],
    sequence: u32,
    path_id: u8,
    socket: &UdpSocket,
    measurements: &mut ProbeWindow,
    inbound_replay: &mut ReplayWindow,
    request_timeout: Duration,
) -> Result<ProbeStats, TunnelClientError> {
    let sent_at = Instant::now();
    if !measurements.record_sent(sequence, sent_at) {
        return Err(TunnelClientError::ProbeSequenceCollision);
    }
    let payload = sequence.to_be_bytes();
    let mut header = TunnelHeader::default();
    header.kind = PacketKind::Probe;
    header.session_id = session_id;
    header.path_id = path_id;
    header.sequence = sequence;
    header.sent_at_micros = monotonic_micros();
    let frame = seal(session_key, &header, &payload, Direction::ClientToRelay)?;
    socket.send(&frame).await?;

    let mut buffer = [0_u8; MAX_RECEIVE_BUFFER];
    let response = timeout(request_timeout, async {
        loop {
            let length = socket.recv(&mut buffer).await?;
            if length < HEADER_LEN + 16 || length > MAX_TUNNEL_DATAGRAM { continue; }
            let response_header = match TunnelHeader::decode(&buffer[..HEADER_LEN]) {
                Ok(value) => value,
                Err(_) => continue,
            };
            if response_header.kind != PacketKind::ProbeReply
                || response_header.session_id != session_id
                || response_header.path_id != path_id
            {
                continue;
            }
            let Ok((verified_header, response_payload)) =
                open(session_key, &buffer[..length], Direction::RelayToClient)
            else { continue; };
            if verified_header.kind != PacketKind::ProbeReply
                || response_payload.as_slice() != payload
                || !inbound_replay.accept(verified_header.sequence)
            {
                continue;
            }
            return Ok::<Instant, io::Error>(Instant::now());
        }
    }).await;

    match response {
        Ok(Ok(reply_at)) => { let _ = measurements.record_reply(sequence, reply_at); }
        Ok(Err(error)) => return Err(TunnelClientError::Io(error)),
        Err(_) => {}
    }
    Ok(measurements.snapshot(Instant::now(), request_timeout))
}

fn monotonic_micros() -> u64 {
    use std::sync::OnceLock;
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_micros().min(u64::MAX as u128) as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use nolag_crypto::handshake::HandshakeServer;
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn establishes_session_probes_two_paths_and_duplicates_one_data_packet() {
        let server_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = server_socket.local_addr().unwrap();
        let session_id = 0x1020_3040_5060_7080;
        let psk = [0x42; 32];
        let handshake = HandshakeServer::new(HashMap::from([(session_id, psk)]));
        let (data_tx, mut data_rx) = mpsc::channel::<(u8, u32)>(4);

        let server_task = tokio::spawn(async move {
            let mut session_key: Option<[u8; 32]> = None;
            let mut tx_sequence = 1_u32;
            let mut buffer = [0_u8; 2048];
            let mut received_data = 0;
            while received_data < 2 {
                let (length, peer) = server_socket.recv_from(&mut buffer).await.unwrap();
                let header = TunnelHeader::decode(&buffer[..HEADER_LEN]).unwrap();
                match header.kind {
                    PacketKind::HandshakeInit => {
                        let accepted = handshake.accept(header.session_id, &buffer[HEADER_LEN..length]).unwrap();
                        session_key = Some(accepted.session_key);
                        let mut reply_header = TunnelHeader::default();
                        reply_header.kind = PacketKind::HandshakeReply;
                        reply_header.session_id = session_id;
                        reply_header.path_id = header.path_id;
                        let mut reply = reply_header.encode().to_vec();
                        reply.extend_from_slice(&accepted.reply_payload);
                        server_socket.send_to(&reply, peer).await.unwrap();
                    }
                    PacketKind::Probe => {
                        let key = session_key.as_ref().unwrap();
                        let (verified, payload) = open(key, &buffer[..length], Direction::ClientToRelay).unwrap();
                        let mut reply_header = verified;
                        reply_header.kind = PacketKind::ProbeReply;
                        reply_header.sequence = tx_sequence;
                        tx_sequence += 1;
                        let reply = seal(key, &reply_header, &payload, Direction::RelayToClient).unwrap();
                        server_socket.send_to(&reply, peer).await.unwrap();
                    }
                    PacketKind::Data => {
                        let key = session_key.as_ref().unwrap();
                        let (verified, _) = open(key, &buffer[..length], Direction::ClientToRelay).unwrap();
                        data_tx.send((verified.path_id, verified.sequence)).await.unwrap();
                        received_data += 1;
                    }
                    _ => panic!("unexpected packet kind in client tunnel test"),
                }
            }
        });

        let mut client = TunnelSession::connect(
            "127.0.0.1:0".parse().unwrap(), relay_addr, session_id, &psk, 0,
            Duration::from_millis(500),
        ).await.unwrap();
        assert_eq!(client.path_ids(), vec![0]);

        let second_path = client.add_path(
            "127.0.0.1:0".parse().unwrap(), 1, Duration::from_millis(500),
        ).await.unwrap();
        assert_eq!(second_path.received, 1);
        assert_eq!(client.path_ids(), vec![0, 1]);
        assert_ne!(client.local_addr(0), client.local_addr(1));

        let sent = client.send_game_packet(
            7, "192.0.2.10".parse().unwrap(), 50000,
            "198.51.100.20".parse().unwrap(), 27015,
            b"game-packet", &[0, 1],
        ).await.unwrap();
        assert_eq!(sent, 2);

        let first = data_rx.recv().await.unwrap();
        let second = data_rx.recv().await.unwrap();
        assert_eq!(first.1, second.1);
        assert_ne!(first.0, second.0);
        server_task.await.unwrap();
    }
}
