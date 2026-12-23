use crate::measurement::{ProbeStats, ProbeWindow};
use crate::selector::PathSnapshot;
use crate::receive::{InboundPacketDecoder, ReceiveError, ReceivedGamePacket};
use nolag_crypto::crypto::{seal, CryptoError, Direction};
use nolag_crypto::handshake::{create_client_hello, verify_server_hello, HandshakeError, HELLO_REPLY_LEN};
use nolag_proto::{PacketKind, PathKind, RouteSample, TunnelHeader, WireError, HEADER_LEN, PROTOCOL_VERSION};
use rand::rngs::OsRng;
use rand::RngCore;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use std::sync::atomic::{AtomicU32, Ordering};
use thiserror::Error;
use tokio::net::UdpSocket;
use tokio::sync::mpsc::{self, Receiver, Sender};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use x25519_dalek::StaticSecret;

pub const MAX_TUNNEL_DATAGRAM: usize = 1400;
const MAX_RECEIVE_BUFFER: usize = 2048;
const REKEY_SEQUENCE_LIMIT: u32 = u32::MAX - 1024;
const INCOMING_CHANNEL_CAPACITY: usize = 1024;

#[derive(Debug, Error)]
pub enum TunnelClientError {
    #[error("socket I/O failed: {0}")] Io(#[from] io::Error),
    #[error("protocol header is invalid: {0}")] Header(#[from] WireError),
    #[error("session handshake failed: {0}")] Handshake(#[from] HandshakeError),
    #[error("tunnel frame authentication failed: {0}")] Crypto(#[from] CryptoError),
    #[error("timed out waiting for the relay handshake reply")] HandshakeTimeout,
    #[error("relay handshake reply did not match the requested session or path")] InvalidHandshakeReply,
    #[error("relay did not answer an authenticated probe on the new path")] ProbeTimeout,
    #[error("path ID is already used by this session")] DuplicatePathId,
    #[error("path ID is not active")] UnknownPath,
    #[error("session sequence is near wrap; establish a fresh session before continuing")] RekeyRequired,
    #[error("probe sequence was already pending in the measurement window")] ProbeSequenceCollision,
    #[error("game datagram exceeds the no-fragment tunnel payload limit")] PayloadTooLarge,
    #[error("game flow source and destination ports must be non-zero")] InvalidFlowTuple,
    #[error("path list is empty or contains duplicate path IDs")] InvalidPathList,
    #[error("timed out waiting for a game UDP packet")] ReceiveTimeout,
    #[error("all relay path receivers have stopped")] ReceiverClosed,
}

struct RelayPath {
    socket: std::sync::Arc<UdpSocket>,
    local_addr: SocketAddr,
    relay_addr: SocketAddr,
    measurements: ProbeWindow,
    reader_task: JoinHandle<()>,
}

struct IncomingDatagram {
    path_id: u8,
    bytes: Vec<u8>,
}

/// One authenticated relay session reached through multiple source-bound UDP paths.
/// The caller supplies original game UDP datagrams and receives authenticated replies here.
/// A Windows packet-capture/service layer still needs to connect this API to real game sockets.
pub struct TunnelSession {
    session_id: u64,
    session_key: [u8; 32],
    next_sequence: AtomicU32,
    inbound_decoder: Mutex<InboundPacketDecoder>,
    paths: HashMap<u8, RelayPath>,
    used_path_ids: HashSet<u8>,
    incoming_tx: Sender<IncomingDatagram>,
    incoming_rx: Mutex<Receiver<IncomingDatagram>>,
    pending_datagrams: Mutex<VecDeque<IncomingDatagram>>,
}

impl TunnelSession {
    pub async fn connect(
        local_bind: SocketAddr, relay_addr: SocketAddr, session_id: u64, psk: &[u8; 32],
        path_id: u8, request_timeout: Duration,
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
                let reply = match TunnelHeader::decode(&buffer[..HEADER_LEN]) {
                    Ok(value) => value, Err(_) => continue,
                };
                if reply.kind != PacketKind::HandshakeReply
                    || reply.session_id != session_id || reply.path_id != path_id { continue; }
                return Ok::<[u8; 32], TunnelClientError>(verify_server_hello(
                    session_id, psk, &client_secret, &client_nonce, &buffer[HEADER_LEN..length]
                )?);
            }
        }).await.map_err(|_| TunnelClientError::HandshakeTimeout)??;

        let local_addr = socket.local_addr()?;
        let socket = std::sync::Arc::new(socket);
        let (incoming_tx, incoming_rx) = mpsc::channel(INCOMING_CHANNEL_CAPACITY);
        let mut session = Self {
            session_id,
            session_key,
            next_sequence: AtomicU32::new(1),
            inbound_decoder: Mutex::new(InboundPacketDecoder::new(session_id, session_key)),
            paths: HashMap::new(),
            used_path_ids: HashSet::from([path_id]),
            incoming_tx,
            incoming_rx: Mutex::new(incoming_rx),
            pending_datagrams: Mutex::new(VecDeque::new()),
        };
        let reader_task = session.spawn_path_reader(path_id, socket.clone());
        session.paths.insert(path_id, RelayPath {
            socket, local_addr, relay_addr, measurements: ProbeWindow::default(), reader_task,
        });
        let stats = session.probe_path(path_id, request_timeout).await?;
        if stats.received == 0 { return Err(TunnelClientError::ProbeTimeout); }
        Ok(session)
    }

    /// Bind a second local address and attach it to the existing session using a fresh path ID.
    pub async fn add_path(
        &mut self, local_bind: SocketAddr, path_id: u8, request_timeout: Duration,
    ) -> Result<ProbeStats, TunnelClientError> {
        if !self.used_path_ids.insert(path_id) { return Err(TunnelClientError::DuplicatePathId); }
        let relay_addr = self.paths.values().next().map(|path| path.relay_addr)
            .ok_or(TunnelClientError::UnknownPath)?;
        let socket = UdpSocket::bind(local_bind).await?;
        socket.connect(relay_addr).await?;
        let local_addr = socket.local_addr()?;
        let socket = std::sync::Arc::new(socket);
        let reader_task = self.spawn_path_reader(path_id, socket.clone());
        self.paths.insert(path_id, RelayPath {
            socket, local_addr, relay_addr, measurements: ProbeWindow::default(), reader_task,
        });
        match self.probe_path(path_id, request_timeout).await {
            Ok(stats) if stats.received > 0 => Ok(stats),
            Ok(_) => {
                if let Some(path) = self.paths.remove(&path_id) { path.reader_task.abort(); }
                Err(TunnelClientError::ProbeTimeout)
            }
            Err(error) => {
                if let Some(path) = self.paths.remove(&path_id) { path.reader_task.abort(); }
                Err(error)
            }
        }
    }

    pub async fn probe_path(&mut self, path_id: u8, request_timeout: Duration)
        -> Result<ProbeStats, TunnelClientError>
    {
        let sequence = self.allocate_sequence()?;
        let payload = sequence.to_be_bytes();
        let (socket, _) = {
            let path = self.paths.get_mut(&path_id).ok_or(TunnelClientError::UnknownPath)?;
            let sent_at = Instant::now();
            if !path.measurements.record_sent(sequence, sent_at) {
                return Err(TunnelClientError::ProbeSequenceCollision);
            }
            (path.socket.clone(), sent_at)
        };
        let mut header = TunnelHeader::default();
        header.kind = PacketKind::Probe;
        header.session_id = self.session_id;
        header.path_id = path_id;
        header.sequence = sequence;
        header.sent_at_micros = monotonic_micros();
        let frame = seal(&self.session_key, &header, &payload, Direction::ClientToRelay)?;
        socket.send(&frame).await?;

        let mut deferred = VecDeque::new();
        let expected_session = self.session_id;
        let expected_body = payload.to_vec();
        let mut inbound_decoder = self.inbound_decoder.lock().await;
        let mut incoming_rx = self.incoming_rx.lock().await;
        let response = timeout(request_timeout, async {
            loop {
                let event = incoming_rx.recv().await.ok_or(TunnelClientError::ReceiverClosed)?;
                if event.path_id != path_id || event.bytes.len() < HEADER_LEN + 16
                    || event.bytes.len() > MAX_TUNNEL_DATAGRAM {
                    deferred.push_back(event);
                    continue;
                }
                let outer = match TunnelHeader::decode(&event.bytes[..HEADER_LEN]) {
                    Ok(value) => value,
                    Err(_) => continue,
                };
                if outer.kind != PacketKind::ProbeReply || outer.session_id != expected_session
                    || outer.path_id != path_id {
                    deferred.push_back(event);
                    continue;
                }
                let Ok(Some(verified)) = inbound_decoder.decode_authenticated(path_id, &event.bytes) else {
                    continue;
                };
                if verified.header.kind != PacketKind::ProbeReply
                    || verified.payload != expected_body {
                    continue;
                }
                return Ok::<Instant, TunnelClientError>(Instant::now());
            }
        }).await;
        drop(incoming_rx);
        drop(inbound_decoder);
        self.pending_datagrams.lock().await.extend(deferred);
        match response {
            Ok(Ok(reply_at)) => {
                if let Some(path) = self.paths.get_mut(&path_id) {
                    let _ = path.measurements.record_reply(sequence, reply_at);
                }
            }
            Ok(Err(error)) => return Err(error),
            Err(_) => {}
        }
        let path = self.paths.get_mut(&path_id).ok_or(TunnelClientError::UnknownPath)?;
        Ok(path.measurements.snapshot(Instant::now(), request_timeout))
    }

    /// Receive one authenticated game response. Duplicate copies arriving on different
    /// paths are discarded by the shared relay-to-client replay window.
    pub async fn recv_game_packet(
        &self,
        receive_timeout: Duration,
    ) -> Result<ReceivedGamePacket, TunnelClientError> {
        let receive = async {
            loop {
                let queued = self.pending_datagrams.lock().await.pop_front();
                let event = if let Some(queued) = queued {
                    queued
                } else {
                    self.incoming_rx.lock().await.recv().await.ok_or(TunnelClientError::ReceiverClosed)?
                };
                if event.bytes.len() < HEADER_LEN + 16 || event.bytes.len() > MAX_TUNNEL_DATAGRAM {
                    continue;
                }
                if !self.paths.contains_key(&event.path_id) {
                    continue;
                }
                match self.inbound_decoder.lock().await.decode(event.path_id, &event.bytes) {
                    Ok(Some(packet)) => return Ok::<ReceivedGamePacket, TunnelClientError>(packet),
                    Ok(None) | Err(ReceiveError::ShortFrame | ReceiveError::OversizeFrame
                        | ReceiveError::WrongSession | ReceiveError::WrongPath
                        | ReceiveError::WrongPacketKind | ReceiveError::InvalidTuple
                        | ReceiveError::Header(_) | ReceiveError::Crypto(_)) => continue,
                }
            }
        };
        timeout(receive_timeout, receive).await.map_err(|_| TunnelClientError::ReceiveTimeout)?
    }

    fn spawn_path_reader(
        &self,
        path_id: u8,
        socket: std::sync::Arc<UdpSocket>,
    ) -> JoinHandle<()> {
        let sender = self.incoming_tx.clone();
        tokio::spawn(async move {
            let mut buffer = [0_u8; MAX_RECEIVE_BUFFER];
            loop {
                let length = match socket.recv(&mut buffer).await {
                    Ok(length) => length,
                    Err(_) => break,
                };
                if length > MAX_TUNNEL_DATAGRAM { continue; }
                if sender.send(IncomingDatagram {
                    path_id,
                    bytes: buffer[..length].to_vec(),
                }).await.is_err() {
                    break;
                }
            }
        })
    }

    pub async fn probe_all_paths(&mut self, request_timeout: Duration)
        -> Result<HashMap<u8, ProbeStats>, TunnelClientError>
    {
        let mut result = HashMap::new();
        for path_id in self.path_ids() {
            result.insert(path_id, self.probe_path(path_id, request_timeout).await?);
        }
        Ok(result)
    }

    /// Duplicate one original UDP game packet across selected paths. Copies share a sequence,
    /// but have a distinct path ID (and therefore a distinct AEAD nonce).
    pub async fn send_game_packet(
        &self, flow_id: u32, source_ip: IpAddr, source_port: u16,
        destination_ip: IpAddr, destination_port: u16, payload: &[u8], path_ids: &[u8],
    ) -> Result<usize, TunnelClientError> {
        if source_port == 0 || destination_port == 0 { return Err(TunnelClientError::InvalidFlowTuple); }
        if payload.len() > MAX_TUNNEL_DATAGRAM - HEADER_LEN - 16 { return Err(TunnelClientError::PayloadTooLarge); }
        if path_ids.is_empty() || path_ids.iter().copied().collect::<HashSet<_>>().len() != path_ids.len() {
            return Err(TunnelClientError::InvalidPathList);
        }
        if path_ids.iter().any(|id| !self.paths.contains_key(id)) { return Err(TunnelClientError::UnknownPath); }

        let sequence = self.allocate_sequence()?;
        let mut sent = 0;
        let mut first_send_error: Option<io::Error> = None;
        for path_id in path_ids {
            let header = TunnelHeader {
                version: PROTOCOL_VERSION, kind: PacketKind::Data, session_id: self.session_id,
                path_id: *path_id, flags: 0, sequence, flow_id, sent_at_micros: monotonic_micros(),
                source_ip, destination_ip, source_port, destination_port,
            };
            let frame = seal(&self.session_key, &header, payload, Direction::ClientToRelay)?;
            let path = self.paths.get(path_id).ok_or(TunnelClientError::UnknownPath)?;
            // Bound each copy individually so a stalled second path cannot
            // erase an earlier success and cause duplicate direct reinjection.
            match tokio::time::timeout(Duration::from_millis(200), path.socket.send(&frame))
                .await.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into())) {
                Ok(_) => sent += 1,
                Err(error) => {
                    // Best-effort multipath send: a partial success must be reported as
                    // success so the packet-capture layer does not also reinject a direct
                    // copy and create an unintended duplicate on the original route.
                    first_send_error.get_or_insert(error);
                }
            }
        }
        if sent == 0 {
            return Err(TunnelClientError::Io(first_send_error.unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::NotConnected, "no relay path accepted the game datagram")
            })));
        }
        Ok(sent)
    }

    pub fn path_ids(&self) -> Vec<u8> {
        let mut ids: Vec<u8> = self.paths.keys().copied().collect();
        ids.sort_unstable(); ids
    }

    pub fn local_addr(&self, path_id: u8) -> Option<SocketAddr> {
        self.paths.get(&path_id).map(|path| path.local_addr)
    }

    /// Finish the initial authenticated sample before starting the game receiver.
    /// Includes the first successful path probe. Never run on a forwarding session.
    pub async fn startup_sample(&mut self, path_id: u8) -> Result<ProbeStats, TunnelClientError> {
        let mut stats = ProbeStats::default();
        for _ in 0..4 {
            tokio::time::sleep(Duration::from_millis(25)).await;
            stats = self.probe_path(path_id, Duration::from_millis(500)).await?;
        }
        Ok(stats)
    }

    pub fn path_snapshot(
        &mut self, path_id: u8, now: Instant, timeout: Duration, stability_penalty: f64,
    ) -> Result<PathSnapshot, TunnelClientError> {
        let path = self.paths.get_mut(&path_id).ok_or(TunnelClientError::UnknownPath)?;
        let stats = path.measurements.snapshot(now, timeout);
        Ok(PathSnapshot {
            id: path_id.to_string(), kind: PathKind::Relay,
            metrics: RouteSample::new(stats.rtt_ewma_ms, stats.jitter_p95_ms, stats.loss_percent, stability_penalty),
            available: stats.received > 0,
        })
    }

    fn allocate_sequence(&self) -> Result<u32, TunnelClientError> {
        self.next_sequence
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                (current < REKEY_SEQUENCE_LIMIT).then_some(current + 1)
            })
            .map_err(|_| TunnelClientError::RekeyRequired)
    }
}

fn monotonic_micros() -> u64 {
    use std::sync::OnceLock;
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_micros().min(u64::MAX as u128) as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use nolag_crypto::crypto::open;
    use nolag_crypto::handshake::HandshakeServer;
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn authenticates_two_paths_and_duplicates_one_game_packet() {
        let server_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = server_socket.local_addr().unwrap();
        let session_id = 0x1020_3040_5060_7080;
        let psk = [0x42; 32];
        let handshake = HandshakeServer::new(HashMap::from([(session_id, psk)]));
        let (data_tx, mut data_rx) = mpsc::channel::<(u8, u32)>(4);
        let server_task = tokio::spawn(async move {
            let mut session_key: Option<[u8; 32]> = None;
            let mut tx_sequence = 1_u32;
            let mut client_paths: HashMap<u8, SocketAddr> = HashMap::new();
            let mut buffer = [0_u8; 2048];
            let mut received_data = 0;
            let mut last_game_header: Option<TunnelHeader> = None;
            while received_data < 2 {
                let (length, peer) = server_socket.recv_from(&mut buffer).await.unwrap();
                let header = TunnelHeader::decode(&buffer[..HEADER_LEN]).unwrap();
                match header.kind {
                    PacketKind::HandshakeInit => {
                        let accepted = handshake.accept(header.session_id, &buffer[HEADER_LEN..length]).unwrap();
                        session_key = Some(accepted.session_key);
                        client_paths.insert(header.path_id, peer);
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
                        client_paths.insert(verified.path_id, peer);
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
                        last_game_header = Some(verified.clone());
                        data_tx.send((verified.path_id, verified.sequence)).await.unwrap();
                        received_data += 1;
                    }
                    _ => panic!("unexpected packet type"),
                }
            }

            // Simulate one game response duplicated to both registered client paths.
            let game = last_game_header.expect("at least one game packet");
            for path_id in [0_u8, 1_u8] {
                let reply_header = TunnelHeader {
                    version: PROTOCOL_VERSION,
                    kind: PacketKind::Data,
                    session_id,
                    path_id,
                    flags: 0,
                    sequence: tx_sequence,
                    flow_id: game.flow_id,
                    sent_at_micros: 10,
                    source_ip: game.destination_ip,
                    destination_ip: game.source_ip,
                    source_port: game.destination_port,
                    destination_port: game.source_port,
                };
                let reply = seal(
                    session_key.as_ref().unwrap(),
                    &reply_header,
                    b"server-reply",
                    Direction::RelayToClient,
                ).unwrap();
                server_socket.send_to(&reply, client_paths.get(&path_id).unwrap()).await.unwrap();
            }
        });

        let mut client = TunnelSession::connect(
            "127.0.0.1:0".parse().unwrap(), relay_addr, session_id, &psk, 0,
            Duration::from_millis(500),
        ).await.unwrap();
        let second = client.add_path(
            "127.0.0.1:0".parse().unwrap(), 1, Duration::from_millis(500),
        ).await.unwrap();
        assert_eq!(second.received, 1);
        let sample = client.startup_sample(0).await.unwrap();
        assert_eq!((sample.sent, sample.received, sample.lost), (5, 5, 0));
        assert_eq!(client.path_ids(), vec![0, 1]);
        assert_ne!(client.local_addr(0), client.local_addr(1));

        let client = std::sync::Arc::new(client);
        let receiver = client.clone();
        let receive_task = tokio::spawn(async move {
            receiver.recv_game_packet(Duration::from_millis(500)).await
        });

        let sent = client.send_game_packet(
            7, "192.0.2.10".parse().unwrap(), 50000,
            "198.51.100.20".parse().unwrap(), 27015, b"game-packet", &[0, 1],
        ).await.unwrap();
        assert_eq!(sent, 2);
        let first = data_rx.recv().await.unwrap();
        let second = data_rx.recv().await.unwrap();
        assert_eq!(first.1, second.1);
        assert_ne!(first.0, second.0);

        let received = receive_task.await.unwrap().unwrap();
        assert_eq!(received.payload, b"server-reply");
        assert_eq!(received.flow_id, 7);
        // The relay's duplicate copy has the same logical sequence, so it must be discarded.
        assert!(matches!(
            client.recv_game_packet(Duration::from_millis(50)).await,
            Err(TunnelClientError::ReceiveTimeout)
        ));
        server_task.await.unwrap();
    }
}

impl Drop for TunnelSession {
    fn drop(&mut self) {
        for path in self.paths.values() {
            path.reader_task.abort();
        }
    }
}
