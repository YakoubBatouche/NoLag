use nolag_crypto::crypto::{open, seal, CryptoError, Direction};
use nolag_crypto::handshake::{HandshakeServer, HELLO_INIT_LEN};
use crate::policy::RelayPolicy;
use axum::{extract::State, http::StatusCode, routing::get, Router};
use nolag_proto::{PacketKind, ReplayWindow, TunnelHeader, HEADER_LEN, PROTOCOL_VERSION};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Mutex as AsyncMutex, RwLock, Semaphore};
use tokio::time::sleep;
use tracing::{debug, info, warn};

pub const MAX_TUNNEL_DATAGRAM: usize = 1400;
const RECEIVE_BUFFER_SIZE: usize = 2048;
const CLEANUP_INTERVAL: Duration = Duration::from_secs(30);
const KEEPALIVE_CHECK_INTERVAL: Duration = Duration::from_secs(5);
const MAX_PARALLEL_HANDLERS: usize = 2048;
const MAX_PATHS_PER_SESSION: usize = 3;
const TX_SEQUENCE_REKEY_LIMIT: u32 = u32::MAX - 1024;

#[derive(Debug, Clone)]
pub struct RelayConfig {
    pub health_bind: SocketAddr,
    pub max_flows_per_session: usize,
    pub flow_idle_timeout: Duration,
    pub session_idle_timeout: Duration,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            health_bind: "127.0.0.1:8088".parse().expect("valid default health address"),
            max_flows_per_session: 4096,
            flow_idle_timeout: Duration::from_secs(120),
            session_idle_timeout: Duration::from_secs(600),
        }
    }
}

#[derive(Default)]
pub struct RelayMetrics {
    pub received_datagrams: AtomicU64,
    pub forwarded_game_packets: AtomicU64,
    pub sent_game_replies: AtomicU64,
    pub accepted_handshakes: AtomicU64,
    pub dropped_malformed: AtomicU64,
    pub dropped_unauthenticated: AtomicU64,
    pub dropped_policy: AtomicU64,
    pub dropped_replay: AtomicU64,
    pub dropped_flow_limit: AtomicU64,
    pub dropped_overload: AtomicU64,
    pub dropped_rekey: AtomicU64,
    pub active_sessions: AtomicUsize,
    pub active_flows: AtomicUsize,
}

impl RelayMetrics {
    pub fn prometheus_text(&self) -> String {
        format!(
            concat!(
                "# TYPE nolag_relay_received_datagrams counter\n",
                "nolag_relay_received_datagrams {}\n",
                "# TYPE nolag_relay_forwarded_game_packets counter\n",
                "nolag_relay_forwarded_game_packets {}\n",
                "# TYPE nolag_relay_sent_game_replies counter\n",
                "nolag_relay_sent_game_replies {}\n",
                "# TYPE nolag_relay_accepted_handshakes counter\n",
                "nolag_relay_accepted_handshakes {}\n",
                "# TYPE nolag_relay_dropped_malformed counter\n",
                "nolag_relay_dropped_malformed {}\n",
                "# TYPE nolag_relay_dropped_unauthenticated counter\n",
                "nolag_relay_dropped_unauthenticated {}\n",
                "# TYPE nolag_relay_dropped_policy counter\n",
                "nolag_relay_dropped_policy {}\n",
                "# TYPE nolag_relay_dropped_replay counter\n",
                "nolag_relay_dropped_replay {}\n",
                "# TYPE nolag_relay_dropped_flow_limit counter\n",
                "nolag_relay_dropped_flow_limit {}\n",
                "# TYPE nolag_relay_dropped_overload counter\n",
                "nolag_relay_dropped_overload {}\n",
                "# TYPE nolag_relay_dropped_rekey counter\n",
                "nolag_relay_dropped_rekey {}\n",
                "# TYPE nolag_relay_active_sessions gauge\n",
                "nolag_relay_active_sessions {}\n",
                "# TYPE nolag_relay_active_flows gauge\n",
                "nolag_relay_active_flows {}\n"
            ),
            self.received_datagrams.load(Ordering::Relaxed),
            self.forwarded_game_packets.load(Ordering::Relaxed),
            self.sent_game_replies.load(Ordering::Relaxed),
            self.accepted_handshakes.load(Ordering::Relaxed),
            self.dropped_malformed.load(Ordering::Relaxed),
            self.dropped_unauthenticated.load(Ordering::Relaxed),
            self.dropped_policy.load(Ordering::Relaxed),
            self.dropped_replay.load(Ordering::Relaxed),
            self.dropped_flow_limit.load(Ordering::Relaxed),
            self.dropped_overload.load(Ordering::Relaxed),
            self.dropped_rekey.load(Ordering::Relaxed),
            self.active_sessions.load(Ordering::Relaxed),
            self.active_flows.load(Ordering::Relaxed),
        )
    }
}

struct SessionState {
    session_id: u64,
    key: [u8; 32],
    replay: AsyncMutex<ReplayWindow>,
    paths: RwLock<HashMap<u8, SocketAddr>>,
    flows: AsyncMutex<HashMap<u32, Arc<FlowState>>>,
    next_tx_sequence: AtomicU32,
    last_seen: Mutex<Instant>,
}

impl SessionState {
    fn new(session_id: u64, key: [u8; 32]) -> Self {
        Self {
            session_id,
            key,
            replay: AsyncMutex::new(ReplayWindow::default()),
            paths: RwLock::new(HashMap::new()),
            flows: AsyncMutex::new(HashMap::new()),
            next_tx_sequence: AtomicU32::new(1),
            last_seen: Mutex::new(Instant::now()),
        }
    }

    fn allocate_tx_sequence(&self) -> Option<u32> {
        self.next_tx_sequence
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                (current < TX_SEQUENCE_REKEY_LIMIT).then_some(current + 1)
            })
            .ok()
    }

    fn touch(&self) {
        if let Ok(mut last_seen) = self.last_seen.lock() {
            *last_seen = Instant::now();
        }
    }
}

struct FlowState {
    flow_id: u32,
    remote: SocketAddr,
    original_source_ip: IpAddr,
    original_source_port: u16,
    socket: Arc<UdpSocket>,
    last_seen: Mutex<Instant>,
}

impl FlowState {
    fn touch(&self) {
        if let Ok(mut last_seen) = self.last_seen.lock() {
            *last_seen = Instant::now();
        }
    }

    fn is_idle(&self, idle_timeout: Duration) -> bool {
        self.last_seen
            .lock()
            .map(|last_seen| last_seen.elapsed() >= idle_timeout)
            .unwrap_or(true)
    }
}

#[derive(Clone)]
struct HealthState {
    metrics: Arc<RelayMetrics>,
}

pub struct RelayServer {
    socket: Arc<UdpSocket>,
    policy: Arc<RelayPolicy>,
    handshake: HandshakeServer,
    sessions: Arc<RwLock<HashMap<u64, Arc<SessionState>>>>,
    metrics: Arc<RelayMetrics>,
    config: RelayConfig,
    handler_slots: Arc<Semaphore>,
}

impl RelayServer {
    pub async fn bind(
        bind: SocketAddr,
        policy: RelayPolicy,
        session_secrets: HashMap<u64, [u8; 32]>,
        config: RelayConfig,
    ) -> std::io::Result<Arc<Self>> {
        let socket = UdpSocket::bind(bind).await?;
        let actual = socket.local_addr()?;
        info!(%actual, "NoLag relay UDP listener ready");
        Ok(Arc::new(Self {
            socket: Arc::new(socket),
            policy: Arc::new(policy),
            handshake: HandshakeServer::new(session_secrets),
            sessions: Arc::new(RwLock::new(HashMap::new())),
            metrics: Arc::new(RelayMetrics::default()),
            config,
            handler_slots: Arc::new(Semaphore::new(MAX_PARALLEL_HANDLERS)),
        }))
    }

    pub fn metrics(&self) -> Arc<RelayMetrics> {
        self.metrics.clone()
    }

    pub async fn run(self: Arc<Self>) -> anyhow::Result<()> {
        self.start_health_server().await?;
        self.start_session_cleanup();

        let mut buffer = vec![0_u8; RECEIVE_BUFFER_SIZE];
        loop {
            let (length, peer) = self.socket.recv_from(&mut buffer).await?;
            self.metrics.received_datagrams.fetch_add(1, Ordering::Relaxed);

            let Ok(permit) = self.handler_slots.clone().try_acquire_owned() else {
                self.metrics.dropped_overload.fetch_add(1, Ordering::Relaxed);
                continue;
            };

            let packet = buffer[..length].to_vec();
            let server = self.clone();
            tokio::spawn(async move {
                let _permit = permit;
                if let Err(error) = server.handle_datagram(&packet, peer).await {
                    debug!(%peer, %error, "discarded relay datagram");
                }
            });
        }
    }

    async fn start_health_server(self: &Arc<Self>) -> anyhow::Result<()> {
        let listener = TcpListener::bind(self.config.health_bind).await?;
        let address = listener.local_addr()?;
        let app = Router::new()
            .route("/healthz", get(healthz))
            .route("/metrics", get(metrics))
            .with_state(HealthState { metrics: self.metrics.clone() });
        info!(%address, "NoLag relay health and metrics endpoint ready");
        tokio::spawn(async move {
            if let Err(error) = axum::serve(listener, app).await {
                warn!(%error, "relay health server stopped");
            }
        });
        Ok(())
    }

    fn start_session_cleanup(self: &Arc<Self>) {
        let sessions = self.sessions.clone();
        let metrics = self.metrics.clone();
        let idle_timeout = self.config.session_idle_timeout;
        tokio::spawn(async move {
            loop {
                sleep(CLEANUP_INTERVAL).await;
                let mut sessions = sessions.write().await;
                sessions.retain(|_, session| {
                    session.last_seen.lock()
                        .map(|last_seen| last_seen.elapsed() < idle_timeout)
                        .unwrap_or(false)
                });
                metrics.active_sessions.store(sessions.len(), Ordering::Relaxed);
            }
        });
    }

    async fn handle_datagram(&self, packet: &[u8], peer: SocketAddr) -> anyhow::Result<()> {
        if packet.len() < HEADER_LEN || packet.len() > MAX_TUNNEL_DATAGRAM {
            self.metrics.dropped_malformed.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        let header = match TunnelHeader::decode(packet) {
            Ok(header) => header,
            Err(_) => {
                self.metrics.dropped_malformed.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }
        };

        match header.kind {
            PacketKind::HandshakeInit => self.handle_handshake(&header, packet, peer).await,
            PacketKind::Data | PacketKind::Probe | PacketKind::Keepalive => {
                self.handle_authenticated_packet(packet, peer).await
            }
            _ => {
                self.metrics.dropped_malformed.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
        }
    }

    async fn handle_handshake(
        &self,
        header: &TunnelHeader,
        packet: &[u8],
        peer: SocketAddr,
    ) -> anyhow::Result<()> {
        if packet.len() != HEADER_LEN + HELLO_INIT_LEN {
            self.metrics.dropped_malformed.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        let accepted = match self.handshake.accept(header.session_id, &packet[HEADER_LEN..]) {
            Ok(accepted) => accepted,
            Err(_) => {
                self.metrics.dropped_unauthenticated.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }
        };

        let session = Arc::new(SessionState::new(header.session_id, accepted.session_key));
        session.paths.write().await.insert(header.path_id, peer);
        session.touch();
        let mut sessions = self.sessions.write().await;
        sessions.insert(header.session_id, session);
        self.metrics.active_sessions.store(sessions.len(), Ordering::Relaxed);
        self.metrics.accepted_handshakes.fetch_add(1, Ordering::Relaxed);
        drop(sessions);

        // The reply is the same size as the authenticated init and cannot amplify it.
        let mut reply_header = TunnelHeader::default();
        reply_header.kind = PacketKind::HandshakeReply;
        reply_header.session_id = header.session_id;
        reply_header.path_id = header.path_id;
        reply_header.sequence = header.sequence;
        let mut reply = Vec::with_capacity(HEADER_LEN + accepted.reply_payload.len());
        reply.extend_from_slice(&reply_header.encode());
        reply.extend_from_slice(&accepted.reply_payload);
        self.socket.send_to(&reply, peer).await?;
        Ok(())
    }

    async fn handle_authenticated_packet(
        &self,
        packet: &[u8],
        peer: SocketAddr,
    ) -> anyhow::Result<()> {
        let header = match TunnelHeader::decode(packet) {
            Ok(header) => header,
            Err(_) => {
                self.metrics.dropped_malformed.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }
        };
        let session = match self.sessions.read().await.get(&header.session_id).cloned() {
            Some(session) => session,
            None => {
                self.metrics.dropped_unauthenticated.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }
        };
        let (authenticated_header, payload) =
            match open(&session.key, packet, Direction::ClientToRelay) {
                Ok(frame) => frame,
                Err(CryptoError::Header(_) | CryptoError::ShortCiphertext | CryptoError::Authentication) => {
                    self.metrics.dropped_unauthenticated.fetch_add(1, Ordering::Relaxed);
                    return Ok(());
                }
            };

        // Check replay before learning a new endpoint. Existing path IDs cannot silently
        // migrate to another UDP peer; an added interface must use a fresh authenticated ID.
        let accepted = session.replay.lock().await.accept(authenticated_header.sequence);
        if !accepted {
            self.metrics.dropped_replay.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        {
            let mut paths = session.paths.write().await;
            if paths.get(&authenticated_header.path_id).is_some_and(|existing| *existing != peer) {
                self.metrics.dropped_policy.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }
            if !paths.contains_key(&authenticated_header.path_id) && paths.len() >= MAX_PATHS_PER_SESSION {
                self.metrics.dropped_policy.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }
            paths.insert(authenticated_header.path_id, peer);
        }
        session.touch();

        match authenticated_header.kind {
            PacketKind::Probe => {
                let mut reply_header = authenticated_header;
                reply_header.kind = PacketKind::ProbeReply;
                // Server-to-client sequence space is independent from client probes and
                // shared with game replies so a ChaCha20-Poly1305 nonce is never reused.
                let Some(reply_sequence) = session.allocate_tx_sequence() else {
                    self.metrics.dropped_rekey.fetch_add(1, Ordering::Relaxed);
                    return Ok(());
                };
                reply_header.sequence = reply_sequence;
                let reply = seal(&session.key, &reply_header, &payload, Direction::RelayToClient)?;
                self.socket.send_to(&reply, peer).await?;
                Ok(())
            }
            PacketKind::Keepalive => Ok(()),
            PacketKind::Data => {
                if !self.policy.authorize_udp(
                    authenticated_header.destination_ip,
                    authenticated_header.destination_port,
                ) {
                    self.metrics.dropped_policy.fetch_add(1, Ordering::Relaxed);
                    return Ok(());
                }
                self.forward_game_packet(session, authenticated_header, payload).await
            }
            _ => {
                self.metrics.dropped_malformed.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
        }
    }

    async fn forward_game_packet(
        &self,
        session: Arc<SessionState>,
        header: TunnelHeader,
        payload: Vec<u8>,
    ) -> anyhow::Result<()> {
        if header.source_port == 0 || header.destination_port == 0 {
            self.metrics.dropped_malformed.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        let remote = SocketAddr::new(header.destination_ip, header.destination_port);
        let flow = {
            let mut flows = session.flows.lock().await;
            if let Some(existing) = flows.get(&header.flow_id) {
                if existing.remote != remote
                    || existing.original_source_ip != header.source_ip
                    || existing.original_source_port != header.source_port
                {
                    self.metrics.dropped_policy.fetch_add(1, Ordering::Relaxed);
                    return Ok(());
                }
                existing.clone()
            } else {
                if flows.len() >= self.config.max_flows_per_session {
                    self.metrics.dropped_flow_limit.fetch_add(1, Ordering::Relaxed);
                    return Ok(());
                }
                let bind_address = match remote {
                    SocketAddr::V4(_) => "0.0.0.0:0",
                    SocketAddr::V6(_) => "[::]:0",
                };
                let upstream = Arc::new(UdpSocket::bind(bind_address).await?);
                upstream.connect(remote).await?;
                let new_flow = Arc::new(FlowState {
                    flow_id: header.flow_id,
                    remote,
                    original_source_ip: header.source_ip,
                    original_source_port: header.source_port,
                    socket: upstream,
                    last_seen: Mutex::new(Instant::now()),
                });
                flows.insert(header.flow_id, new_flow.clone());
                self.metrics.active_flows.fetch_add(1, Ordering::Relaxed);

                let client_socket = self.socket.clone();
                let session_copy = session.clone();
                let metrics = self.metrics.clone();
                let idle_timeout = self.config.flow_idle_timeout;
                tokio::spawn(async move {
                    pump_game_replies(client_socket, session_copy, new_flow, metrics, idle_timeout).await;
                });
                flows.get(&header.flow_id).expect("flow inserted").clone()
            }
        };

        flow.touch();
        let _ = flow.socket.send(&payload).await?;
        self.metrics.forwarded_game_packets.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

async fn pump_game_replies(
    client_socket: Arc<UdpSocket>,
    session: Arc<SessionState>,
    flow: Arc<FlowState>,
    metrics: Arc<RelayMetrics>,
    idle_timeout: Duration,
) {
    // Read the full UDP datagram; reject oversize packets rather than forwarding a truncated payload.
    let mut buffer = vec![0_u8; 65_535];
    loop {
        tokio::select! {
            result = flow.socket.recv(&mut buffer) => {
                let length = match result {
                    Ok(length) => length,
                    Err(error) => {
                        debug!(flow_id = flow.flow_id, %error, "upstream game socket closed");
                        break;
                    }
                };
                if length > MAX_TUNNEL_DATAGRAM - HEADER_LEN - 16 {
                    metrics.dropped_malformed.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                flow.touch();
                session.touch();
                let Some(sequence) = session.allocate_tx_sequence() else {
                    metrics.dropped_rekey.fetch_add(1, Ordering::Relaxed);
                    break;
                };
                let paths = session.paths.read().await.clone();
                for (path_id, peer) in paths {
                    let header = TunnelHeader {
                        version: PROTOCOL_VERSION,
                        kind: PacketKind::Data,
                        session_id: session.session_id,
                        path_id,
                        flags: 0,
                        sequence,
                        flow_id: flow.flow_id,
                        sent_at_micros: monotonic_micros(),
                        source_ip: flow.remote.ip(),
                        destination_ip: flow.original_source_ip,
                        source_port: flow.remote.port(),
                        destination_port: flow.original_source_port,
                    };
                    match seal(&session.key, &header, &buffer[..length], Direction::RelayToClient) {
                        Ok(frame) => match client_socket.send_to(&frame, peer).await {
                            Ok(_) => { metrics.sent_game_replies.fetch_add(1, Ordering::Relaxed); }
                            Err(error) => debug!(%peer, %error, "failed to return game packet"),
                        },
                        Err(error) => debug!(%error, "failed to encrypt upstream game reply"),
                    }
                }
            }
            _ = sleep(KEEPALIVE_CHECK_INTERVAL) => {
                if flow.is_idle(idle_timeout) { break; }
            }
        }
    }

    let mut flows = session.flows.lock().await;
    if flows.get(&flow.flow_id).is_some_and(|current| Arc::ptr_eq(current, &flow)) {
        flows.remove(&flow.flow_id);
        metrics.active_flows.fetch_sub(1, Ordering::Relaxed);
    }
}

fn monotonic_micros() -> u64 {
    use std::sync::OnceLock;
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_micros().min(u64::MAX as u128) as u64
}

async fn healthz() -> StatusCode { StatusCode::OK }

async fn metrics(State(state): State<HealthState>) -> String {
    state.metrics.prometheus_text()
}
