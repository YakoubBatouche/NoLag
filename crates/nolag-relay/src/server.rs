use nolag_crypto::crypto::{open, seal, CryptoError, Direction};
use nolag_crypto::handshake::{HandshakeServer, HELLO_INIT_LEN};
use crate::policy::RelayPolicy;
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{header, HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use nolag_proto::{PacketKind, ReplayWindow, TunnelHeader, HEADER_LEN, PROTOCOL_VERSION};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};
use serde::{Deserialize, Serialize};
use nolag_crypto::provision::{
    SessionProvisionClaims, SignedSessionProvision, SESSION_PROVISION_VERSION_V2,
};
use ed25519_dalek::SigningKey;
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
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

#[derive(Clone)]
pub struct RelayAdminConfig {
    pub bind: SocketAddr,
    pub bearer_token: Zeroizing<String>,
    pub coordinator_public_key: [u8; 32],
}

impl std::fmt::Debug for RelayAdminConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RelayAdminConfig")
            .field("bind", &self.bind)
            .field("bearer_token", &"[REDACTED]")
            .field("coordinator_public_key", &"[PINNED KEY]")
            .finish()
    }
}

impl RelayAdminConfig {
    pub fn new(bind: SocketAddr, bearer_token: Zeroizing<String>, coordinator_public_key: [u8; 32]) -> Self {
        Self {
            bind,
            bearer_token,
            coordinator_public_key,
        }
    }
}

/// A bootstrap pairing code is valid for at most one day.
pub const MAX_COORDINATOR_PAIRING_WINDOW_SECS: u64 = 24 * 60 * 60;

/// Single-device self-hosted coordinator. Its HTTP listener must stay on loopback
/// and be exposed only through an independently configured HTTPS reverse proxy.
#[derive(Clone)]
pub struct RelayCoordinatorConfig {
    pub bind: SocketAddr,
    pub relay_address: SocketAddr,
    pub region_id: String,
    pub pairing_code: Zeroizing<String>,
    pub pairing_expires_unix: u64,
    pub signing_key: Arc<SigningKey>,
    pub state_file: PathBuf,
}

impl std::fmt::Debug for RelayCoordinatorConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("RelayCoordinatorConfig")
            .field("bind", &self.bind)
            .field("relay_address", &self.relay_address)
            .field("region_id", &self.region_id)
            .field("pairing_code", &"[REDACTED]")
            .field("pairing_expires_unix", &self.pairing_expires_unix)
            .field("signing_key", &"[REDACTED]")
            .field("state_file", &self.state_file)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct RelayConfig {
    pub health_bind: SocketAddr,
    pub max_flows_per_session: usize,
    pub flow_idle_timeout: Duration,
    pub session_idle_timeout: Duration,
    pub admin: Option<RelayAdminConfig>,
    pub coordinator: Option<RelayCoordinatorConfig>,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            health_bind: "127.0.0.1:8088".parse().expect("valid default health address"),
            max_flows_per_session: 4096,
            flow_idle_timeout: Duration::from_secs(120),
            session_idle_timeout: Duration::from_secs(600),
            admin: None,
            coordinator: None,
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
    allowed_udp_destinations: Vec<SocketAddr>,
    replay: AsyncMutex<ReplayWindow>,
    paths: RwLock<HashMap<u8, SocketAddr>>,
    flows: AsyncMutex<HashMap<u32, Arc<FlowState>>>,
    next_tx_sequence: AtomicU32,
    last_seen: Mutex<Instant>,
}

impl Drop for SessionState {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl SessionState {
    fn new(session_id: u64, key: [u8; 32], allowed_udp_destinations: Vec<SocketAddr>) -> Self {
        Self {
            session_id,
            key,
            allowed_udp_destinations,
            replay: AsyncMutex::new(ReplayWindow::default()),
            paths: RwLock::new(HashMap::new()),
            flows: AsyncMutex::new(HashMap::new()),
            next_tx_sequence: AtomicU32::new(1),
            last_seen: Mutex::new(Instant::now()),
        }
    }

    fn allocate_tx_sequence(&self) -> Option<u32> {
        loop {
            let current = self.next_tx_sequence.load(Ordering::Relaxed);
            if current >= TX_SEQUENCE_REKEY_LIMIT {
                return None;
            }
            if self.next_tx_sequence
                .compare_exchange_weak(
                    current,
                    current + 1,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_ok()
            {
                return Some(current);
            }
        }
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
struct AdminState {
    handshake: Arc<HandshakeServer>,
    sessions: Arc<RwLock<HashMap<u64, Arc<SessionState>>>>,
    session_destinations: Arc<RwLock<HashMap<u64, Vec<SocketAddr>>>>,
    metrics: Arc<RelayMetrics>,
    bearer_token: Arc<Zeroizing<String>>,
    coordinator_public_key: [u8; 32],
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RevokeSessionRequest {
    session_id: u64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct AdminMutationResponse {
    session_id: u64,
    updated: bool,
}

fn admin_authorized(headers: &HeaderMap, expected_token: &str) -> bool {
    let Some(supplied) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
    else {
        return false;
    };
    supplied.len() == expected_token.len()
        && bool::from(supplied.as_bytes().ct_eq(expected_token.as_bytes()))
}

async fn admin_provision_session(
    State(state): State<AdminState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<AdminMutationResponse>, StatusCode> {
    if !admin_authorized(&headers, state.bearer_token.as_str()) {
        return Err(StatusCode::UNAUTHORIZED);
    }

    let provision: SignedSessionProvision =
        serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    provision
        .verify_with_public_key_bytes(&state.coordinator_public_key, now_unix)
        .map_err(|_| StatusCode::FORBIDDEN)?;

    let expired_ids = state
        .handshake
        .remove_expired_session_ids(now_unix)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if !expired_ids.is_empty() {
        let mut sessions = state.sessions.write().await;
        for expired_id in &expired_ids {
            sessions.remove(expired_id);
        }
        state.session_destinations.write().await.retain(|id, _| !expired_ids.contains(id));
        state.metrics.active_sessions.store(sessions.len(), Ordering::Relaxed);
    }

    let session_id = provision.claims.session_id;
    let expires_at = provision.claims.expires_at_unix;
    let allowed_destinations = provision.claims.allowed_udp_destinations.clone();
    let psk = Zeroizing::new(*provision.psk());
    // Serialize grant and handshake registration. Reject collisions without disturbing
    // the destination grant belonging to an already-valid session.
    let mut grants = state.session_destinations.write().await;
    if grants.contains_key(&session_id) {
        return Err(StatusCode::CONFLICT);
    }
    state.handshake.insert_session(session_id, *psk, expires_at)
        .map_err(|_| StatusCode::CONFLICT)?;
    grants.insert(session_id, allowed_destinations);

    info!(session_id, expires_at, "accepted signed relay session provision");
    Ok(Json(AdminMutationResponse { session_id, updated: true }))
}

async fn admin_revoke_session(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Json(request): Json<RevokeSessionRequest>,
) -> Result<Json<AdminMutationResponse>, StatusCode> {
    if !admin_authorized(&headers, state.bearer_token.as_str()) {
        return Err(StatusCode::UNAUTHORIZED);
    }

    let revoked = state
        .handshake
        .revoke_session(request.session_id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if revoked {
        state.sessions.write().await.remove(&request.session_id);
        state.session_destinations.write().await.remove(&request.session_id);
        state.metrics.active_sessions.store(
            state.sessions.read().await.len(),
            Ordering::Relaxed,
        );
        info!(session_id = request.session_id, "revoked relay session provision");
    }
    Ok(Json(AdminMutationResponse {
        session_id: request.session_id,
        updated: revoked,
    }))
}

#[derive(Clone)]
struct HealthState {
    metrics: Arc<RelayMetrics>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CoordinatorDeviceState {
    token_sha256: String,
    paired_at_unix: u64,
    last_issued_unix: u64,
}

#[derive(Clone)]
struct CoordinatorState {
    admin: AdminState,
    pairing_code_sha256: [u8; 32],
    pairing_expires_unix: u64,
    signing_key: Arc<SigningKey>,
    relay_address: SocketAddr,
    region_id: String,
    state_file: Arc<PathBuf>,
    device: Arc<AsyncMutex<Option<CoordinatorDeviceState>>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CoordinatorEnrollRequest {
    pairing_code: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CoordinatorEnrollResponse {
    device_token: String,
    coordinator_public_key: String,
    paired_at_unix: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CoordinatorSessionRequest {
    game_id: String,
    region_id: String,
    destinations: Vec<SocketAddr>,
}

fn read_coordinator_device(path: &Path) -> Result<Option<CoordinatorDeviceState>, std::io::Error> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn persist_coordinator_device(path: &Path, state: &CoordinatorDeviceState) -> Result<(), std::io::Error> {
    let bytes = serde_json::to_vec(state)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let temporary = path.with_extension(format!("tmp-{}", std::process::id()));
    let _ = std::fs::remove_file(&temporary);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temporary)?;
    if let Err(error) = file.write_all(&bytes).and_then(|_| file.sync_all()) {
        let _ = std::fs::remove_file(&temporary);
        return Err(error);
    }
    std::fs::rename(&temporary, path)?;
    Ok(())
}

async fn coordinator_health() -> StatusCode {
    StatusCode::NO_CONTENT
}

async fn coordinator_enroll(
    State(state): State<CoordinatorState>,
    Json(mut request): Json<CoordinatorEnrollRequest>,
) -> Result<Json<CoordinatorEnrollResponse>, StatusCode> {
    if request.pairing_code.len() < 32 || request.pairing_code.len() > 128 {
        request.pairing_code.zeroize();
        return Err(StatusCode::UNAUTHORIZED);
    }
    let now_unix = SystemTime::now().duration_since(UNIX_EPOCH)
        .map(|value| value.as_secs()).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if now_unix >= state.pairing_expires_unix {
        request.pairing_code.zeroize();
        return Err(StatusCode::GONE);
    }
    let supplied_hash: [u8; 32] = Sha256::digest(request.pairing_code.as_bytes()).into();
    request.pairing_code.zeroize();
    if !bool::from(supplied_hash.ct_eq(&state.pairing_code_sha256)) {
        return Err(StatusCode::UNAUTHORIZED);
    }

    let mut current = state.device.lock().await;
    if current.is_some() {
        return Err(StatusCode::CONFLICT);
    }
    let mut token_bytes = [0_u8; 32];
    OsRng.fill_bytes(&mut token_bytes);
    let device_token = hex::encode(token_bytes);
    token_bytes.zeroize();
    let token_sha256 = format!("{:x}", Sha256::digest(device_token.as_bytes()));
    let paired_at_unix = SystemTime::now().duration_since(UNIX_EPOCH)
        .map(|value| value.as_secs()).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let record = CoordinatorDeviceState { token_sha256, paired_at_unix, last_issued_unix: 0 };
    persist_coordinator_device(state.state_file.as_ref(), &record)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    *current = Some(record);
    Ok(Json(CoordinatorEnrollResponse {
        device_token,
        coordinator_public_key: hex::encode(state.signing_key.verifying_key().to_bytes()),
        paired_at_unix,
    }))
}

fn coordinator_token_matches(record: &CoordinatorDeviceState, token: &str) -> bool {
    if token.len() != 64 || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return false;
    }
    let supplied = format!("{:x}", Sha256::digest(token.as_bytes()));
    supplied.len() == record.token_sha256.len()
        && bool::from(supplied.as_bytes().ct_eq(record.token_sha256.as_bytes()))
}

fn valid_coordinator_region_slug(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes.iter().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
        && !value.starts_with('-')
        && !value.ends_with('-')
        && !value.contains("--")
}

fn coordinator_canonical_region_id<'a>(
    requested_region_id: &str,
    configured_region_id: &'a str,
) -> Option<&'a str> {
    if valid_coordinator_region_slug(configured_region_id)
        && requested_region_id.eq_ignore_ascii_case(configured_region_id)
    {
        Some(configured_region_id)
    } else {
        None
    }
}

fn coordinator_supports_region(requested_region_id: &str, configured_region_id: &str) -> bool {
    coordinator_canonical_region_id(requested_region_id, configured_region_id).is_some()
}

pub fn coordinator_public_unicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            let shared = octets[0] == 100 && (64..=127).contains(&octets[1]);
            let documentation = (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
                || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
                || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113);
            let benchmarking = octets[0] == 198 && (18..=19).contains(&octets[1]);
            !ip.is_private() && !ip.is_loopback() && !ip.is_link_local()
                && !ip.is_broadcast() && !ip.is_multicast() && !ip.is_unspecified()
                && !shared && !documentation && !benchmarking
                && !(octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
                && !(octets[0] == 192 && octets[1] == 88 && octets[2] == 99)
                && octets[0] != 0 && octets[0] < 224 && octets[0] != 255
        }
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            (segments[0] & 0xe000) == 0x2000
                && !(segments[0] == 0x2001 && segments[1] == 0x0db8)
                && !ip.is_loopback() && !ip.is_multicast() && !ip.is_unspecified()
                && ip.to_ipv4_mapped().is_none()
        }
    }
}

async fn coordinator_issue_session(
    State(state): State<CoordinatorState>,
    headers: HeaderMap,
    Json(request): Json<CoordinatorSessionRequest>,
) -> Result<Json<SignedSessionProvision>, StatusCode> {
    let token = headers.get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)
        .map(|value| value.as_secs()).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    {
        let mut device = state.device.lock().await;
        let record = device.as_mut().ok_or(StatusCode::UNAUTHORIZED)?;
        if !coordinator_token_matches(record, token) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        if record.last_issued_unix != 0 && now.saturating_sub(record.last_issued_unix) < 15 {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        record.last_issued_unix = now;
        persist_coordinator_device(state.state_file.as_ref(), record)
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    }

    if request.game_id != "league-of-legends"
        || request.destinations.is_empty()
        || request.destinations.len() > nolag_crypto::provision::MAX_SESSION_UDP_DESTINATIONS
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let canonical_region_id = coordinator_canonical_region_id(
        &request.region_id,
        &state.region_id,
    ).ok_or(StatusCode::BAD_REQUEST)?;
    for (index, endpoint) in request.destinations.iter().enumerate() {
        let ip = endpoint.ip();
        if endpoint.port() == 0 || !coordinator_public_unicast(ip)
            || request.destinations[..index].contains(endpoint)
        {
            return Err(StatusCode::BAD_REQUEST);
        }
    }

    let mut session_id = 0_u64;
    while session_id == 0 { session_id = OsRng.next_u64(); }
    let mut psk = [0_u8; 32];
    OsRng.fill_bytes(&mut psk);
    let claims = SessionProvisionClaims {
        version: SESSION_PROVISION_VERSION_V2,
        game_id: request.game_id,
        region_id: canonical_region_id.to_owned(),
        relay_addr: state.relay_address,
        session_id,
        issued_at_unix: now,
        expires_at_unix: now.saturating_add(2 * 60 * 60),
        max_paths: 1,
        allowed_udp_destinations: request.destinations,
    };
    let signed = SignedSessionProvision::sign(claims, psk, &state.signing_key, now)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    psk.zeroize();
    let body = serde_json::to_vec(&signed).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let mut admin_headers = HeaderMap::new();
    let admin_token = state.admin.bearer_token.as_str();
    admin_headers.insert(
        header::AUTHORIZATION,
        format!("Bearer {admin_token}").parse().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
    );
    let _ = admin_provision_session(State(state.admin.clone()), admin_headers, Bytes::from(body)).await?;
    Ok(Json(signed))
}

pub struct RelayServer {
    socket: Arc<UdpSocket>,
    policy: Arc<RelayPolicy>,
    handshake: Arc<HandshakeServer>,
    sessions: Arc<RwLock<HashMap<u64, Arc<SessionState>>>>,
    session_destinations: Arc<RwLock<HashMap<u64, Vec<SocketAddr>>>>,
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
        if let Some(admin) = &config.admin {
            if !admin.bind.ip().is_loopback() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "relay admin API must bind to a loopback address",
                ));
            }
            if admin.bearer_token.len() < 32 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "relay admin bearer token must contain at least 32 bytes",
                ));
            }
        }
        let socket = UdpSocket::bind(bind).await?;
        let actual = socket.local_addr()?;
        info!(%actual, "NoLag relay UDP listener ready");
        Ok(Arc::new(Self {
            socket: Arc::new(socket),
            policy: Arc::new(policy),
            handshake: Arc::new(HandshakeServer::new(session_secrets)),
            sessions: Arc::new(RwLock::new(HashMap::new())),
            session_destinations: Arc::new(RwLock::new(HashMap::new())),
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
        self.start_admin_server().await?;
        self.start_coordinator_server().await?;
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

    async fn start_coordinator_server(self: &Arc<Self>) -> anyhow::Result<()> {
        let Some(config) = self.config.coordinator.clone() else {
            return Ok(());
        };
        if !config.bind.ip().is_loopback() {
            anyhow::bail!("NoLag coordinator HTTP listener must bind to loopback behind HTTPS");
        }
        let admin_config = self.config.admin.clone()
            .ok_or_else(|| anyhow::anyhow!("coordinator requires the loopback relay admin API"))?;
        if config.signing_key.verifying_key().to_bytes() != admin_config.coordinator_public_key {
            anyhow::bail!("coordinator signing key does not match the relay-pinned Ed25519 public key");
        }
        anyhow::ensure!(config.pairing_code.len() >= 32,
            "coordinator pairing code must contain at least 32 characters");
        let now_unix = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let device = read_coordinator_device(&config.state_file)?;
        // Expiry is enforced by /v1/enroll, not process startup. This keeps the
        // relay and existing paired sessions available after the one-time code expires.
        anyhow::ensure!(config.pairing_expires_unix
            <= now_unix.saturating_add(MAX_COORDINATOR_PAIRING_WINDOW_SECS),
            "coordinator pairing expiry cannot be more than 24 hours in the future");
        let pairing_code_sha256: [u8; 32] = Sha256::digest(config.pairing_code.as_bytes()).into();
        let state = CoordinatorState {
            admin: AdminState {
                handshake: self.handshake.clone(),
                sessions: self.sessions.clone(),
                session_destinations: self.session_destinations.clone(),
                metrics: self.metrics.clone(),
                bearer_token: Arc::new(admin_config.bearer_token),
                coordinator_public_key: admin_config.coordinator_public_key,
            },
            pairing_code_sha256,
            pairing_expires_unix: config.pairing_expires_unix,
            signing_key: config.signing_key,
            relay_address: config.relay_address,
            region_id: config.region_id,
            state_file: Arc::new(config.state_file),
            device: Arc::new(AsyncMutex::new(device)),
        };
        let listener = TcpListener::bind(config.bind).await?;
        let address = listener.local_addr()?;
        let app = Router::new()
            .route("/v1/health", get(coordinator_health))
            .route("/v1/enroll", post(coordinator_enroll))
            .route("/v1/session", post(coordinator_issue_session))
            .layer(DefaultBodyLimit::max(4096))
            .with_state(state);
        info!(%address, "NoLag single-device coordinator ready on loopback; expose only through HTTPS");
        tokio::spawn(async move {
            if let Err(error) = axum::serve(listener, app).await {
                warn!(%error, "NoLag coordinator stopped");
            }
        });
        Ok(())
    }

    async fn start_admin_server(self: &Arc<Self>) -> anyhow::Result<()> {
        let Some(config) = self.config.admin.clone() else {
            return Ok(());
        };
        let listener = TcpListener::bind(config.bind).await?;
        let address = listener.local_addr()?;
        let state = AdminState {
            handshake: self.handshake.clone(),
            sessions: self.sessions.clone(),
            session_destinations: self.session_destinations.clone(),
            metrics: self.metrics.clone(),
            bearer_token: Arc::new(config.bearer_token),
            coordinator_public_key: config.coordinator_public_key,
        };
        let app = Router::new()
            .route("/admin/provision-session", post(admin_provision_session))
            .route("/admin/revoke-session", post(admin_revoke_session))
            .layer(DefaultBodyLimit::max(4096))
            .with_state(state);
        info!(%address, "NoLag loopback-only session admin API ready");
        tokio::spawn(async move {
            if let Err(error) = axum::serve(listener, app).await {
                warn!(%error, "relay session admin API stopped");
            }
        });
        Ok(())
    }

    fn start_session_cleanup(self: &Arc<Self>) {
        let sessions = self.sessions.clone();
        let session_destinations = self.session_destinations.clone();
        let handshake = self.handshake.clone();
        let metrics = self.metrics.clone();
        let idle_timeout = self.config.session_idle_timeout;
        tokio::spawn(async move {
            loop {
                sleep(CLEANUP_INTERVAL).await;
                let now_unix = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|duration| duration.as_secs())
                    .unwrap_or(0);
                match handshake.remove_expired_session_ids(now_unix) {
                    Ok(expired_ids) if !expired_ids.is_empty() => {
                        let mut sessions = sessions.write().await;
                        for session_id in &expired_ids {
                            // Dropping the relay's Arc zeroizes the traffic key once any
                            // in-flight packet handler releases its own reference.
                            sessions.remove(session_id);
                        }
                        session_destinations.write().await.retain(|id, _| !expired_ids.contains(id));
                    }
                    Ok(_) => {}
                    Err(error) => warn!(%error, "could not prune expired relay session provisions"),
                }

                let mut sessions = sessions.write().await;
                sessions.retain(|_, session| {
                    session.last_seen.lock()
                        .map(|last_seen| last_seen.elapsed() < idle_timeout)
                        .unwrap_or(false)
                });
                // Do not discard provisions that have not handshaken yet. Their
                // destination grants stay valid until explicit revocation or expiry.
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

        let allowed_destinations = self.session_destinations.read().await
            .get(&header.session_id).cloned().unwrap_or_default();
        let session = Arc::new(SessionState::new(
            header.session_id, accepted.session_key, allowed_destinations
        ));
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
                if !self.policy.authorize_session_udp(
                    &session.allowed_udp_destinations,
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


#[cfg(test)]
mod handover_tests;

#[cfg(test)]
mod end_to_end_tests {
    use super::*;
    use crate::policy::RelayPolicy;
    use nolag_core::TunnelSession;
    use std::collections::HashMap;

    #[tokio::test]
    async fn fake_game_client_relay_echo_round_trip_deduplicates_dual_path_replies() {
        let game_server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let game_address = game_server.local_addr().unwrap();
        let game_task = tokio::spawn(async move {
            let mut buffer = [0_u8; 2048];
            let (length, peer) = game_server.recv_from(&mut buffer).await.unwrap();
            game_server.send_to(&buffer[..length], peer).await.unwrap();
        });

        let session_id = 0x1020_3040_5060_7080;
        let psk = [0x42; 32];
        let secrets = HashMap::from([(session_id, psk)]);
        let relay_config = RelayConfig {
            health_bind: "127.0.0.1:0".parse().unwrap(),
            max_flows_per_session: 16,
            flow_idle_timeout: Duration::from_secs(2),
            session_idle_timeout: Duration::from_secs(10),
            admin: None,
            coordinator: None,
    };
        let policy = RelayPolicy::allow_loopback_for_test(game_address.port());
        let relay = RelayServer::bind(
            "127.0.0.1:0".parse().unwrap(),
            policy,
            secrets,
            relay_config,
        ).await.unwrap();
        let relay_address = relay.socket.local_addr().unwrap();
        let relay_task = tokio::spawn(relay.clone().run());

        let local_game_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_game_address = local_game_socket.local_addr().unwrap();
        let mut client = TunnelSession::connect(
            "127.0.0.1:0".parse().unwrap(),
            relay_address,
            session_id,
            &psk,
            0,
            Duration::from_secs(2),
        ).await.unwrap();

        let second_path = client.add_path(
            "127.0.0.1:0".parse().unwrap(),
            1,
            Duration::from_secs(2),
        ).await.unwrap();
        assert_eq!(second_path.received, 1);
        assert_eq!(client.path_ids(), vec![0, 1]);

        let payload = b"fake-game-udp-payload";
        let copies = client.send_game_packet(
            7,
            local_game_address.ip(),
            local_game_address.port(),
            game_address.ip(),
            game_address.port(),
            payload,
            &[0, 1],
        ).await.unwrap();
        assert_eq!(copies, 2);

        // The actual relay forwards only the first request copy to the fake game server.
        let received = client.recv_game_packet(Duration::from_secs(2)).await.unwrap();
        assert_eq!(received.payload, payload);
        assert_eq!(received.flow_id, 7);
        assert_eq!(received.source_ip, game_address.ip());
        assert_eq!(received.source_port, game_address.port());
        assert_eq!(received.destination_ip, local_game_address.ip());
        assert_eq!(received.destination_port, local_game_address.port());

        // The relay duplicates the game reply across both paths. The client must pass it
        // to the game exactly once and drop the second authenticated copy.
        assert!(matches!(
            client.recv_game_packet(Duration::from_millis(150)).await,
            Err(nolag_core::TunnelClientError::ReceiveTimeout)
        ));

        game_task.await.unwrap();
        relay_task.abort();
    }
}


#[cfg(test)]
mod admin_api_tests {
    use super::*;
    use axum::http::HeaderValue;

    #[tokio::test]
    async fn signed_session_admin_provisions_handshake_and_revokes_it() {
        use ed25519_dalek::SigningKey;
        use nolag_crypto::handshake::{create_client_hello, HandshakeError};
        use nolag_crypto::provision::{SessionProvisionClaims, SignedSessionProvision};
        use x25519_dalek::StaticSecret;

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let signing_key = SigningKey::from_bytes(&[0x39; 32]);
        let session_id = 0x1020_3040_5060_7080;
        let psk = [0x44; 32];
        let provision = SignedSessionProvision::sign(
            SessionProvisionClaims {
                version: 1,
                game_id: "valorant".to_owned(),
                region_id: "frankfurt".to_owned(),
                relay_addr: "203.0.113.10:4434".parse().unwrap(),
                session_id,
                issued_at_unix: now.saturating_sub(1),
                expires_at_unix: now + 600,
                max_paths: 3,
                allowed_udp_destinations: Vec::new(),
            },
            psk,
            &signing_key,
            now,
        ).unwrap();
        let body = serde_json::to_vec(&provision).unwrap();

        let handshake = Arc::new(HandshakeServer::new(HashMap::new()));
        let sessions = Arc::new(RwLock::new(HashMap::new()));
        let session_destinations = Arc::new(RwLock::new(HashMap::new()));
        let metrics = Arc::new(RelayMetrics::default());
        let token = "a-test-admin-token-that-is-at-least-32-bytes-long";
        let state = AdminState {
            handshake: handshake.clone(),
            sessions: sessions.clone(),
            session_destinations: session_destinations.clone(),
            metrics: metrics.clone(),
            bearer_token: Arc::new(Zeroizing::new(token.to_owned())),
            coordinator_public_key: signing_key.verifying_key().to_bytes(),
        };
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer a-test-admin-token-that-is-at-least-32-bytes-long"),
        );

        let provisioned = admin_provision_session(
            State(state.clone()),
            headers.clone(),
            Bytes::from(body),
        ).await.unwrap();
        assert_eq!(provisioned.0.session_id, session_id);
        assert!(provisioned.0.updated);

        let client_secret = StaticSecret::from([0x72; 32]);
        let hello = create_client_hello(session_id, &psk, &client_secret, [0x15; 16]);
        assert!(handshake.accept(session_id, &hello).is_ok());

        sessions.write().await.insert(
            session_id,
            Arc::new(SessionState::new(session_id, [0x55; 32], Vec::new())),
        );
        metrics.active_sessions.store(1, Ordering::Relaxed);

        let revoked = admin_revoke_session(
            State(state),
            headers,
            Json(RevokeSessionRequest { session_id }),
        ).await.unwrap();
        assert_eq!(revoked.0.session_id, session_id);
        assert!(revoked.0.updated);
        assert!(!sessions.read().await.contains_key(&session_id));
        assert_eq!(metrics.active_sessions.load(Ordering::Relaxed), 0);
        assert_eq!(
            handshake.accept(session_id, &hello).unwrap_err(),
            HandshakeError::UnknownSession
        );
    }

    #[tokio::test]
    async fn signed_v2_provision_registers_exact_destinations_and_revocation_cleans_them() {
        use ed25519_dalek::SigningKey;
        use nolag_crypto::provision::{
            SessionProvisionClaims, SignedSessionProvision, SESSION_PROVISION_VERSION_V2,
        };

        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let signing_key = SigningKey::from_bytes(&[0x48; 32]);
        let session_id = 0x8877_6655_4433_2211;
        let allowed = vec!["1.1.1.1:5000".parse::<SocketAddr>().unwrap()];
        let provision = SignedSessionProvision::sign(
            SessionProvisionClaims {
                version: SESSION_PROVISION_VERSION_V2,
                game_id: "league-of-legends".to_owned(),
                region_id: "euw".to_owned(),
                relay_addr: "198.51.100.8:4434".parse().unwrap(),
                session_id,
                issued_at_unix: now.saturating_sub(1),
                expires_at_unix: now + 600,
                max_paths: 1,
                allowed_udp_destinations: allowed.clone(),
            },
            [0x77; 32],
            &signing_key,
            now,
        ).unwrap();

        let handshake = Arc::new(HandshakeServer::new(HashMap::new()));
        let sessions = Arc::new(RwLock::new(HashMap::new()));
        let session_destinations = Arc::new(RwLock::new(HashMap::new()));
        let state = AdminState {
            handshake: handshake.clone(),
            sessions: sessions.clone(),
            session_destinations: session_destinations.clone(),
            metrics: Arc::new(RelayMetrics::default()),
            bearer_token: Arc::new(Zeroizing::new(
                "a-v2-test-admin-token-that-is-at-least-32-bytes-long".to_owned()
            )),
            coordinator_public_key: signing_key.verifying_key().to_bytes(),
        };
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer a-v2-test-admin-token-that-is-at-least-32-bytes-long"),
        );

        let provisioned = admin_provision_session(
            State(state.clone()),
            headers.clone(),
            Bytes::from(serde_json::to_vec(&provision).unwrap()),
        ).await.unwrap();
        assert_eq!(provisioned.0.session_id, session_id);
        assert_eq!(session_destinations.read().await.get(&session_id), Some(&allowed));

        let revoke = admin_revoke_session(
            State(state),
            headers,
            Json(RevokeSessionRequest { session_id }),
        ).await.unwrap();
        assert!(revoke.0.updated);
        assert!(!session_destinations.read().await.contains_key(&session_id));
        assert_eq!(handshake.remove_expired_session_ids(now).unwrap(), Vec::<u64>::new());
    }

    #[tokio::test]
    async fn coordinator_rejects_enrollment_after_pairing_code_expiry() {
        let code = "expired-pairing-code-with-more-than-thirty-two-bytes";
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let signing_key = Arc::new(ed25519_dalek::SigningKey::from_bytes(&[0x5a; 32]));
        let state = CoordinatorState {
            admin: AdminState {
                handshake: Arc::new(HandshakeServer::new(HashMap::new())),
                sessions: Arc::new(RwLock::new(HashMap::new())),
                session_destinations: Arc::new(RwLock::new(HashMap::new())),
                metrics: Arc::new(RelayMetrics::default()),
                bearer_token: Arc::new(Zeroizing::new("a-test-admin-token-that-is-at-least-32-bytes-long".to_owned())),
                coordinator_public_key: signing_key.verifying_key().to_bytes(),
            },
            pairing_code_sha256: Sha256::digest(code.as_bytes()).into(),
            pairing_expires_unix: now.saturating_sub(1),
            signing_key,
            relay_address: "203.0.113.10:4434".parse().unwrap(),
            region_id: "frankfurt".to_owned(),
            state_file: Arc::new(PathBuf::from("unused-no-file-for-expired-pairing-test")),
            device: Arc::new(AsyncMutex::new(None)),
        };
        let result = coordinator_enroll(
            State(state.clone()),
            Json(CoordinatorEnrollRequest { pairing_code: code.to_owned() }),
        ).await;
        assert_eq!(result.unwrap_err(), StatusCode::GONE);
        assert!(state.device.lock().await.is_none());
    }

    #[test]
    fn pairing_code_window_is_strictly_limited_to_24_hours() {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        assert!(now < now.saturating_add(MAX_COORDINATOR_PAIRING_WINDOW_SECS));
        assert_eq!(MAX_COORDINATOR_PAIRING_WINDOW_SECS, 86_400);
    }

    #[test]
    fn coordinator_accepts_only_its_configured_region_and_normalizes_case() {
        assert!(coordinator_supports_region("Frankfurt", "frankfurt"));
        assert!(coordinator_supports_region("FRANKFURT", "frankfurt"));
        assert_eq!(
            coordinator_canonical_region_id("Frankfurt", "frankfurt"),
            Some("frankfurt")
        );
        assert_eq!(
            coordinator_canonical_region_id("OCI-EU-FRANKFURT-1", "oci-eu-frankfurt-1"),
            Some("oci-eu-frankfurt-1")
        );
        assert!(!coordinator_supports_region("Paris", "frankfurt"));
        assert!(!coordinator_supports_region("Frankfurt", "stockholm"));
        assert!(!coordinator_supports_region("frankfurt", "Frankfurt"));
        assert!(!coordinator_supports_region("frankfurt", "frankfurt--1"));
    }

    #[tokio::test]
    async fn admin_rejects_missing_or_invalid_bearer_token_before_provisioning() {
        let state = AdminState {
            handshake: Arc::new(HandshakeServer::new(HashMap::new())),
            sessions: Arc::new(RwLock::new(HashMap::new())),
            session_destinations: Arc::new(RwLock::new(HashMap::new())),
            metrics: Arc::new(RelayMetrics::default()),
            bearer_token: Arc::new(Zeroizing::new("a-test-admin-token-that-is-at-least-32-bytes-long".to_owned())),
            coordinator_public_key: [0x39; 32],
        };
        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer incorrect-token-of-long-enough-size"));
        let result = admin_provision_session(
            State(state),
            headers,
            Bytes::from_static(b"{}"),
        ).await;
        assert_eq!(result.unwrap_err(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn admin_bearer_token_is_required_and_compared_exactly() {
        let expected = "a-long-random-token-value-with-32-bytes-minimum";
        let mut headers = HeaderMap::new();
        assert!(!admin_authorized(&headers, expected));

        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer a-long-random-token-value-with-32-bytes-minimum"),
        );
        assert!(admin_authorized(&headers, expected));

        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer a-long-random-token-value-with-32-bytes-minimuN"),
        );
        assert!(!admin_authorized(&headers, expected));

        headers.insert(header::AUTHORIZATION, HeaderValue::from_static("Basic a-long-random-token-value-with-32-bytes-minimum"));
        assert!(!admin_authorized(&headers, expected));
    }
}
