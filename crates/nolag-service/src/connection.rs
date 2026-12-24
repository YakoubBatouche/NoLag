//! Provisioned relay-session validation and Windows connection orchestration.
//!
//! This is the seam between the coordinator and the packet-capture service. A trusted
//! coordinator response is converted into a ProvisionedConnection. This module validates
//! endpoint/path selection, authenticates UDP paths, performs initial route selection,
//! waits for selected-game flow metadata, then starts WinDivert NETWORK capture.

use nolag_proto::RouteMode;
use std::collections::{BTreeSet, HashSet};
use std::net::{IpAddr, SocketAddr};
use thiserror::Error;
use zeroize::Zeroize;
use nolag_crypto::provision::SignedSessionProvision;

pub const MAX_PROVISIONED_PATHS: usize = 3;

pub struct ProvisionedConnection {
    game_id: String,
    region_id: String,
    relay_addr: SocketAddr,
    session_id: u64,
    psk: [u8; 32],
    allowed_udp_destinations: BTreeSet<SocketAddr>,
    local_binds: Vec<SocketAddr>,
    routing_mode: RouteMode,
    manual_path_id: Option<u8>,
}

impl ProvisionedConnection {
    /// Convert an untrusted coordinator response into a service-only connection object.
    /// The public key is pinned in the service release; local interface and route choices
    /// remain local settings and are validated separately.
    pub fn from_signed(
        signed: SignedSessionProvision,
        coordinator_public_key: &[u8; 32],
        now_unix: u64,
        local_binds: Vec<SocketAddr>,
        routing_mode: RouteMode,
        manual_path_id: Option<u8>,
    ) -> Result<Self, ConnectionError> {
        signed
            .verify_with_public_key_bytes(coordinator_public_key, now_unix)
            .map_err(|_| ConnectionError::InvalidProvision("coordinator signature or validity check failed"))?;

        if local_binds.len() > signed.claims.max_paths as usize {
            return Err(ConnectionError::InvalidProvision("local interface count exceeds the signed relay path limit"));
        }

        let allowed_udp_destinations = signed.claims.allowed_udp_destinations.iter()
            .copied().collect::<BTreeSet<_>>();
        if allowed_udp_destinations.len() != signed.claims.allowed_udp_destinations.len() {
            return Err(ConnectionError::InvalidProvision("signed UDP destination allowlist contains duplicates"));
        }

        let provision = Self {
            game_id: signed.claims.game_id.clone(),
            region_id: signed.claims.region_id.clone(),
            relay_addr: signed.claims.relay_addr,
            session_id: signed.claims.session_id,
            psk: *signed.psk(),
            allowed_udp_destinations,
            local_binds,
            routing_mode,
            manual_path_id,
        };
        provision.validate()?;
        Ok(provision)
    }

    pub fn validate(&self) -> Result<(), ConnectionError> {
        if !matches!(self.game_id.as_str(), "league-of-legends" | "valorant" | "counter-strike-2") {
            return Err(ConnectionError::InvalidProvision("unsupported game ID"));
        }
        if !valid_slug(&self.region_id) {
            return Err(ConnectionError::InvalidProvision("invalid region ID"));
        }
        if self.relay_addr.port() == 0 || self.relay_addr.ip().is_unspecified() {
            return Err(ConnectionError::InvalidProvision("relay endpoint must have a concrete IP and non-zero port"));
        }
        if self.session_id == 0 || self.psk.iter().all(|byte| *byte == 0) {
            return Err(ConnectionError::InvalidProvision("relay session ID and 32-byte PSK must be provisioned"));
        }
        if self.local_binds.is_empty() || self.local_binds.len() > MAX_PROVISIONED_PATHS {
            return Err(ConnectionError::InvalidProvision("one to three local interface addresses are required"));
        }

        let mut addresses = HashSet::<IpAddr>::new();
        for bind in &self.local_binds {
            if bind.port() != 0 {
                return Err(ConnectionError::InvalidProvision("local UDP binds must use port zero"));
            }
            if bind.ip().is_multicast() || !addresses.insert(bind.ip()) {
                return Err(ConnectionError::InvalidProvision("local interface addresses must be unique and non-multicast"));
            }
        }
        if self.local_binds.len() > 1 && self.local_binds.iter().any(|bind| bind.ip().is_unspecified()) {
            return Err(ConnectionError::InvalidProvision("multipath requires a concrete local IP for each interface"));
        }

        match self.routing_mode {
            RouteMode::Manual => {
                let Some(path_id) = self.manual_path_id else {
                    return Err(ConnectionError::InvalidProvision("manual routing requires a selected path ID"));
                };
                if path_id as usize >= self.local_binds.len() {
                    return Err(ConnectionError::InvalidProvision("manual path ID is not present in the provisioned interface list"));
                }
            }
            _ if self.manual_path_id.is_some() => {
                return Err(ConnectionError::InvalidProvision("manual path ID is only valid in manual routing mode"));
            }
            _ => {}
        }
        Ok(())
    }
}

impl Drop for ProvisionedConnection {
    fn drop(&mut self) {
        self.psk.zeroize();
    }
}

fn valid_slug(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && !value.starts_with('-')
        && !value.ends_with('-')
        && !value.contains("--")
}

#[derive(Debug, Error)]
pub enum ConnectionError {
    #[error("the relay provision is invalid: {0}")]
    InvalidProvision(&'static str),
    #[error("the authenticated relay path could not be created: {0}")]
    Tunnel(#[from] nolag_core::TunnelClientError),
    #[error("initial route selection failed: {0}")]
    Selector(#[from] nolag_core::SelectorError),
    #[error("selected game flow metadata is unavailable: {0}")]
    Registry(String),
    #[error("timed out waiting for the selected game to establish a UDP flow")]
    GameFlowTimeout,
    #[error("the Windows packet bridge could not be started: {0}")]
    Bridge(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provision() -> ProvisionedConnection {
        ProvisionedConnection {
            game_id: "valorant".to_owned(),
            region_id: "frankfurt".to_owned(),
            relay_addr: "203.0.113.10:4434".parse().unwrap(),
            session_id: 42,
            psk: [0x4a; 32],
            allowed_udp_destinations: BTreeSet::new(),
            local_binds: vec!["192.0.2.10:0".parse().unwrap()],
            routing_mode: RouteMode::SingleBest,
            manual_path_id: None,
        }
    }

    async fn local_endpoint(id: u8) -> (ProvisionedConnection, tokio::net::UdpSocket) {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut p = provision();
        p.game_id = crate::RELEASE_GAME.to_owned();
        p.local_binds = vec!["127.0.0.1:0".parse().unwrap()];
        p.relay_addr = socket.local_addr().unwrap();
        p.session_id = id.into();
        p.psk = [id; 32];
        (p, socket)
    }

    async fn serve_probes(socket: tokio::net::UdpSocket, id: u8) {
        use nolag_crypto::{HandshakeServer, crypto::{open, seal, Direction}};
        use nolag_proto::{PacketKind, TunnelHeader, HEADER_LEN};
        let handshake = HandshakeServer::new(std::collections::HashMap::from([(id as u64, [id; 32])]));
        let mut buf = [0u8; 2048];
        let (len, peer) = socket.recv_from(&mut buf).await.unwrap();
        assert!(peer.ip().is_loopback());
        let accepted = handshake.accept(id as u64, &buf[HEADER_LEN..len]).unwrap();
        let mut hello = TunnelHeader::default();
        hello.kind = PacketKind::HandshakeReply;
        hello.session_id = id as u64;
        let mut reply = hello.encode().to_vec();
        reply.extend_from_slice(&accepted.reply_payload);
        socket.send_to(&reply, peer).await.unwrap();
        for sequence in 1..=5 {
            let (len, addr) = socket.recv_from(&mut buf).await.unwrap();
            assert_eq!(addr, peer);
            let (mut header, payload) = open(&accepted.session_key, &buf[..len], Direction::ClientToRelay).unwrap();
            assert_eq!(header.kind, PacketKind::Probe);
            header.kind = PacketKind::ProbeReply;
            header.sequence = sequence;
            let reply = seal(&accepted.session_key, &header, &payload, Direction::RelayToClient).unwrap();
            socket.send_to(&reply, peer).await.unwrap();
        }
    }

    #[tokio::test]
    async fn independent_relays_and_silent_peer() {
        for silent in [false, true] {
            let (a, first) = local_endpoint(1).await;
            let (b, second) = local_endpoint(2).await;
            let task = tokio::spawn(serve_probes(first, 1));
            let mut second = Some(second);
            let other = (!silent).then(|| tokio::spawn(serve_probes(second.take().unwrap(), 2)));
            let [left, right] = windows::compare_local([a, b]).await.unwrap();
            assert_eq!(left.unwrap().received, 5);
            assert_eq!(right.map(|s| s.received), (!silent).then_some(5));
            task.await.unwrap();
            if let Some(other) = other { other.await.unwrap(); }
        }
    }

    #[tokio::test]
    async fn rejects_reused_candidate_before_measurement() {
        let (a, _first) = local_endpoint(1).await;
        let (mut b, _second) = local_endpoint(2).await;
        b.relay_addr = a.relay_addr;
        assert!(windows::compare_local([a, b]).await.is_err());
    }

    #[test]
    fn accepts_a_valid_single_path_session_provision() {
        assert!(provision().validate().is_ok());
    }

    #[test]
    fn rejects_unknown_games_bad_region_ids_and_unprovisioned_secrets() {
        let mut value = provision();
        value.game_id = "some-launcher.exe".to_owned();
        assert!(value.validate().is_err());

        let mut value = provision();
        value.region_id = "Frankfurt EU".to_owned();
        assert!(value.validate().is_err());

        let mut value = provision();
        value.psk = [0; 32];
        assert!(value.validate().is_err());
    }

    #[test]
    fn rejects_ambiguous_or_unspecified_multipath_interface_binds() {
        let mut value = provision();
        value.local_binds = vec![
            "0.0.0.0:0".parse().unwrap(),
            "192.0.2.11:0".parse().unwrap(),
        ];
        assert!(value.validate().is_err());

        let mut value = provision();
        value.local_binds = vec![
            "192.0.2.10:0".parse().unwrap(),
            "192.0.2.10:0".parse().unwrap(),
        ];
        assert!(value.validate().is_err());

        let mut value = provision();
        value.local_binds = vec![
            "192.0.2.10:0".parse().unwrap(),
            "198.51.100.10:0".parse().unwrap(),
        ];
        assert!(value.validate().is_ok());
    }

    #[test]
    fn manual_mode_requires_a_valid_path_id() {
        let mut value = provision();
        value.routing_mode = RouteMode::Manual;
        assert!(value.validate().is_err());
        value.manual_path_id = Some(0);
        assert!(value.validate().is_ok());
        value.manual_path_id = Some(1);
        assert!(value.validate().is_err());
    }
}

#[cfg(windows)]
pub mod windows {
    use super::{ConnectionError, ProvisionedConnection};
    use crate::windivert_observer::{WinDivertFlowObserver, WinDivertNetworkBridge};
    use nolag_core::{PathSnapshot, RouteSelector, SelectorConfig, TunnelSession};
    use std::sync::Arc;
    use crate::handover::WorkerRoutes;
    use std::time::Duration;
    use tokio::runtime::Handle;
    use tokio::time::{sleep, timeout};

    /// Own a fresh UDP socket and tunnel exclusively for the duration of this test.
    /// Caller holds the connect lock and checks that no game session is active.
    pub async fn measure(provision: ProvisionedConnection)
        -> Result<crate::protocol::RelaySample, ConnectionError>
    {
        provision.validate()?;
        let mut diagnostic = TunnelSession::connect(
            provision.local_binds[0], provision.relay_addr, provision.session_id,
            &provision.psk, 0, Duration::from_millis(500),
        ).await?;
        let stats = diagnostic.startup_sample(0).await?;
        Ok(crate::protocol::RelaySample {
            loopback: match provision.relay_addr.ip() {
                std::net::IpAddr::V4(ip) => ip.is_loopback(),
                std::net::IpAddr::V6(ip) => ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|v| v.is_loopback()),
            },
            sent: stats.sent,
            received: stats.received,
            median_rtt_us: (stats.median_rtt_ms * 1000.0).round() as u64,
            jitter_p95_us: (stats.received >= 2)
                .then(|| (stats.jitter_p95_ms * 1000.0).round() as u64),
        })
    }

    /// Only dedicated IPv4 loopback provisions can enter this comparison.
    /// Validate both before opening either socket. No active tunnel is borrowed.
    pub async fn compare_local(
        [a, b]: [ProvisionedConnection; 2],
    ) -> Result<[Option<crate::protocol::RelaySample>; 2], ConnectionError> {
        for p in [&a, &b] {
            p.validate()?;
            if p.relay_addr.ip() != std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
                || p.local_binds.as_slice() != [std::net::SocketAddr::from(([127, 0, 0, 1], 0))]
            {
                return Err(ConnectionError::InvalidProvision("comparison requires loopback"));
            }
        }
        if a.game_id != b.game_id || a.region_id != b.region_id ||
            a.relay_addr == b.relay_addr || a.session_id == b.session_id || a.psk == b.psk {
            return Err(ConnectionError::InvalidProvision("expected two independent local sessions"));
        }
        async fn candidate(p: ProvisionedConnection) -> Option<crate::protocol::RelaySample> {
            timeout(Duration::from_secs(4), measure(p)).await.ok()?.ok()
                .filter(|s| s.sent == 5 && s.received > 0)
        }
        let (first, second) = tokio::join!(candidate(a), candidate(b));
        Ok([first, second])
    }

    pub struct ActiveConnection {
        pub(crate) owner: Option<Arc<()>>,
        pub game_id: String,
        pub region_id: String,
        pub primary_path_id: u8,
        routes: Option<WorkerRoutes>,
        bridge: Option<WinDivertNetworkBridge>,
    }

    impl ActiveConnection {
        pub fn active_path_ids(&self) -> Vec<u8> {
            self.routes.as_ref().and_then(WorkerRoutes::snapshot).unwrap_or_default()
        }

        pub fn is_healthy(&self) -> bool {
            self.bridge.as_ref().map(WinDivertNetworkBridge::is_active).unwrap_or(false)
        }

        pub fn stop(&mut self) {
            if let Some(mut bridge) = self.bridge.take() {
                bridge.stop();
            }
            self.routes.take();
        }
    }

    impl Drop for ActiveConnection {
        fn drop(&mut self) {
            self.stop();
        }
    }

    /// Authenticate relay paths, select initial routes, wait for a selected-game flow,
    /// and only then start the exact-tuple Network-layer bridge.
    pub async fn connect(
        observer: &WinDivertFlowObserver,
        provision: ProvisionedConnection,
        path_probe_timeout: Duration,
        game_flow_timeout: Duration,
    ) -> Result<ActiveConnection, ConnectionError> {
        provision.validate()?;
        if provision.allowed_udp_destinations.is_empty() {
            return Err(ConnectionError::Registry(
                "the signed session contains no exact UDP destination allowlist".to_owned(),
            ));
        }
        if !observer.is_active() {
            return Err(ConnectionError::Registry(
                "the WinDivert FLOW observer is not running".to_owned(),
            ));
        }
        observer
            .select_game(&provision.game_id)
            .map_err(|error| ConnectionError::Registry(error.to_string()))?;

        let mut session = TunnelSession::connect(
            provision.local_binds[0],
            provision.relay_addr,
            provision.session_id,
            &provision.psk,
            0,
            path_probe_timeout,
        )
        .await?;

        for (index, local_bind) in provision.local_binds.iter().copied().enumerate().skip(1) {
            session.add_path(local_bind, index as u8, path_probe_timeout).await?;
        }

        let path_ids = session.path_ids();
        let now = std::time::Instant::now();
        let mut snapshots = Vec::<PathSnapshot>::with_capacity(path_ids.len());
        for path_id in &path_ids {
            snapshots.push(session.path_snapshot(*path_id, now, path_probe_timeout, 0.0)?);
        }

        let manual_path = provision.manual_path_id.map(|id| id.to_string());
        let mut selector = RouteSelector::default();
        let selection = selector.evaluate(
            now,
            provision.routing_mode,
            manual_path.as_deref(),
            &snapshots,
            &SelectorConfig::default(),
        )?;
        let active_paths: Vec<u8> = selection
            .active_paths
            .iter()
            .map(|id| id.parse::<u8>())
            .collect::<Result<_, _>>()
            .map_err(|_| ConnectionError::Registry("route selector returned an invalid path ID".to_owned()))?;
        if active_paths.is_empty() {
            return Err(ConnectionError::Registry("route selector did not choose an active relay path".to_owned()));
        }

        let registry = observer.packet_flow_registry();
        timeout(game_flow_timeout, async {
            loop {
                let filter = registry
                    .lock()
                    .map_err(|_| ConnectionError::Registry("packet-flow registry lock is poisoned".to_owned()))?
                    .network_filter_for_destinations(&provision.allowed_udp_destinations)
                    .map_err(|error| ConnectionError::Registry(error.to_string()))?;
                if filter != "false" {
                    break Ok::<(), ConnectionError>(());
                }
                sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .map_err(|_| ConnectionError::GameFlowTimeout)??;

        let routes = WorkerRoutes::connected(session, active_paths);
        let bridge = observer
            .start_network_bridge(
                routes.clone(),
                Handle::current(),
                &provision.allowed_udp_destinations,
            )
            .map_err(|error| ConnectionError::Bridge(error.to_string()))?;

        Ok(ActiveConnection {
            owner: None,
            game_id: provision.game_id.clone(),
            region_id: provision.region_id.clone(),
            primary_path_id: selection.primary.parse().map_err(|_| {
                ConnectionError::Registry("route selector returned an invalid primary path ID".to_owned())
            })?,
            routes: Some(routes),
            bridge: Some(bridge),
        })
    }
}
