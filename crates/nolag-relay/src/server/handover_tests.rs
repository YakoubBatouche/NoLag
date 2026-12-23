//! A manual cutover experiment. This module is compiled only by cargo test.
//! It owns the UDP source, both relays, every credential and the echo endpoint.
use super::*;
use ed25519_dalek::SigningKey;
use nolag_service::handover::LeagueRoutes;
use nolag_crypto::provision::{
    verify_league_loopback_pair, SessionProvisionClaims, SESSION_PROVISION_VERSION,
};
use rand::{rngs::OsRng, RngCore};
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(2);
const FLOW: u32 = 71;

fn local() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

fn fresh_key() -> [u8; 32] {
    let mut bytes = [0; 32];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

struct Fixture {
    echo: UdpSocket,
    source: UdpSocket,
    relays: [Arc<RelayServer>; 2],
    pair: [SignedSessionProvision; 2],
    pin: [u8; 32],
}

impl Fixture {
    async fn new() -> Self {
        let echo = UdpSocket::bind(local()).await.unwrap();
        let source = UdpSocket::bind(local()).await.unwrap();
        let port = echo.local_addr().unwrap().port();
        let bind = || RelayServer::bind(
            local(), RelayPolicy::allow_loopback_for_test(port), HashMap::new(),
            RelayConfig { health_bind: local(), ..RelayConfig::default() },
        );
        let relays = [bind().await.unwrap(), bind().await.unwrap()];
        let signer = SigningKey::from_bytes(&fresh_key());
        let pin = signer.verifying_key().to_bytes();
        let issued = now();
        let pair = std::array::from_fn(|slot| {
            SignedSessionProvision::sign(SessionProvisionClaims {
                version: SESSION_PROVISION_VERSION,
                game_id: "league-of-legends".into(),
                region_id: "frankfurt".into(),
                relay_addr: relays[slot].socket.local_addr().unwrap(),
                session_id: 100 + slot as u64,
                issued_at_unix: issued,
                expires_at_unix: issued + 120,
                max_paths: 1,
                allowed_udp_destinations: Vec::new(),
            }, fresh_key(), &signer, issued).unwrap()
        });
        verify_league_loopback_pair(&pair, &pin, now()).unwrap();
        for (server, signed) in relays.iter().zip(&pair) {
            let token = hex::encode(fresh_key());
            let mut headers = HeaderMap::new();
            headers.insert(header::AUTHORIZATION, format!("Bearer {token}").parse().unwrap());
            let state = AdminState {
                handshake: server.handshake.clone(),
                sessions: server.sessions.clone(),
                session_destinations: server.session_destinations.clone(),
                metrics: server.metrics.clone(),
                bearer_token: Arc::new(Zeroizing::new(token)),
                coordinator_public_key: pin,
            };
            let accepted = admin_provision_session(
                State(state), headers, Bytes::from(serde_json::to_vec(signed).unwrap()),
            ).await.unwrap();
            assert!(accepted.0.updated);
            assert_eq!(accepted.0.session_id, signed.claims.session_id);
        }
        Self { echo, source, relays, pair, pin }
    }

    fn counters(&self) -> [u64; 2] {
        std::array::from_fn(|i| self.relays[i].metrics.forwarded_game_packets.load(Ordering::Relaxed))
    }

    // Derive the route from the echo peer and the actual relay flow table.
    // The payload carries only a correlation number, never the expected label.
    async fn receipt(&self, routes: &LeagueRoutes<'_>, number: u64) -> &'static str {
        let capture = routes.workers();
        let replies = routes.workers();
        let lease = capture.lease().await;
        let active = lease.as_ref();
        let from = self.source.local_addr().unwrap();
        let to = self.echo.local_addr().unwrap();
        let payload = number.to_be_bytes();
        let mut counts = self.counters();
        if let Some(route) = active {
            assert_eq!(route.session().send_game_packet(
                FLOW, from.ip(), from.port(), to.ip(), to.port(), &payload, route.paths(),
            ).await.unwrap(), 1);
        } else {
            self.source.send_to(&payload, to).await.unwrap();
        }
        drop(lease);
        let lease = replies.lease().await;
        let active = lease.as_ref();
        let mut buf = [0; 64];
        let (len, peer) = timeout(WAIT, self.echo.recv_from(&mut buf)).await.unwrap().unwrap();
        assert!(peer.ip().is_loopback());
        assert_eq!(&buf[..len], &payload);
        self.echo.send_to(&buf[..len], peer).await.unwrap();
        let label = if let Some(route) = active {
            let reply = route.session().recv_game_packet(WAIT).await.unwrap();
            assert_eq!(reply.payload.as_slice(), &payload);
            assert_eq!(reply.flow_id, FLOW);
            assert_eq!(SocketAddr::new(reply.source_ip, reply.source_port), to);
            assert_eq!(SocketAddr::new(reply.destination_ip, reply.destination_port), from);
            let id = self.pair[route.slot()].claims.session_id;
            let session = self.relays[route.slot()].sessions.read().await[&id].clone();
            assert_eq!(session.paths.read().await.get(&0).copied(), route.session().local_addr(0));
            let upstream = session.flows.lock().await[&FLOW].socket.local_addr().unwrap();
            assert_eq!(peer, upstream);
            assert_ne!(peer, from);
            counts[route.slot()] += 1;
            ["A", "B"][route.slot()]
        } else {
            let (n, sender) = timeout(WAIT, self.source.recv_from(&mut buf)).await.unwrap().unwrap();
            assert_eq!(sender, to);
            assert_eq!(&buf[..n], &payload);
            assert_eq!(peer, from);
            "direct"
        };
        assert_eq!(self.counters(), counts);
        println!("receipt={number} route={label} forwarded={counts:?}");
        label
    }
}

#[tokio::test]
async fn signed_manual_cutover_preserves_flow_and_restores_direct() {
    let fixture = Fixture::new().await;
    let tasks = fixture.relays.each_ref().map(|server| tokio::spawn(Arc::clone(server).run()));
    assert!(LeagueRoutes::new(&fixture.pair, &fresh_key()).is_err());
    let cancelled = LeagueRoutes::new(&fixture.pair, &fixture.pin).unwrap();
    let pending = cancelled.prepare(0).await.unwrap();
    cancelled.disconnect().await.unwrap();
    assert!(pending.commit().await.is_err());
    assert_eq!(cancelled.active_slot().await, None);

    let routes = LeagueRoutes::new(&fixture.pair, &fixture.pin).unwrap();
    assert_eq!(routes.active_slot().await, None);
    assert_eq!(fixture.receipt(&routes, 1).await, "direct");
    assert_eq!(routes.prepare(0).await.unwrap().commit().await.unwrap(), 0);
    assert!(routes.prepare(0).await.is_err());
    assert!(routes.prepare(2).await.is_err());
    assert_eq!(fixture.receipt(&routes, 2).await, "A");

    let stale = routes.prepare(1).await.unwrap();
    assert!(routes.prepare(1).await.is_err());
    assert_eq!(routes.active_slot().await, Some(0));
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(31)).await;
    tokio::time::resume();
    assert!(stale.commit().await.is_err());
    assert_eq!(fixture.receipt(&routes, 3).await, "A");

    // Simulate a reply worker still injecting an old packet. A cancelled
    // writer cannot publish the standby even after the lease is released.
    let blocked = routes.prepare(1).await.unwrap();
    let replies = routes.workers();
    let reader = replies.lease().await;
    assert!(timeout(Duration::from_millis(50), blocked.commit()).await.is_err());
    drop(reader);
    assert_eq!(routes.active_slot().await, Some(0));

    let next = routes.prepare(1).await.unwrap();
    // Queue an authenticated old reply before swapping. The next receive
    // must yield receipt 4 from B, never this delayed duplicate from A.
    let relay = &fixture.relays[0];
    let session = relay.sessions.read().await[&fixture.pair[0].claims.session_id].clone();
    let upstream = session.flows.lock().await[&FLOW].socket.local_addr().unwrap();
    fixture.echo.send_to(&3u64.to_be_bytes(), upstream).await.unwrap();
    timeout(WAIT, async {
        while relay.metrics.sent_game_replies.load(Ordering::Relaxed) < 3 {
            tokio::task::yield_now().await;
        }
    }).await.unwrap();
    assert_eq!(next.commit().await.unwrap(), 1);
    assert_eq!(routes.active_slot().await, Some(1));
    assert_eq!(fixture.receipt(&routes, 4).await, "B");

    // The old relay can no longer authenticate new clients. First cancel an
    // in-flight handshake, then let a second attempt reach its real deadline.
    let old = &fixture.relays[0];
    let id = fixture.pair[0].claims.session_id;
    assert!(old.handshake.revoke_session(id).unwrap());
    old.sessions.write().await.remove(&id);
    let rejected = old.metrics.dropped_unauthenticated.load(Ordering::Relaxed);
    assert!(timeout(Duration::from_millis(100), routes.prepare(0)).await.is_err());
    assert_eq!(fixture.receipt(&routes, 5).await, "B");
    assert!(routes.prepare(0).await.is_err());
    assert!(old.metrics.dropped_unauthenticated.load(Ordering::Relaxed) > rejected);
    assert_eq!(fixture.receipt(&routes, 6).await, "B");

    let capture = routes.workers();
    let sending = capture.lease().await;
    tokio::time::pause();
    assert!(routes.disconnect().await.is_err());
    tokio::time::resume();
    assert_eq!(sending.as_ref().unwrap().slot(), 1);
    drop(sending);
    timeout(WAIT, routes.disconnect()).await.unwrap().unwrap();
    assert!(routes.prepare(1).await.is_err());
    assert!(capture.lease().await.is_none());
    assert!(replies.lease().await.is_none());
    assert_eq!(routes.active_slot().await, None);
    for task in tasks {
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }
    assert_eq!(fixture.receipt(&routes, 7).await, "direct");
    assert_eq!(fixture.counters(), [2, 3]);
}
