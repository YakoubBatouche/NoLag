//! A manual cutover experiment. This module is compiled only by cargo test.
//! It owns the UDP source, both relays, every credential and the echo endpoint.
use super::*;
use ed25519_dalek::SigningKey;
use nolag_core::TunnelSession;
use nolag_crypto::provision::{
    verify_league_loopback_pair, SessionProvisionClaims, SESSION_PROVISION_VERSION,
};
use rand::{rngs::OsRng, RngCore};
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(2);
const MAX_AGE: Duration = Duration::from_secs(30);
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

struct Candidate {
    slot: usize,
    session: TunnelSession,
    valid_until: Instant,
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

    // Prepare on a separate session. Neither failed authentication nor a dropped
    // future can mutate the slot used by the running sender.
    async fn prepare(&self, slot: usize) -> anyhow::Result<Candidate> {
        verify_league_loopback_pair(&self.pair, &self.pin, now())?;
        let provision = &self.pair[slot];
        let valid_until = Instant::now() + MAX_AGE;
        let mut session = TunnelSession::connect(
            local(), provision.claims.relay_addr, provision.claims.session_id,
            provision.psk(), 0, WAIT,
        ).await?;
        let stats = session.startup_sample(0).await?;
        anyhow::ensure!((stats.sent, stats.received) == (5, 5));
        Ok(Candidate { slot, session, valid_until })
    }

    fn commit(&self, current: &mut Option<Candidate>, next: Candidate) -> anyhow::Result<()> {
        verify_league_loopback_pair(&self.pair, &self.pin, now())?;
        anyhow::ensure!(Instant::now() < next.valid_until, "standby sample expired");
        *current = Some(next);
        Ok(())
    }

    fn counters(&self) -> [u64; 2] {
        std::array::from_fn(|i| self.relays[i].metrics.forwarded_game_packets.load(Ordering::Relaxed))
    }

    // Derive the route from the echo peer and the actual relay flow table.
    // The payload carries only a correlation number, never the expected label.
    async fn receipt(&self, active: &Option<Candidate>, number: u64) -> &'static str {
        let from = self.source.local_addr().unwrap();
        let to = self.echo.local_addr().unwrap();
        let payload = number.to_be_bytes();
        let mut counts = self.counters();
        if let Some(route) = active {
            assert_eq!(route.session.send_game_packet(
                FLOW, from.ip(), from.port(), to.ip(), to.port(), &payload, &[0],
            ).await.unwrap(), 1);
        } else {
            self.source.send_to(&payload, to).await.unwrap();
        }
        let mut buf = [0; 64];
        let (len, peer) = timeout(WAIT, self.echo.recv_from(&mut buf)).await.unwrap().unwrap();
        assert!(peer.ip().is_loopback());
        assert_eq!(&buf[..len], &payload);
        self.echo.send_to(&buf[..len], peer).await.unwrap();
        let label = if let Some(route) = active {
            let reply = route.session.recv_game_packet(WAIT).await.unwrap();
            assert_eq!(reply.payload.as_slice(), &payload);
            assert_eq!(reply.flow_id, FLOW);
            assert_eq!(SocketAddr::new(reply.source_ip, reply.source_port), to);
            assert_eq!(SocketAddr::new(reply.destination_ip, reply.destination_port), from);
            let id = self.pair[route.slot].claims.session_id;
            let session = self.relays[route.slot].sessions.read().await[&id].clone();
            assert_eq!(session.paths.read().await.get(&0).copied(), route.session.local_addr(0));
            let upstream = session.flows.lock().await[&FLOW].socket.local_addr().unwrap();
            assert_eq!(peer, upstream);
            assert_ne!(peer, from);
            counts[route.slot] += 1;
            ["A", "B"][route.slot]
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
    let mut active = None;
    assert_eq!(fixture.receipt(&active, 1).await, "direct");
    fixture.commit(&mut active, fixture.prepare(0).await.unwrap()).unwrap();
    assert_eq!(fixture.receipt(&active, 2).await, "A");

    let mut stale = fixture.prepare(1).await.unwrap();
    stale.valid_until = Instant::now();
    assert!(fixture.commit(&mut active, stale).is_err());
    assert_eq!(fixture.receipt(&active, 3).await, "A");

    let next = fixture.prepare(1).await.unwrap();
    fixture.commit(&mut active, next).unwrap();
    assert_eq!(fixture.receipt(&active, 4).await, "B");

    // The old relay can no longer authenticate new clients. First cancel an
    // in-flight handshake, then let a second attempt reach its real deadline.
    let old = &fixture.relays[0];
    let id = fixture.pair[0].claims.session_id;
    assert!(old.handshake.revoke_session(id).unwrap());
    old.sessions.write().await.remove(&id);
    let rejected = old.metrics.dropped_unauthenticated.load(Ordering::Relaxed);
    assert!(timeout(Duration::from_millis(100), fixture.prepare(0)).await.is_err());
    assert_eq!(fixture.receipt(&active, 5).await, "B");
    assert!(fixture.prepare(0).await.is_err());
    assert!(old.metrics.dropped_unauthenticated.load(Ordering::Relaxed) > rejected);
    assert_eq!(fixture.receipt(&active, 6).await, "B");

    drop(active.take());
    for task in tasks {
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }
    assert_eq!(fixture.receipt(&active, 7).await, "direct");
    assert_eq!(fixture.counters(), [2, 3]);
}
