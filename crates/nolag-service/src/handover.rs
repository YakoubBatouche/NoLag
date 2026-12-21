//! Driver-independent ownership for a single verified League loopback pair.
//! Native Switch stays disabled until both bridge workers use this same owner.
use anyhow::{ensure, Result};
use nolag_core::TunnelSession;
use nolag_crypto::provision::{verify_league_loopback_pair, SignedSessionProvision};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex, MutexGuard, RwLock, RwLockReadGuard};
use tokio::time::{timeout, Instant};

const WAIT: Duration = Duration::from_secs(2);
const MAX_AGE: Duration = Duration::from_secs(30);

pub struct LeagueRoutes<'a> {
    pair: &'a [SignedSessionProvision; 2],
    pin: &'a [u8; 32],
    transition: Mutex<()>,
    active: RwLock<Option<ActiveRoute>>,
}

pub struct ActiveRoute {
    slot: usize,
    session: TunnelSession,
}

impl ActiveRoute {
    pub fn slot(&self) -> usize {
        self.slot
    }

    pub fn session(&self) -> &TunnelSession {
        &self.session
    }
}

pub struct Standby<'a, 'p> {
    owner: &'a LeagueRoutes<'p>,
    _transition: MutexGuard<'a, ()>,
    next: ActiveRoute,
    valid_until: Instant,
}

impl<'p> LeagueRoutes<'p> {
    pub fn new(pair: &'p [SignedSessionProvision; 2], pin: &'p [u8; 32]) -> Result<Self> {
        let routes = Self {
            pair, pin, transition: Mutex::new(()), active: RwLock::new(None),
        };
        routes.verify()?;
        Ok(routes)
    }

    fn verify(&self) -> Result<()> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        verify_league_loopback_pair(self.pair, self.pin, now)?;
        Ok(())
    }

    /// Hold through packet submission or final reply delivery. Never retain
    /// decoded replies for later injection after releasing this guard.
    pub async fn lease(&self) -> RwLockReadGuard<'_, Option<ActiveRoute>> {
        self.active.read().await
    }

    pub async fn active_slot(&self) -> Option<usize> {
        self.lease().await.as_ref().map(ActiveRoute::slot)
    }

    /// Dropping preparation or the returned standby leaves the old session live.
    pub async fn prepare(&self, slot: usize) -> Result<Standby<'_, 'p>> {
        let transition = self.transition.try_lock()?;
        ensure!(slot < self.pair.len(), "unknown route");
        // A new handshake for the current ID replaces its relay-side keys.
        ensure!(self.active_slot().await != Some(slot), "already active");
        self.verify()?;
        let provision = &self.pair[slot];
        let valid_until = Instant::now() + MAX_AGE;
        let session = timeout(Duration::from_secs(5), async {
            let mut session = TunnelSession::connect(
                ([127, 0, 0, 1], 0).into(), provision.claims.relay_addr,
                provision.claims.session_id, provision.psk(), 0, WAIT,
            ).await?;
            let stats = session.startup_sample(0).await?;
            ensure!((stats.sent, stats.received) == (5, 5), "incomplete standby sample");
            Ok::<_, anyhow::Error>(session)
        }).await??;
        Ok(Standby {
            owner: self, _transition: transition,
            next: ActiveRoute { slot, session }, valid_until,
        })
    }

    pub async fn disconnect(&self) -> Result<()> {
        let _transition = self.transition.try_lock()?;
        *timeout(WAIT, self.active.write()).await? = None;
        Ok(())
    }
}

impl Standby<'_, '_> {
    /// Drain in-flight work before swapping. No await between final checks
    /// and publication, so cancellation cannot schedule a late cutover.
    pub async fn commit(self) -> Result<usize> {
        let mut current = timeout(WAIT, self.owner.active.write()).await?;
        self.owner.verify()?;
        ensure!(Instant::now() < self.valid_until, "standby sample expired");
        let slot = self.next.slot;
        *current = Some(self.next);
        Ok(slot)
    }
}
