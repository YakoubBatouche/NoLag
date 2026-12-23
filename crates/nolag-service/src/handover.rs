//! Driver-independent ownership for a single verified League loopback pair.
//! Native Switch remains gated on driver-backed validation.
use std::sync::{Arc, atomic::{AtomicBool, Ordering}};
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
    workers: WorkerRoutes,
    disconnected: AtomicBool,
}

/// Both workers borrow the same session and its path list. No worker can
/// retain a session handle after releasing its packet lease.
#[derive(Clone, Default)]
pub struct WorkerRoutes {
    active: Arc<RwLock<Option<ActiveRoute>>>,
}

impl WorkerRoutes {
    #[cfg(windows)]
    pub(crate) fn connected(session: TunnelSession, paths: Vec<u8>) -> Self {
        Self { active: Arc::new(RwLock::new(Some(ActiveRoute { slot: 0, session, paths }))) }
    }

    #[cfg(windows)]
    pub(crate) fn try_lease(&self) -> Option<RwLockReadGuard<'_, Option<ActiveRoute>>> {
        self.active.try_read().ok()
    }

    #[cfg(windows)]
    pub(crate) fn snapshot(&self) -> Option<Vec<u8>> {
        self.active.try_read().ok()?.as_ref().map(|route| route.paths.clone())
    }

    pub async fn lease(&self) -> RwLockReadGuard<'_, Option<ActiveRoute>> {
        self.active.read().await
    }
}

pub struct ActiveRoute {
    slot: usize,
    session: TunnelSession,
    paths: Vec<u8>,
}

impl ActiveRoute {
    pub fn paths(&self) -> &[u8] {
        &self.paths
    }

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
            pair, pin, transition: Mutex::new(()), workers: WorkerRoutes::default(),
            disconnected: AtomicBool::new(false),
        };
        routes.verify()?;
        Ok(routes)
    }

    fn verify(&self) -> Result<()> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        verify_league_loopback_pair(self.pair, self.pin, now)?;
        Ok(())
    }

    pub fn workers(&self) -> WorkerRoutes {
        self.workers.clone()
    }

    /// Hold through packet submission or final reply delivery. Never retain
    /// decoded replies for later injection after releasing this guard.
    pub async fn lease(&self) -> RwLockReadGuard<'_, Option<ActiveRoute>> {
        self.workers.lease().await
    }

    pub async fn active_slot(&self) -> Option<usize> {
        self.lease().await.as_ref().map(ActiveRoute::slot)
    }

    /// Dropping preparation or the returned standby leaves the old session live.
    pub async fn prepare(&self, slot: usize) -> Result<Standby<'_, 'p>> {
        let transition = self.transition.try_lock()?;
        ensure!(!self.disconnected.load(Ordering::Acquire), "disconnected");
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
            next: ActiveRoute { slot, session, paths: vec![0] }, valid_until,
        })
    }

    pub async fn disconnect(&self) -> Result<()> {
        // Terminal for this owner. A pending standby must never reopen it.
        let mut current = timeout(WAIT, self.workers.active.write()).await?;
        self.disconnected.store(true, Ordering::Release);
        *current = None;
        Ok(())
    }
}

impl Standby<'_, '_> {
    /// Drain in-flight work before swapping. No await between final checks
    /// and publication, so cancellation cannot schedule a late cutover.
    pub async fn commit(self) -> Result<usize> {
        let mut current = timeout(WAIT, self.owner.workers.active.write()).await?;
        ensure!(!self.owner.disconnected.load(Ordering::Acquire), "disconnected");
        self.owner.verify()?;
        ensure!(Instant::now() < self.valid_until, "standby sample expired");
        let slot = self.next.slot;
        *current = Some(self.next);
        Ok(slot)
    }
}
