//! One-shot private echo, never a replacement for a League connection.
use super::{Binding, Receipt, ReservedService, ServiceHost, monitor::LiveMonitor};
use super::super::WindowsAdapter;
use crate::wireguard_trial::{preview, Approval, Status, Trial};
use std::{
    sync::{atomic::{AtomicBool, Ordering}, Arc, Mutex},
    thread, time::{SystemTime, UNIX_EPOCH},
};

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(u64::MAX, |v| v.as_secs())
}

type OwnedTrial = Trial<WindowsAdapter<ServiceHost<ReservedService, LiveMonitor>>>;

/// Only constructed after an independent installer validates the operator,
/// protected journal and exclusive ownership. No provision arrives over IPC.
pub struct Installed {
    approval: Approval,
    request: Vec<u8>,
    trial: OwnedTrial,
}

impl Installed {
    pub fn recover(approval: Approval, request: Vec<u8>, receipt: Receipt,
        monitor: LiveMonitor, start: bool) -> Option<Controller>
    {
        let t = if start { now() } else { 0 };
        let plan = preview(&request, &approval, t)?;
        let local = receipt.binding.local;
        let binding = Binding::approved(&plan, local, t)?;
        if binding != receipt.binding || !monitor.matches(&binding) { return None; }
        let cancel = monitor.cancel_flag();
        let timings = monitor.timings.clone();
        let relay_id = approval.relay_id.clone();
        let host = ServiceHost::open(receipt, monitor)?;
        let mut trial = Trial::recover(WindowsAdapter::new(host, local));
        let state = trial.reconcile(t);
        let state = if !start && state == Status::Idle { Status::Cancelled } else { state };
        let installed = Self { approval, request, trial };
        let mut controller = Controller::new(Box::new(installed), state, cancel);
        controller.echo = Some((relay_id, timings));
        Some(controller)
    }
}

trait Operation: Send {
    fn run(&mut self, cancel: &AtomicBool) -> bool;
    fn cleanup(&mut self) -> bool;
    fn valid(&self) -> bool;
}

impl Operation for Installed {
    fn run(&mut self, cancel: &AtomicBool) -> bool {
        let Some(plan) = preview(&self.request, &self.approval, now()) else { return false };
        self.trial.connect(&plan, now, cancel)
    }
    fn cleanup(&mut self) -> bool { self.trial.stop() == Status::Idle }
    fn valid(&self) -> bool { now() < self.approval.expires_at }
}

struct Slot {
    state: Status,
    operation: Option<Box<dyn Operation>>,
    running: bool,
}

type Window = Arc<std::sync::OnceLock<(u64, [u64; 10])>>;

pub struct Controller {
    pub(crate) destination: Option<String>,
    traffic: Arc<Mutex<Option<[u64;2]>>>,
    active: Arc<AtomicBool>,
    echo: Option<(String, Window)>,
    slot: Arc<Mutex<Slot>>,
    cancel: Arc<AtomicBool>,
}

impl Default for Controller {
    fn default() -> Self {
        Self {
            destination: None, traffic: Arc::default(), active: Arc::default(), echo: None,
            slot: Arc::new(Mutex::new(Slot {
                state: Status::Disabled, operation: None, running: false,
            })),
            cancel: Arc::new(AtomicBool::new(false)),
        }
    }
}

impl Controller {
    pub(super) fn blocked() -> Self {
        let c = Self::default();
        c.slot.lock().unwrap().state = Status::CleanupRequired;
        c
    }
    fn new(op: Box<dyn Operation>, state: Status, cancel: Arc<AtomicBool>) -> Self {
        Self { destination: None, traffic: Arc::default(), active: Arc::default(), echo: None, slot: Arc::new(Mutex::new(Slot { state, operation: Some(op), running: false })), cancel }
    }

    pub fn verified_bytes(&self)->Option<[u64;2]> {
        if self.status()!=Status::Verified {return None;}
        *self.traffic.lock().ok()?
    }

    pub fn completed_echo(&self) -> Option<crate::protocol::PrivateEcho> {
        if self.status() != Status::Completed { return None; }
        let (relay_id, timings) = self.echo.as_ref()?;
        let &(sampled_at, rtt_us) = timings.get()?;
        Some(crate::protocol::PrivateEcho { relay_id: relay_id.clone(), sampled_at, rtt_us })
    }

    pub fn status(&self) -> Status {
        let Ok(s) = self.slot.lock() else { return Status::CleanupRequired };
        if s.state == Status::Idle && !s.operation.as_ref().is_some_and(|op| op.valid()) {
            return Status::Disabled;
        }
        if s.state==Status::Preparing && self.active.load(Ordering::Acquire) {
            return Status::Verified;
        }
        s.state
    }

    pub fn busy(&self) -> bool {
        matches!(self.status(), Status::Preparing | Status::Stopping | Status::CleanupRequired | Status::Verified)
    }

    pub fn request(&self, start: bool) -> bool {
        let Ok(mut s) = self.slot.lock() else { return false };
        if !start && s.running {
            self.cancel.store(true, Ordering::Release);
            s.state = Status::Stopping;
            return true;
        }
        if s.running || (start && s.state != Status::Idle)
            || (!start && s.state != Status::CleanupRequired)
            || !s.operation.as_ref().is_some_and(|op| !start || op.valid())
        {
            return false;
        }
        let slot = self.slot.clone();
        let cancel = self.cancel.clone();
        cancel.store(!start, Ordering::Release);
        let old = s.state;
        s.state = if start { Status::Preparing } else { Status::Stopping };
        s.running = true;
        let worker = thread::Builder::new().spawn(move || {
            let mut op = slot.lock().unwrap().operation.take().unwrap();
            let success = start && !cancel.load(Ordering::Acquire)
                && std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| op.run(&cancel))).unwrap_or(false);
            let clean = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| op.cleanup())).unwrap_or(false);
            let mut s = slot.lock().unwrap();
            s.running = false;
            s.state = if !clean {
                s.operation = Some(op);
                Status::CleanupRequired
            } else if cancel.load(Ordering::Acquire) {
                Status::Cancelled
            } else if success {
                Status::Completed
            } else {
                Status::Failed
            };
        });
        if worker.is_err() {
            s.state = old;
            s.running = false;
            return false;
        }
        true
    }
}

impl Drop for Controller {
    fn drop(&mut self) { self.cancel.store(true, Ordering::Release); }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    struct Fixture { wait: bool, success: bool, stuck: bool }
    impl Operation for Fixture {
        fn run(&mut self, cancel: &AtomicBool) -> bool {
            let start = Instant::now();
            while self.wait && !cancel.load(Ordering::Acquire) && start.elapsed() < Duration::from_secs(2) {
                thread::yield_now();
            }
            self.success
        }
        fn cleanup(&mut self) -> bool { !std::mem::take(&mut self.stuck) }
        fn valid(&self) -> bool { true }
    }
    fn wait(c: &Controller, state: Status) {
        let t = Instant::now();
        while c.status() != state && t.elapsed() < Duration::from_secs(3) {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(c.status(), state);
    }
    #[test]
    fn single_use_cancellation_and_recovery() {
        assert!(!Controller::default().request(true));
        for result in [Status::Completed, Status::Failed, Status::Cancelled, Status::CleanupRequired] {
            let op = Fixture { wait: result == Status::Cancelled, success: result != Status::Failed,
                stuck: result == Status::CleanupRequired };
            let c = Controller::new(Box::new(op), Status::Idle, Arc::new(AtomicBool::new(false)));
            assert!(c.request(true));
            assert!(!c.request(true));
            if result == Status::Cancelled { assert!(c.request(false)); }
            wait(&c, result);
            if result == Status::CleanupRequired {
                assert!(c.request(false));
                wait(&c, Status::Cancelled);
            }
            assert!(!c.request(true));
        }
    }
}

#[test]
fn publish_echo_only_after_verified_teardown() {
    let mut c = Controller::default();
    *c.traffic.lock().unwrap()=Some([10,20]);
    assert_eq!(c.verified_bytes(),None);
    c.slot.lock().unwrap().state=Status::Verified;
    assert_eq!(c.verified_bytes(),Some([10,20]));
    c.slot.lock().unwrap().state=Status::Stopping;
    assert_eq!(c.verified_bytes(),None);
    let window = Window::default();
    c.echo = Some(("test".into(), window.clone()));
    window.set((123, [65000; 10])).unwrap();
    for state in [Status::Failed, Status::CleanupRequired, Status::Preparing, Status::Cancelled] {
        c.slot.lock().unwrap().state = state;
        assert!(c.completed_echo().is_none());
    }
    c.slot.lock().unwrap().state = Status::Completed;
    let sample = c.completed_echo().unwrap();
    assert_eq!(sample.sampled_at, 123);
    assert_eq!(sample.rtt_us, [65000; 10]);
}

struct League {
    traffic: Arc<Mutex<Option<[u64;2]>>>,
    active: Arc<AtomicBool>,
    bytes: Vec<u8>,
    client: String,
    host: ServiceHost<ReservedService, LiveMonitor>,
}

impl Operation for League {
    fn valid(&self) -> bool {
        crate::league_profile::approved(&self.bytes).is_some() && !self.client.is_empty()
    }
    fn run(&mut self,cancel:&AtomicBool)->bool {
        let Some(profile)=crate::league_profile::approved(&self.bytes) else {return false};
        let _held=if profile.manual.is_some(){
            let Some(file)=super::guard::arm(&self.bytes,&profile) else{return false};
            Some(file)
        }else{None};
        super::game::run(&self.bytes,&self.client,&mut self.host,cancel,&self.active,&self.traffic,|target,port|{
            if profile.manual.is_some(){super::guard::held(&self.bytes);}
            target==profile.target && port==profile.client_port &&
                super::monitor::league_socket(profile.pid,port,profile.manual.as_ref().map(|m|m.path.as_str()))
        })==super::game::Outcome::Completed
    }
    fn cleanup(&mut self)->bool {
        use super::super::WindowsHost;
        self.host.remove_owned() && super::guard::release(&self.bytes)
    }
}

pub(super) fn league(bytes:Vec<u8>,client:String,receipt:Receipt,monitor:LiveMonitor,fresh:bool)
    ->Option<Controller> {
    let host=ServiceHost::open(receipt,monitor)?;
    let active=Arc::default();
    let traffic=Arc::default();
    let destination=crate::league_profile::recovery(&bytes)?.target.to_string();
    let mut op=League{traffic:Arc::clone(&traffic),bytes,client,host,active:Arc::clone(&active)};
    let state=if !op.cleanup() {Status::CleanupRequired}
        else if fresh && op.valid() {Status::Idle} else {Status::Cancelled};
    let mut controller=Controller::new(Box::new(op),state,Arc::default());
    controller.destination=Some(destination);
    controller.traffic=traffic;
    controller.active=active;
    Some(controller)
}
