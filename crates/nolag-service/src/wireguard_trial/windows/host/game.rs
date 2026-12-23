//! One-use service-side run. No UDP generation. An independent installer
//! watchdog must retain recovery ownership until restoration is confirmed.
use super::{Binding, Monitor, ReservedService, ServiceHost, WindowsHost,
    monitor::LiveMonitor, Control};
use crate::league_profile::Profile;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use windows_service::service::ServiceState;

#[derive(Debug, PartialEq)]
pub enum Outcome { Rejected, Interrupted, Completed, RecoveryRequired }

impl Profile {
    pub(super) fn binding(&self) -> Binding {
        Binding {
            local: std::net::Ipv4Addr::new(10,77,1,3),
            endpoint: self.relay,
            peer: self.server_key,
            destination: *self.target.ip(),
        }
    }
}

fn guarded<H: WindowsHost>(host: &mut H, b: &Binding, cancel: &AtomicBool,
                          active: impl FnOnce(&H) -> bool) -> Outcome {
    if cancel.load(Ordering::Acquire) { return Outcome::Rejected; }
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        host.start_owned(b, cancel) && !cancel.load(Ordering::Acquire) && active(host)
    }));
    if !host.remove_owned() { return Outcome::RecoveryRequired; }
    if result.unwrap_or(false) && !cancel.load(Ordering::Acquire) {
        Outcome::Completed
    } else { Outcome::Interrupted }
}

fn clock() -> Option<u64> {
    Some(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs())
}

/// Only the protected service provisioner can create the receipt and monitor.
/// The trusted observation callback must reject process, socket or endpoint drift.
pub(super) fn run(bytes: &[u8], client:&str, host:&mut ServiceHost<ReservedService,LiveMonitor>, cancel: &AtomicBool,
    active:&AtomicBool, traffic:&std::sync::Mutex<Option<[u64;2]>>, observed: impl Fn(std::net::SocketAddrV4, u16) -> bool) -> Outcome {
    let Some(p) = crate::league_profile::approved(bytes) else { return Outcome::Rejected };
    let binding = p.binding();
    if !host.monitor.matches(&binding) || host.receipt.binding != binding
        || !observed(p.target,p.client_port) { return Outcome::Rejected; }

    if host.control.state()!=Some(ServiceState::Stopped) {return Outcome::RecoveryRequired;}
    let Some(start)=clock() else {return Outcome::Rejected};
    if start.saturating_add(630) >= p.expires_at {return Outcome::Rejected;}
    let begin = Instant::now();
    let outcome=guarded(host,&binding,cancel,|h| {
        let mut index = None;
        let mut first = None;
        let mut last = (0,0);
        let mut progress = begin;
        loop {
            if cancel.load(Ordering::Acquire) || begin.elapsed() >= Duration::from_secs(630)
                || !clock().is_some_and(|t| (start..p.expires_at).contains(&t))
                || !observed(p.target,p.client_port)
                || h.control.state()!=Some(ServiceState::Running) {return false;}
            let Some(isolation) = h.monitor.isolation() else {return false};
            if !isolation.safe() || *index.get_or_insert(isolation.index)!=isolation.index {return false;}
            if let Some(pair) = h.monitor.game_counters(start,client) {
                if pair.0<last.0 || pair.1<last.1 {return false;}
                if pair.0>last.0 && pair.1>last.1 {
                    progress=Instant::now();
                    last=pair;
                    *traffic.lock().unwrap()=Some([pair.0,pair.1]);
                    active.store(true,Ordering::Release);
                    if first.get_or_insert(progress).elapsed() >= Duration::from_secs(600) {
                        return clock().is_some_and(|t| t<p.expires_at) && observed(p.target,p.client_port);
                    }
                }
            } else if first.is_some() {return false;}
            if progress.elapsed()>Duration::from_secs(15) {return false;}
            std::thread::sleep(Duration::from_millis(250));
        }
    });
    active.store(false,Ordering::Release);
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fake(bool,bool,usize);
    impl WindowsHost for Fake {
        fn start_owned(&mut self,_:&Binding,_:&AtomicBool)->bool {self.0}
        fn inspect_owned(&self)->Option<super::super::Evidence>{panic!("No echo")}
        fn remove_owned(&mut self)->bool {self.2+=1;self.1}
    }
    #[test]
    fn league_rollback(){
        let b=Binding{local:[10,77,1,3].into(),destination:[11,12,13,14].into(),
            peer:[2;32],endpoint:std::net::SocketAddrV4::new([11,12,13,15].into(),4434)};
        for (start,run,clean,out) in [(false,true,true,Outcome::Interrupted),
            (true,false,true,Outcome::Interrupted),(true,true,false,Outcome::RecoveryRequired),
            (true,true,true,Outcome::Completed)] {
            let mut host=Fake(start,clean,0);
            assert_eq!(guarded(&mut host,&b,&AtomicBool::new(false), |_|run),out);
            assert_eq!(host.2,1);
        }
        let mut f=Fake(true,true,0);
        let cancel=AtomicBool::new(false);
        assert_eq!(guarded(&mut f,&b,&cancel,|_|{cancel.store(true,Ordering::Release);true}),Outcome::Interrupted);
        assert_eq!(guarded(&mut f,&b,&cancel,|_|true),Outcome::Rejected);
        assert_eq!(f.2,1);
    }
}