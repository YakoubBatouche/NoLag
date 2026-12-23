//! Service-side host for one installer-reserved, demand-start tunnel.
//! No installation, service creation, shell execution or IPC-provided paths.
use super::{Binding, Evidence, WindowsHost, TUNNEL_NAME};
use sha2::{Digest, Sha256};
use std::{
    fs::File, io::{self, Read}, net::Ipv6Addr, os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::Path, sync::{atomic::{AtomicBool, Ordering}, Arc},
    thread, time::{Duration, Instant},
};
use windows_service::{
    service::{Service, ServiceAccess, ServiceStartType, ServiceState, ServiceType},
    service_manager::{ServiceManager, ServiceManagerAccess},
};
use zeroize::Zeroizing;

const SERVICE: &str = r"WireGuardTunnel$NoLagPrivateTrial";
const EXE: &str = r"C:\Program Files\WireGuard\wireguard.exe";
const PROFILE: &str = r"C:\Program Files\NoLag Private Trial\Private\NoLagPrivateTrial.conf.dpapi";
const COMMAND: &str = r#""C:\Program Files\WireGuard\wireguard.exe" /tunnelservice "C:\Program Files\NoLag Private Trial\Private\NoLagPrivateTrial.conf.dpapi""#;

/// Issued by the trusted LocalSystem provisioning step only. The executable
/// digest comes from an independently verified, signed distribution.
pub struct Receipt {
    binding: Binding,
    executable: [u8; 32],
    profile: [u8; 32],
}

impl Binding {
    pub fn issue(&self, secret: &Zeroizing<[u8; 32]>, executable: [u8; 32])
        -> io::Result<(Receipt, Vec<u8>)>
    {
        if executable == [0; 32] { return Err(io::ErrorKind::InvalidInput.into()); }
        let encrypted = self.protected_config(secret)?;
        let profile = Sha256::digest(&encrypted).into();
        Ok((Receipt { binding: self.clone(), executable, profile }, encrypted))
    }
}

impl Receipt {
    /// Only the trusted provisioner may persist the result in its protected
    /// store. This digest is not a signature or a substitute for access control.
    pub fn record(&self) -> [u8; 96] {
        let mut data = [0; 96];
        data[..32].copy_from_slice(&self.executable);
        data[32..64].copy_from_slice(&self.profile);
        let mut hash = Sha256::new();
        hash.update(b"NoLag trial receipt v1");
        hash.update(&data[..64]);
        hash.update(self.binding.local.octets());
        hash.update(self.binding.destination.octets());
        hash.update(self.binding.endpoint.ip().octets());
        hash.update(self.binding.endpoint.port().to_be_bytes());
        hash.update(self.binding.peer);
        data[64..].copy_from_slice(&hash.finalize());
        data
    }

    /// Only for a record loaded from the SYSTEM-only store, never IPC.
    pub fn restore(binding: Binding, record: &[u8; 96]) -> Option<Self> {
        let candidate = Self {
            binding,
            executable: record[..32].try_into().ok()?,
            profile: record[32..64].try_into().ok()?,
        };
        (candidate.executable != [0; 32] && candidate.profile != [0; 32]
            && candidate.record() == *record).then_some(candidate)
    }
}

impl Binding {
    pub fn approved(plan: &super::super::Preview<'_>, local: std::net::Ipv4Addr, now: u64)
        -> Option<Self>
    {
        if !local.is_private() || local == plan.destination() || now >= plan.0.expires_at {
            return None;
        }
        Some(Self { local, destination: plan.destination(),
            endpoint: plan.0.endpoint, peer: plan.0.peer_public_key })
    }
}

fn pinned(path: &Path, expected: [u8; 32], limit: u64) -> Option<File> {
    for part in path.ancestors().skip(1) {
        let meta = part.symlink_metadata().ok()?;
        if !meta.is_dir() || meta.file_attributes() & 0x400 != 0 { return None; }
    }
    // Share read only. Hold both file handles until the service is stopped.
    let file = File::options().read(true).share_mode(1).custom_flags(0x0020_0000)
        .open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.file_attributes() & 0x400 != 0 || meta.len() > limit {
        return None;
    }
    let mut hash = Sha256::new();
    io::copy(&mut (&file).take(limit + 1), &mut hash).ok()?;
    let actual: [u8; 32] = hash.finalize().into();
    (actual == expected).then_some(file)
}

pub trait Control: Send + Sync + 'static {
    fn state(&self) -> Option<ServiceState>;
    fn start(&self) -> bool;
    fn stop(&self) -> bool;
}

pub struct ReservedService {
    _pins: [File; 2],
}

impl ReservedService {
    fn open(receipt: &Receipt) -> Option<Self> {
        let pins = [
            pinned(Path::new(EXE), receipt.executable, 64 << 20)?,
            pinned(Path::new(PROFILE), receipt.profile, 4096)?,
        ];
        let result = Self { _pins: pins };
        result.checked()?;
        Some(result)
    }

    fn checked(&self) -> Option<Service> {
        let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).ok()?;
        let access = ServiceAccess::QUERY_CONFIG | ServiceAccess::QUERY_STATUS
            | ServiceAccess::START | ServiceAccess::STOP;
        let service = manager.open_service(SERVICE, access).ok()?;
        let c = service.query_config().ok()?;
        (c.service_type == ServiceType::OWN_PROCESS && c.start_type == ServiceStartType::OnDemand
            && c.account_name.as_deref() == Some(std::ffi::OsStr::new("LocalSystem"))
            && c.executable_path.as_os_str() == std::ffi::OsStr::new(COMMAND)
            && SERVICE.strip_prefix("WireGuardTunnel$") == Some(TUNNEL_NAME)).then_some(service)
    }
}

impl Control for ReservedService {
    fn state(&self) -> Option<ServiceState> {
        Some(self.checked()?.query_status().ok()?.current_state)
    }
    fn start(&self) -> bool {
        let Some(s) = self.checked() else { return false };
        s.query_status().is_ok_and(|v| v.current_state == ServiceState::Stopped) && s.start::<&str>(&[]).is_ok()
    }
    fn stop(&self) -> bool {
        let Some(s) = self.checked() else { return false };
        s.query_status().is_ok_and(|v| v.current_state == ServiceState::Running) && s.stop().is_ok()
    }
}

pub struct Isolation {
    pub index: u32,
    pub dns_index: u32,
    pub dns_v4: Vec<std::net::Ipv4Addr>,
    pub dns_v6: Vec<Ipv6Addr>,
    pub configured: bool,
    pub routes_v6: Vec<(Ipv6Addr, u8)>,
    pub baseline_unchanged: bool,
    pub selected_host_only: bool,
}

impl Isolation {
    fn safe(&self) -> bool {
        let defaults = [1, 2, 3].map(|n| Ipv6Addr::new(0xfec0, 0, 0, 0xffff, 0, 0, 0, n));
        self.index != 0 && self.dns_index == self.index && self.dns_v4.is_empty()
            && !self.configured && (self.dns_v6.is_empty() || self.dns_v6 == defaults)
            && self.routes_v6.iter().all(|(ip, len)| {
                (ip.segments()[0] == 0xfe80 && matches!(*len, 64 | 128))
                    || (*ip == Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0) && *len == 8)
            })
            && self.baseline_unchanged && self.selected_host_only
    }
}

/// Must sample both DNS families for the selected interface, fail on missing
/// data and compare against the operator's protected pre-start baseline.
pub trait Monitor {
    fn restored(&self) -> bool;
    fn isolation(&self) -> Option<Isolation>;
    fn challenge(&self, binding: &Binding) -> Option<Evidence>;
}

pub struct ServiceHost<C, M> {
    control: Arc<C>,
    monitor: M,
    receipt: Receipt,
    pending: Option<thread::JoinHandle<bool>>,
    budget: Duration,
}

impl<M: Monitor> ServiceHost<ReservedService, M> {
    pub fn open(receipt: Receipt, monitor: M) -> Option<Self> {
        let control = Arc::new(ReservedService::open(&receipt)?);
        Some(Self { control, monitor, receipt, pending: None, budget: Duration::from_secs(8) })
    }
}
impl<C: Control, M: Monitor> ServiceHost<C, M> {
    // SCM can block even while starting an unrelated service. Keep the
    // handle until completion and reject reuse while a command is in flight.
    fn transition(&mut self, start: bool, cancel: &AtomicBool) -> bool {
        let deadline = Instant::now() + self.budget;
        let mut issued = false;
        let aborted = Arc::new(AtomicBool::new(false));
        while Instant::now() < deadline && !cancel.load(Ordering::Acquire) {
            if self.pending.as_ref().is_some_and(|p| p.is_finished()) {
                let completed = self.pending.take().unwrap().join().ok() == Some(true);
                if issued {
                    return completed && (start || self.monitor.restored());
                }
            }
            if self.pending.is_none() {
                let control = Arc::clone(&self.control);
                let stop_requested = aborted.clone();
                self.pending = thread::Builder::new().spawn(move || {
                    let mut sent = false;
                    while Instant::now() < deadline {
                        let Some(state) = control.state() else { return false };
                        if Instant::now() >= deadline { return false; }
                        match (start, state) {
                            (true, ServiceState::Running) => return sent,
                            (false, ServiceState::Stopped) => return true,
                            (true, ServiceState::Stopped) if !sent => {
                                if stop_requested.load(Ordering::Acquire) || !control.start() { return false; }
                                sent = true;
                            }
                            (false, ServiceState::Running) if !sent => {
                                if !control.stop() { return false; }
                                sent = true;
                            }
                            _ => (),
                        }
                        thread::sleep(Duration::from_millis(20));
                    }
                    false
                }).ok();
                if self.pending.is_none() { return false; }
                issued = true;
            }
            thread::sleep(Duration::from_millis(20));
        }
        aborted.store(true, Ordering::Release);
        false
    }
}

impl<C: Control, M: Monitor> WindowsHost for ServiceHost<C, M> {
    fn start_owned(&mut self, binding: &Binding, cancel: &AtomicBool) -> bool {
        self.pending.is_none() && self.receipt.binding == *binding
            && self.monitor.restored() && self.transition(true, cancel)
    }

    fn inspect_owned(&self) -> Option<Evidence> {
        if self.pending.is_some() || self.control.state()? != ServiceState::Running {
            return None;
        }
        let before = self.monitor.isolation()?;
        if !before.safe() { return None; }
        let e = self.monitor.challenge(&self.receipt.binding)?;
        let after = self.monitor.isolation()?;
        (after.safe() && after.index == before.index
            && self.control.state()? == ServiceState::Running).then_some(e)
    }

    fn remove_owned(&mut self) -> bool {
        self.transition(false, &AtomicBool::new(false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    struct Machine(AtomicBool, AtomicUsize);
    impl Control for Machine {
        fn state(&self) -> Option<ServiceState> {
            Some(if self.0.load(Ordering::Acquire) { ServiceState::Running } else { ServiceState::Stopped })
        }
        fn start(&self) -> bool {
            self.1.fetch_add(1, Ordering::Release);
            self.0.store(true, Ordering::Release);
            true
        }
        fn stop(&self) -> bool {
            self.0.store(false, Ordering::Release);
            true
        }
    }

    struct Checks(bool);
    impl Monitor for Checks {
        fn restored(&self) -> bool { self.0 }
        fn isolation(&self) -> Option<Isolation> {
            Some(Isolation {
                index: 3, dns_index: 3, dns_v4: vec![], configured: false,
                dns_v6: (1..=3).map(|n| Ipv6Addr::new(0xfec0,0,0,0xffff,0,0,0,n)).collect(),
                routes_v6: vec![("fe80::".parse().unwrap(),64),("ff00::".parse().unwrap(),8)],
                baseline_unchanged: true, selected_host_only: true,
            })
        }
        fn challenge(&self, _: &Binding) -> Option<Evidence> { None }
    }

    #[test]
    fn family_specific_dns_and_route_checks() {
        let fresh = || Checks(true).isolation().unwrap();
        assert!(fresh().safe());
        assert!(!Isolation { configured: true, ..fresh() }.safe());
        assert!(!Isolation { dns_index: 4, ..fresh() }.safe());
        assert!(!Isolation { dns_v6: vec![Ipv6Addr::LOCALHOST], ..fresh() }.safe());
        assert!(!Isolation { dns_v4: vec![std::net::Ipv4Addr::LOCALHOST], ..fresh() }.safe());
        assert!(!Isolation { routes_v6: vec![(Ipv6Addr::UNSPECIFIED,0)], ..fresh() }.safe());
        assert!(!Isolation { baseline_unchanged: false, ..fresh() }.safe());
        assert!(!Isolation { selected_host_only: false, ..fresh() }.safe());
    }

    #[test]
    fn reserved_host_recovers_and_rejects_wrong_profile_or_pending_start() {
        let mut b = Binding {
            endpoint: "192.0.2.1:4434".parse().unwrap(), peer: [1;32],
            destination: "10.0.0.2".parse().unwrap(), local: "10.0.0.3".parse().unwrap(),
        };
        let (receipt, bytes) = b.issue(&Zeroizing::new([2;32]), [3;32]).unwrap();
        assert_eq!(receipt.profile.as_slice(), &Sha256::digest(bytes)[..]);
        let mut record = receipt.record();
        let receipt = Receipt::restore(b.clone(), &record).unwrap();
        record[0] ^= 1;
        assert!(Receipt::restore(b.clone(), &record).is_none());
        record[0] ^= 1;
        let mut other = b.clone();
        other.peer[0] ^= 1;
        assert!(Receipt::restore(other, &record).is_none());
        let control = Arc::new(Machine(AtomicBool::new(true), AtomicUsize::new(0)));
        let mut host = ServiceHost {
            control: control.clone(), monitor: Checks(true), receipt,
            pending: None, budget: Duration::from_secs(2),
        };
        assert!(host.remove_owned());
        assert!(!host.start_owned(&b, &AtomicBool::new(true)));
        let cancel = AtomicBool::new(false);
        b.peer[0] = 2;
        assert!(!host.start_owned(&b, &cancel));
        b.peer[0] = 1;
        assert!(host.start_owned(&b, &cancel));
        assert!(host.inspect_owned().is_none());
        assert!(host.remove_owned());
        host.monitor.0 = false;
        assert!(!host.remove_owned());
        host.monitor.0 = true;
        let (tx, rx) = std::sync::mpsc::channel();
        let late = control.clone();
        host.pending = Some(thread::spawn(move || {
            rx.recv_timeout(Duration::from_secs(3)).is_ok() && late.start()
        }));
        host.budget = Duration::from_millis(10);
        assert!(!host.remove_owned());
        assert!(!host.start_owned(&b, &cancel));
        tx.send(()).unwrap();
        host.budget = Duration::from_secs(2);
        assert!(host.remove_owned());
        assert_eq!(control.state(), Some(ServiceState::Stopped));
        assert_eq!(control.1.load(Ordering::Acquire), 2);
    }
}
pub mod monitor;
pub mod control;
pub mod provision;

pub mod game;
mod guard;
