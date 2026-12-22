//! Windows destination trial. The trusted host owns the protected config,
//! WireGuard service handle and baseline. No paths or keys come from UI input.
use super::{Adapter, Preview};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, Ordering};
use zeroize::Zeroizing;

#[derive(Clone, PartialEq, Eq)]
pub struct Binding {
    endpoint: SocketAddrV4,
    peer: [u8; 32],
    destination: Ipv4Addr,
    local: Ipv4Addr,
}

fn encode(key: &[u8; 32]) -> Zeroizing<String> {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Zeroizing::new(String::with_capacity(44));
    for chunk in key.chunks(3) {
        let a = chunk[0];
        let b = chunk[1];
        let c = chunk.get(2).copied().unwrap_or(0);
        for v in [a >> 2, (a & 3) << 4 | b >> 4, (b & 15) << 2 | c >> 6] {
            out.push(alphabet[v as usize] as char);
        }
        out.push(if chunk.len() == 3 { alphabet[(c & 63) as usize] as char } else { '=' });
    }
    out
}

impl Binding {
    /// The host generates the ephemeral secret and must never log the result.
    pub fn config(&self, secret: &Zeroizing<[u8; 32]>) -> Option<Zeroizing<String>> {
        if **secret == [0; 32] {
            return None;
        }
        let mut out = Zeroizing::new(String::with_capacity(320));
        out.push_str("[Interface]\nPrivateKey = ");
        out.push_str(&encode(secret));
        out.push_str(&format!("\nAddress = {}/32\n[Peer]\nPublicKey = {}\nEndpoint = {}\nAllowedIPs = {}/32\n",
            self.local, encode(&self.peer).as_str(), self.endpoint, self.destination));
        Some(out)
    }
}

/// Samples must be collected from the same owned interface and fresh challenge.
pub struct Evidence {
    pub peer: [u8; 32],
    pub endpoint: SocketAddrV4,
    pub allowed: Vec<(Ipv4Addr, u8)>,
    pub local: Ipv4Addr,
    pub dns_and_routes_isolated: bool,
    pub fresh_handshake: bool,
    pub nonce_matched: bool,
    pub before: (u64, u64),
    pub after: (u64, u64),
}

/// Only a service-owned implementation may stage a private, non-reparse
/// configuration, verify publisher and claim an exclusive tunnel service.
/// Failure after partial creation must remain recoverable by remove_owned.
pub trait WindowsHost {
    fn start_owned(&mut self, binding: &Binding, cancel: &AtomicBool) -> bool;
    fn inspect_owned(&self) -> Option<Evidence>;
    fn remove_owned(&mut self) -> bool;
}

pub struct WindowsAdapter<H> {
    host: H,
    local: Ipv4Addr,
    binding: Option<Binding>,
}

impl<H: WindowsHost> WindowsAdapter<H> {
    pub fn new(host: H, local: Ipv4Addr) -> Self {
        Self { host, local, binding: None }
    }
}

impl<H: WindowsHost> Adapter for WindowsAdapter<H> {
    fn prepare(&mut self, plan: &Preview<'_>, cancel: &AtomicBool) -> bool {
        if self.binding.is_some() || !self.local.is_private() || self.local == plan.destination()
            || cancel.load(Ordering::Acquire)
        {
            return false;
        }
        let binding = self.binding.insert(Binding {
            endpoint: plan.0.endpoint,
            peer: plan.0.peer_public_key,
            destination: plan.destination(),
            local: self.local,
        });
        self.host.start_owned(binding, cancel)
    }

    fn handshake_echo_and_routes_match(&self) -> bool {
        let Some(binding) = self.binding.as_ref() else { return false };
        let Some(e) = self.host.inspect_owned() else { return false };
        e.peer == binding.peer && e.endpoint == binding.endpoint
            && e.local == binding.local && e.allowed == [(binding.destination, 32)]
            && e.dns_and_routes_isolated && e.fresh_handshake && e.nonce_matched
            && e.after.0 > e.before.0 && e.after.1 > e.before.1
    }

    fn remove_owned_and_verify_baseline(&mut self) -> bool {
        if !self.host.remove_owned() {
            return false;
        }
        self.binding = None;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wireguard_trial::{Approval, Status, Trial};

    #[derive(Default)]
    struct Host(Option<Binding>, u8);
    impl WindowsHost for Host {
        fn start_owned(&mut self, b: &Binding, _: &AtomicBool) -> bool {
            self.0 = Some(b.clone());
            true
        }
        fn inspect_owned(&self) -> Option<Evidence> {
            let b = self.0.as_ref()?;
            Some(Evidence {
                peer: if self.1 == 1 { [0; 32] } else { b.peer },
                endpoint: b.endpoint,
                allowed: vec![(b.destination, if self.1 == 2 { 0 } else { 32 })],
                local: b.local,
                dns_and_routes_isolated: self.1 != 3,
                fresh_handshake: self.1 != 4,
                nonce_matched: self.1 != 5,
                before: (1, 1),
                after: (2, if self.1 == 6 { 1 } else { 2 }),
            })
        }
        fn remove_owned(&mut self) -> bool {
            self.0 = None;
            true
        }
    }

    #[test]
    fn bound_profile_and_live_evidence_required() {
        let pin = Approval {
            relay_id: "fixture".into(),
            endpoint: "192.0.2.1:4434".parse().unwrap(),
            peer_public_key: [1; 32],
            destination: Ipv4Addr::new(10, 0, 0, 2),
            expires_at: 20,
        };
        let local = Ipv4Addr::new(10, 0, 0, 3);
        let mut t = Trial::recover(WindowsAdapter::new(Host::default(), local));
        let cancel = AtomicBool::new(false);
        for fault in 1..=6 {
            assert!(t.connect(&Preview(&pin), || 1, &cancel));
            let b = t.adapter.binding.as_ref().unwrap();
            assert!(b.config(&Zeroizing::new([0; 32])).is_none());
            let profile = b.config(&Zeroizing::new([2; 32])).unwrap();
            assert_eq!(profile.lines().count(), 7);
            assert!(profile.ends_with("AllowedIPs = 10.0.0.2/32\n"));
            assert_eq!(encode(&[1; 32]).as_str(), "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=");
            t.adapter.host.1 = fault;
            assert_eq!(t.reconcile(2), Status::Idle);
            assert!(t.adapter.host.0.is_none());
            t.adapter.host.1 = 0;
        }
    }
}
