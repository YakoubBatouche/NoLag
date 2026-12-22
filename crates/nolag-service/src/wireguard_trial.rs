//! Offline WireGuard trial contract. No OS adapter or IPC command is registered.
use serde::Deserialize;
use std::net::{Ipv4Addr, SocketAddrV4};

pub const SCOPE: &str = "One destination, all applications and protocols";

/// Supplied independently by the trusted operator, never from the request.
/// The operator verifies endpoint ownership, peer key provenance and unused IPs.
pub struct Approval {
    pub relay_id: String,
    pub endpoint: SocketAddrV4,
    pub peer_public_key: [u8; 32],
    pub destination: Ipv4Addr,
    pub expires_at: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    relay_id: String,
    endpoint: SocketAddrV4,
    peer_public_key: [u8; 32],
    destination: String,
}

/// Opaque, non-serializable proof of a matching request. Does not authorize OS access.
pub struct Preview<'a>(&'a Approval);

impl Preview<'_> {
    pub fn destination(&self) -> Ipv4Addr {
        self.0.destination
    }
}

pub fn preview<'a>(input: &[u8], pin: &'a Approval, now: u64) -> Option<Preview<'a>> {
    if input.len() > 1024 || now >= pin.expires_at {
        return None;
    }
    let request: Request = serde_json::from_slice(input).ok()?;
    let ip = pin.endpoint.ip();
    let [a, b, c, _] = ip.octets();
    if a == 0 || a >= 224 || ip.is_private() || ip.is_loopback()
        || ip.is_link_local() || ip.is_documentation()
        || (a == 100 && (64..128).contains(&b))
        || (a == 198 && matches!(b, 18 | 19))
        || (a == 192 && matches!((b, c), (0, 0) | (88, 99)))
        || pin.endpoint.port() != 4434 || request.endpoint != pin.endpoint
        || pin.relay_id.is_empty() || pin.relay_id.len() > 64
        || !pin.relay_id.bytes().all(|v| v.is_ascii_alphanumeric() || v == b'-')
        || request.relay_id != pin.relay_id
        || pin.peer_public_key == [0; 32] || request.peer_public_key != pin.peer_public_key
        || !pin.destination.is_private()
        || request.destination != format!("{}/32", pin.destination)
    {
        return None;
    }
    Some(Preview(pin))
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Status {
    Disabled,
    Idle,
    Verified,
    CleanupRequired,
}

pub fn native_status() -> Status {
    Status::Disabled
}

/// Model only. A real adapter must own trial resources exclusively, bound
/// each operation and reconcile after crashes before it can be enabled.
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    trait Adapter {
        fn prepare(&mut self, plan: &Preview<'_>) -> bool;
        fn handshake_echo_and_routes_match(&self) -> bool;
        fn remove_owned_and_verify_baseline(&mut self) -> bool;
    }

    struct Trial<A: Adapter> {
        adapter: A,
        state: Status,
        expires_at: u64,
    }

    impl<A: Adapter> Trial<A> {
        fn start(&mut self, plan: &Preview<'_>, clock: impl Fn() -> u64) -> bool {
            if self.state != Status::Idle || clock() >= plan.0.expires_at {
                return false;
            }
            self.state = Status::CleanupRequired;
            self.expires_at = plan.0.expires_at;
            if self.adapter.prepare(plan)
                && self.adapter.handshake_echo_and_routes_match()
                && clock() < self.expires_at
            {
                self.state = Status::Verified;
                return true;
            }
            self.stop();
            false
        }

        fn reconcile(&mut self, now: u64) -> Status {
            if self.state == Status::Verified
                && (now >= self.expires_at || !self.adapter.handshake_echo_and_routes_match())
            {
                self.stop();
            }
            self.state
        }

        fn stop(&mut self) {
            if matches!(self.state, Status::Verified | Status::CleanupRequired) {
                self.state = Status::CleanupRequired;
                if self.adapter.remove_owned_and_verify_baseline() {
                    self.state = Status::Idle;
                }
            }
        }
    }

    #[derive(Default)]
    struct Fake {
        partial: bool,
        unhealthy: bool,
        stuck: bool,
        owned: bool,
        removals: usize,
    }

    impl Adapter for Fake {
        fn prepare(&mut self, _: &Preview<'_>) -> bool {
            self.owned = true;
            !self.partial
        }
        fn handshake_echo_and_routes_match(&self) -> bool {
            self.owned && !self.unhealthy
        }
        fn remove_owned_and_verify_baseline(&mut self) -> bool {
            self.removals += 1;
            self.owned = self.stuck;
            !self.owned
        }
    }

    // Parser inputs only. No socket is opened.
    fn fixture() -> (Approval, serde_json::Value) {
        let pin = Approval {
            relay_id: "trial".into(),
            endpoint: SocketAddrV4::new(Ipv4Addr::new(11, 12, 13, 14), 4434),
            peer_public_key: [7; 32],
            destination: Ipv4Addr::new(10, 77, 1, 2),
            expires_at: 50,
        };
        let request = json!({
            "relay_id": pin.relay_id,
            "endpoint": pin.endpoint,
            "peer_public_key": pin.peer_public_key,
            "destination": "10.77.1.2/32"
        });
        (pin, request)
    }

    fn trial() -> Trial<Fake> {
        Trial { adapter: Fake::default(), state: Status::Idle, expires_at: 0 }
    }

    #[test]
    fn strict_single_destination() {
        let (mut pin, req) = fixture();
        let valid = req.to_string();
        assert_eq!(native_status(), Status::Disabled);
        assert_eq!(preview(valid.as_bytes(), &pin, 1).unwrap().destination(), pin.destination);
        assert!(preview(valid.as_bytes(), &pin, 50).is_none());
        for extra in ["dns", "private_key", "routes", "process", "post_up"] {
            let mut bad = req.clone();
            bad[extra] = json!(true);
            assert!(preview(bad.to_string().as_bytes(), &pin, 1).is_none());
        }
        for value in ["0.0.0.0/0", "::/0", "10.77.1.2/24", "10.77.1.3/32",
                      "10.77.1.2/32,0.0.0.0/0", "10.77.1.2/32\nDNS=x"] {
            let mut bad = req.clone();
            bad["destination"] = json!(value);
            assert!(preview(bad.to_string().as_bytes(), &pin, 1).is_none());
        }
        pin.destination = Ipv4Addr::LOCALHOST;
        let mut bad = req;
        bad["destination"] = json!("127.0.0.1/32");
        assert!(preview(bad.to_string().as_bytes(), &pin, 1).is_none());
    }

    #[test]
    fn independent_identity_binding() {
        let (mut pin, mut req) = fixture();
        for (key, value) in [
            ("endpoint", json!("127.0.0.1:4434")),
            ("relay_id", json!("another")),
            ("peer_public_key", json!(vec![8; 32])),
        ] {
            let mut bad = req.clone();
            bad[key] = value;
            assert!(preview(bad.to_string().as_bytes(), &pin, 1).is_none());
        }
        pin.endpoint.set_port(22);
        req["endpoint"] = json!(pin.endpoint);
        assert!(preview(req.to_string().as_bytes(), &pin, 1).is_none());
    }

    #[test]
    fn expires_during_prepare_and_disabled_never_starts() {
        let (pin, req) = fixture();
        let plan = preview(req.to_string().as_bytes(), &pin, 1).unwrap();
        let mut t = trial();
        t.state = native_status();
        assert!(!t.start(&plan, || 1));
        assert!(!t.adapter.owned);
        t.state = Status::Idle;
        let ticks = std::cell::Cell::new(1);
        assert!(!t.start(&plan, || ticks.replace(50)));
        assert_eq!(t.state, Status::Idle);
        assert_eq!(t.adapter.removals, 1);
    }

    #[test]
    fn failed_cleanup_blocks_reuse() {
        let (pin, req) = fixture();
        let plan = preview(req.to_string().as_bytes(), &pin, 1).unwrap();
        let mut t = trial();
        t.adapter.partial = true;
        t.adapter.stuck = true;
        assert!(!t.start(&plan, || 1));
        assert_eq!(t.state, Status::CleanupRequired);
        assert!(!t.start(&plan, || 2));
        t.adapter.stuck = false;
        t.stop();
        t.stop();
        assert_eq!(t.adapter.removals, 2);
        assert_eq!(t.state, Status::Idle);
    }

    #[test]
    fn failure_expiry_and_stop_restore_baseline() {
        let (pin, req) = fixture();
        let plan = preview(req.to_string().as_bytes(), &pin, 1).unwrap();
        let mut t = trial();
        t.adapter.unhealthy = true;
        assert!(!t.start(&plan, || 1));
        assert!(!t.adapter.owned);
        t.adapter.unhealthy = false;
        assert!(t.start(&plan, || 2));
        assert!(!t.start(&plan, || 2));
        assert_eq!(t.reconcile(3), Status::Verified);
        t.adapter.unhealthy = true;
        assert_eq!(t.reconcile(4), Status::Idle);
        t.adapter.unhealthy = false;
        assert!(t.start(&plan, || 5));
        assert_eq!(t.reconcile(50), Status::Idle);
        assert!(!t.start(&plan, || 51));
        assert!(!t.adapter.owned);
    }
}
