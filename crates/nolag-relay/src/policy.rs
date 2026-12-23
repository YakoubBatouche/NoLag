use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortRange { pub start: u16, pub end: u16 }

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayPolicyFile {
    pub allowed_destinations: Vec<String>,
    pub allowed_udp_ports: Vec<PortRange>,
    #[serde(default)]
    pub session_destinations_only: bool,
}

#[derive(Debug, Clone)]
pub struct RelayPolicy {
    allowed_destinations: Vec<IpNet>,
    allowed_udp_ports: Vec<PortRange>,
    allow_non_public_destinations: bool,
    session_destinations_only: bool,
}

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("failed to read relay policy: {0}")]
    Read(#[from] std::io::Error),
    #[error("invalid relay policy JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("allowedDestinations must contain at least one CIDR")]
    EmptyDestinations,
    #[error("allowedUdpPorts must contain at least one UDP port range")]
    EmptyPorts,
    #[error("invalid destination CIDR: {0}")]
    InvalidCidr(String),
    #[error("default-route destination CIDR is not permitted: {0}")]
    DefaultRouteCidr(String),
    #[error("invalid UDP port range {start}-{end}")]
    InvalidPortRange { start: u16, end: u16 },
}

impl RelayPolicy {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, PolicyError> {
        Self::from_json(&std::fs::read_to_string(path)?)
    }

    pub fn from_json(text: &str) -> Result<Self, PolicyError> {
        Self::try_from(serde_json::from_str::<RelayPolicyFile>(text)?)
    }

    /// Test-only policy constructor for local loopback integration tests. This bypass is
    /// compiled only into unit tests and is never reachable from the relay binary.
    #[cfg(test)]
    pub(crate) fn allow_loopback_for_test(port: u16) -> Self {
        Self {
            allowed_destinations: vec!["127.0.0.0/8".parse().expect("valid test CIDR")],
            allowed_udp_ports: vec![PortRange { start: port, end: port }],
            allow_non_public_destinations: true,
            session_destinations_only: false,
        }
    }

    pub fn authorize_udp(&self, destination: IpAddr, port: u16) -> bool {
        if !self.allow_non_public_destinations && is_forbidden_destination(destination) { return false; }
        self.allowed_destinations.iter().any(|network| network.contains(&destination))
            && self.allowed_udp_ports.iter().any(|range| port >= range.start && port <= range.end)
    }

    /// Prefer a signed session's exact UDP endpoint grants. In session-only mode,
    /// unprovisioned and legacy v1 sessions are denied rather than falling back globally.
    pub fn authorize_session_udp(
        &self,
        session_destinations: &[SocketAddr],
        destination: IpAddr,
        port: u16,
    ) -> bool {
        if !session_destinations.is_empty() {
            return !is_forbidden_destination(destination)
                && session_destinations.contains(&SocketAddr::new(destination, port));
        }
        if self.session_destinations_only {
            return false;
        }
        self.authorize_udp(destination, port)
    }
}

impl TryFrom<RelayPolicyFile> for RelayPolicy {
    type Error = PolicyError;

    fn try_from(file: RelayPolicyFile) -> Result<Self, Self::Error> {
        if !file.session_destinations_only && file.allowed_destinations.is_empty() {
            return Err(PolicyError::EmptyDestinations);
        }
        if !file.session_destinations_only && file.allowed_udp_ports.is_empty() {
            return Err(PolicyError::EmptyPorts);
        }
        let mut allowed_destinations = Vec::with_capacity(file.allowed_destinations.len());
        for cidr in file.allowed_destinations {
            if cidr == "PROFILE_DISCOVERY_REQUIRED" { return Err(PolicyError::InvalidCidr(cidr)); }
            let network: IpNet = cidr.parse().map_err(|_| PolicyError::InvalidCidr(cidr.clone()))?;
            if network.prefix_len() == 0 {
                return Err(PolicyError::DefaultRouteCidr(cidr));
            }
            allowed_destinations.push(network);
        }
        for range in &file.allowed_udp_ports {
            if range.start == 0 || range.end == 0 || range.start > range.end
                || (range.start == 1 && range.end == u16::MAX)
            {
                return Err(PolicyError::InvalidPortRange { start: range.start, end: range.end });
            }
        }
        Ok(Self {
            allowed_destinations,
            allowed_udp_ports: file.allowed_udp_ports,
            allow_non_public_destinations: false,
            session_destinations_only: file.session_destinations_only,
        })
    }
}

fn is_forbidden_destination(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            let shared = octets[0] == 100 && (64..=127).contains(&octets[1]);
            let protocol_assignments = octets[0] == 192 && octets[1] == 0 && octets[2] == 0;
            ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_broadcast()
                || ip.is_multicast() || ip.is_unspecified() || shared || protocol_assignments || octets[0] == 0
        }
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            let unique_local = (segments[0] & 0xfe00) == 0xfc00;
            let site_local = (segments[0] & 0xffc0) == 0xfec0;
            unique_local || site_local || ip.is_loopback() || ip.is_multicast() || ip.is_unspecified()
                || (segments[0] & 0xffc0) == 0xfe80
                || ip.to_ipv4_mapped().is_some_and(|v4| is_forbidden_destination(IpAddr::V4(v4)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_only_configured_public_destinations_and_ports() {
        let policy = RelayPolicy::from_json(r#"{"allowedDestinations":["203.0.113.0/24","2001:db8:100::/48"],"allowedUdpPorts":[{"start":27000,"end":27100}]}"#).unwrap();
        assert!(policy.authorize_udp("203.0.113.10".parse().unwrap(), 27015));
        assert!(!policy.authorize_udp("203.0.113.10".parse().unwrap(), 22));
        assert!(!policy.authorize_udp("198.51.100.10".parse().unwrap(), 27015));
        assert!(policy.authorize_udp("2001:db8:100::10".parse().unwrap(), 27015));
    }

    #[test]
    fn private_loopback_and_multicast_are_never_authorized() {
        let policy = RelayPolicy::from_json(
            r#"{"allowedDestinations":["127.0.0.0/8","10.0.0.0/8","169.254.0.0/16","224.0.0.0/4","100.64.0.0/10","::1/128","fc00::/7","ff00::/8"],"allowedUdpPorts":[{"start":1,"end":65534}]}"#
        ).unwrap();
        for address in ["127.0.0.1","10.0.0.1","169.254.1.2","224.0.0.1","100.64.0.1","::1","fc00::1","ff02::1"] {
            assert!(!policy.authorize_udp(address.parse().unwrap(), 27015), "{address}");
        }
    }

    #[test]
    fn session_destination_only_policy_requires_exact_signed_endpoint_grants() {
        let policy = RelayPolicy::from_json(
            r#"{"allowedDestinations":[],"allowedUdpPorts":[],"sessionDestinationsOnly":true}"#
        ).unwrap();
        let granted = vec!["1.1.1.1:5000".parse::<SocketAddr>().unwrap()];
        assert!(policy.authorize_session_udp(&granted, "1.1.1.1".parse().unwrap(), 5000));
        assert!(!policy.authorize_session_udp(&granted, "1.1.1.1".parse().unwrap(), 5001));
        assert!(!policy.authorize_session_udp(&granted, "1.0.0.1".parse().unwrap(), 5000));
        assert!(!policy.authorize_session_udp(&[], "1.1.1.1".parse().unwrap(), 5000));
    }

    #[test]
    fn signed_session_grants_are_narrower_than_legacy_global_policy() {
        let policy = RelayPolicy::from_json(
            r#"{"allowedDestinations":["1.1.1.0/24"],"allowedUdpPorts":[{"start":5000,"end":5005}]}"#
        ).unwrap();
        let granted = vec!["1.1.1.1:5000".parse::<SocketAddr>().unwrap()];
        assert!(policy.authorize_session_udp(&granted, "1.1.1.1".parse().unwrap(), 5000));
        assert!(!policy.authorize_session_udp(&granted, "1.1.1.2".parse().unwrap(), 5000));
        assert!(policy.authorize_session_udp(&[], "1.1.1.2".parse().unwrap(), 5000));
    }

    #[test]
    fn rejects_default_routes_and_full_udp_port_range() {
        for cidr in ["0.0.0.0/0", "::/0"] {
            let json = format!(
                r#"{{"allowedDestinations":["{cidr}"],"allowedUdpPorts":[{{"start":27000,"end":27015}}]}}"#
            );
            assert!(matches!(
                RelayPolicy::from_json(&json),
                Err(PolicyError::DefaultRouteCidr(_))
            ));
        }

        let full_port_range =
            r#"{"allowedDestinations":["8.8.8.0/24"],"allowedUdpPorts":[{"start":1,"end":65535}]}"#;
        assert!(matches!(
            RelayPolicy::from_json(full_port_range),
            Err(PolicyError::InvalidPortRange { .. })
        ));
    }

    #[test]
    fn rejects_placeholder_allowlists_and_invalid_ports() {
        let placeholder = r#"{"allowedDestinations":["PROFILE_DISCOVERY_REQUIRED"],"allowedUdpPorts":[{"start":1,"end":2}]}"#;
        assert!(matches!(RelayPolicy::from_json(placeholder), Err(PolicyError::InvalidCidr(_))));
        let invalid = r#"{"allowedDestinations":["203.0.113.0/24"],"allowedUdpPorts":[{"start":3000,"end":2000}]}"#;
        assert!(matches!(RelayPolicy::from_json(invalid), Err(PolicyError::InvalidPortRange { .. })));
    }
}
