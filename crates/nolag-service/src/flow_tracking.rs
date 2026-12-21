//! Safe per-game UDP flow tracking primitives shared by the Windows service and
//! packet-capture backend. WinDivert's NETWORK layer does not expose the processId
//! filter field, so game PIDs must be associated with flow-layer events and then
//! translated into exact five-tuple packet filters.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};
use thiserror::Error;

pub const MAX_TRACKED_FLOWS: usize = 1024;
pub const MAX_FILTER_FLOWS: usize = 128;
pub const MAX_FILTER_BYTES: usize = 16 * 1024;
pub const DEFAULT_FLOW_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GameProcessIdentity {
    pub game_id: String,
    pub process_id: u32,
    pub process_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UdpFlowTuple {
    pub local_address: IpAddr,
    pub local_port: u16,
    pub remote_address: IpAddr,
    pub remote_port: u16,
}

impl UdpFlowTuple {
    pub fn validate(&self) -> Result<(), FlowTrackingError> {
        if self.local_port == 0 || self.remote_port == 0 {
            return Err(FlowTrackingError::InvalidTuple);
        }
        if self.local_address.is_unspecified()
            || self.local_address.is_multicast()
            || self.remote_address.is_unspecified()
            || self.remote_address.is_multicast()
        {
            return Err(FlowTrackingError::InvalidTuple);
        }
        if self.local_address.is_ipv4() != self.remote_address.is_ipv4() {
            return Err(FlowTrackingError::AddressFamilyMismatch);
        }
        Ok(())
    }

    /// Generate exact outbound and inbound network-layer predicates for this UDP 5-tuple.
    /// The expression is deliberately tied to both addresses and both ports, not just a PID
    /// (the PID field is unavailable at WinDivert's NETWORK layer).
    pub fn network_filter(&self) -> String {
        let (ip_field, local, remote) = match (self.local_address, self.remote_address) {
            (IpAddr::V4(local), IpAddr::V4(remote)) => ("ip", local.to_string(), remote.to_string()),
            (IpAddr::V6(local), IpAddr::V6(remote)) => ("ipv6", local.to_string(), remote.to_string()),
            _ => unreachable!("validated address family"),
        };
        format!(
            "(outbound and udp and {ip_field}.SrcAddr == {local} and {ip_field}.DstAddr == {remote} and udp.SrcPort == {} and udp.DstPort == {}) or (inbound and udp and {ip_field}.SrcAddr == {remote} and {ip_field}.DstAddr == {local} and udp.SrcPort == {} and udp.DstPort == {})",
            self.local_port,
            self.remote_port,
            self.remote_port,
            self.local_port
        )
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum FlowTrackingError {
    #[error("flow tuple has an invalid or zero address/port")]
    InvalidTuple,
    #[error("local and remote addresses use different IP address families")]
    AddressFamilyMismatch,
    #[error("tracked flow capacity has been reached")]
    CapacityReached,
    #[error("the game's filter would exceed the maximum filter size")]
    FilterTooLarge,
    #[error("the game has too many concurrent UDP flows for one safe WinDivert filter")]
    TooManyFlows,
}

#[derive(Debug, Clone)]
struct TrackedFlow {
    game_id: String,
    endpoint_id: u64,
    tuple: UdpFlowTuple,
    last_seen: Instant,
}

#[derive(Debug, Default)]
pub struct GameFlowTracker {
    processes: HashMap<u32, GameProcessIdentity>,
    flows: HashMap<(u32, UdpFlowTuple), TrackedFlow>,
}

impl GameFlowTracker {
    /// Replace the current process snapshot. Flows from processes that disappeared are
    /// removed immediately so a reused PID cannot inherit an old game flow.
    pub fn set_process_snapshot(&mut self, processes: Vec<GameProcessIdentity>) {
        let replacement: HashMap<u32, GameProcessIdentity> = processes
            .into_iter()
            .filter(|process| process.process_id != 0 && !process.game_id.is_empty())
            .map(|process| (process.process_id, process))
            .collect();
        self.processes = replacement;
        self.flows.retain(|(pid, _), flow| {
            self.processes.get(pid).is_some_and(|process| process.game_id == flow.game_id)
        });
    }

    /// Record a UDP flow-layer establishment event. Returns false for an unrelated process.
    pub fn flow_established(
        &mut self,
        process_id: u32,
        tuple: UdpFlowTuple,
        now: Instant,
    ) -> Result<bool, FlowTrackingError> {
        self.flow_established_with_endpoint(process_id, 0, tuple, now)
    }

    /// Record a flow-layer event with the operating-system endpoint identity. The endpoint
    /// ID is retained so a late deletion event for a reused tuple cannot remove a newer flow.
    pub fn flow_established_with_endpoint(
        &mut self,
        process_id: u32,
        endpoint_id: u64,
        tuple: UdpFlowTuple,
        now: Instant,
    ) -> Result<bool, FlowTrackingError> {
        tuple.validate()?;
        let Some(process) = self.processes.get(&process_id) else {
            return Ok(false);
        };
        let key = (process_id, tuple.clone());
        if !self.flows.contains_key(&key) && self.flows.len() >= MAX_TRACKED_FLOWS {
            return Err(FlowTrackingError::CapacityReached);
        }
        self.flows.insert(key, TrackedFlow {
            game_id: process.game_id.clone(),
            endpoint_id,
            tuple,
            last_seen: now,
        });
        Ok(true)
    }

    /// Compatibility deletion helper for tests/adapters that have no endpoint identity.
    pub fn flow_deleted(&mut self, process_id: u32, tuple: &UdpFlowTuple) -> bool {
        self.flows.remove(&(process_id, tuple.clone())).is_some()
    }

    /// Delete only when the process, tuple and endpoint identity all match the original flow.
    pub fn flow_deleted_with_endpoint(
        &mut self,
        process_id: u32,
        endpoint_id: u64,
        tuple: &UdpFlowTuple,
    ) -> bool {
        let key = (process_id, tuple.clone());
        if self.flows.get(&key).is_some_and(|flow| flow.endpoint_id == endpoint_id) {
            self.flows.remove(&key).is_some()
        } else {
            false
        }
    }

    /// Refresh a flow after a matching network packet was observed.
    pub fn touch(&mut self, process_id: u32, tuple: &UdpFlowTuple, now: Instant) -> bool {
        let Some(flow) = self.flows.get_mut(&(process_id, tuple.clone())) else {
            return false;
        };
        flow.last_seen = now;
        true
    }

    /// Remove stale flows and return the number removed.
    pub fn expire(&mut self, now: Instant, idle_timeout: Duration) -> usize {
        let before = self.flows.len();
        self.flows.retain(|_, flow| now.saturating_duration_since(flow.last_seen) < idle_timeout);
        before - self.flows.len()
    }

    pub fn flow_count_for_game(&self, game_id: &str) -> usize {
        self.flows.values().filter(|flow| flow.game_id == game_id).count()
    }

    /// Build a fail-closed WinDivert NETWORK-layer filter for the selected game's active
    /// flow tuples. Empty flow set returns "false", never "true" or a broad UDP catch-all.
    pub fn network_filter_for_game(
        &self,
        game_id: &str,
    ) -> Result<String, FlowTrackingError> {
        let mut tuples: Vec<&UdpFlowTuple> = self.flows.values()
            .filter(|flow| flow.game_id == game_id)
            .map(|flow| &flow.tuple)
            .collect();
        tuples.sort_by_key(|tuple| (
            tuple.local_address.to_string(),
            tuple.local_port,
            tuple.remote_address.to_string(),
            tuple.remote_port,
        ));
        tuples.dedup();
        if tuples.is_empty() {
            return Ok("false".to_owned());
        }
        if tuples.len() > MAX_FILTER_FLOWS {
            return Err(FlowTrackingError::TooManyFlows);
        }

        let mut filter = String::new();
        for (index, tuple) in tuples.iter().enumerate() {
            if index > 0 {
                filter.push_str(" or ");
            }
            filter.push('(');
            filter.push_str(&tuple.network_filter());
            filter.push(')');
            if filter.len() > MAX_FILTER_BYTES {
                return Err(FlowTrackingError::FilterTooLarge);
            }
        }
        Ok(filter)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn identity(pid: u32, game_id: &str, name: &str) -> GameProcessIdentity {
        GameProcessIdentity {
            game_id: game_id.to_owned(),
            process_id: pid,
            process_name: name.to_owned(),
        }
    }

    fn v4_tuple() -> UdpFlowTuple {
        UdpFlowTuple {
            local_address: "192.168.1.10".parse::<IpAddr>().unwrap(),
            local_port: 50000,
            remote_address: "203.0.113.42".parse::<IpAddr>().unwrap(),
            remote_port: 27015,
        }
    }

    #[test]
    fn unrelated_processes_cannot_add_game_flows() {
        let mut tracker = GameFlowTracker::default();
        tracker.set_process_snapshot(vec![identity(10, "valorant", "VALORANT-Win64-Shipping.exe")]);
        assert!(!tracker.flow_established(99, v4_tuple(), Instant::now()).unwrap());
        assert_eq!(tracker.flow_count_for_game("valorant"), 0);
    }

    #[test]
    fn creates_exact_bidirectional_ipv4_and_ipv6_filters() {
        let v4 = v4_tuple().network_filter();
        assert!(v4.contains("outbound and udp"));
        assert!(v4.contains("inbound and udp"));
        assert!(v4.contains("ip.SrcAddr == 192.168.1.10"));
        assert!(v4.contains("ip.DstAddr == 203.0.113.42"));
        assert!(v4.contains("udp.SrcPort == 50000 and udp.DstPort == 27015"));

        let v6 = UdpFlowTuple {
            local_address: "2001:db8::10".parse().unwrap(),
            local_port: 50001,
            remote_address: "2001:db8:1::42".parse().unwrap(),
            remote_port: 27016,
        }.network_filter();
        assert!(v6.contains("ipv6.SrcAddr == 2001:db8::10"));
        assert!(v6.contains("ipv6.DstAddr == 2001:db8:1::42"));
    }

    #[test]
    fn only_current_game_process_flows_are_included_in_filter() {
        let mut tracker = GameFlowTracker::default();
        tracker.set_process_snapshot(vec![
            identity(10, "valorant", "VALORANT-Win64-Shipping.exe"),
            identity(20, "counter-strike-2", "cs2.exe"),
        ]);
        assert!(tracker.flow_established(10, v4_tuple(), Instant::now()).unwrap());
        assert_eq!(tracker.network_filter_for_game("valorant").unwrap().contains("203.0.113.42"), true);
        assert_eq!(tracker.network_filter_for_game("counter-strike-2").unwrap(), "false");
    }

    #[test]
    fn late_delete_for_reused_tuple_cannot_remove_new_endpoint() {
        let now = Instant::now();
        let mut tracker = GameFlowTracker::default();
        tracker.set_process_snapshot(vec![identity(10, "valorant", "VALORANT-Win64-Shipping.exe")]);
        let tuple = v4_tuple();
        assert!(tracker.flow_established_with_endpoint(10, 100, tuple.clone(), now).unwrap());
        assert!(tracker.flow_established_with_endpoint(10, 200, tuple.clone(), now + Duration::from_millis(5)).unwrap());
        assert!(!tracker.flow_deleted_with_endpoint(10, 100, &tuple));
        assert_eq!(tracker.flow_count_for_game("valorant"), 1);
        assert!(tracker.flow_deleted_with_endpoint(10, 200, &tuple));
        assert_eq!(tracker.flow_count_for_game("valorant"), 0);
    }

    #[test]
    fn process_exit_flow_deletion_and_expiry_remove_filters() {
        let now = Instant::now();
        let mut tracker = GameFlowTracker::default();
        tracker.set_process_snapshot(vec![identity(10, "valorant", "VALORANT-Win64-Shipping.exe")]);
        let tuple = v4_tuple();
        assert!(tracker.flow_established(10, tuple.clone(), now).unwrap());
        assert!(tracker.network_filter_for_game("valorant").unwrap() != "false");
        assert_eq!(tracker.expire(now + Duration::from_secs(121), DEFAULT_FLOW_IDLE_TIMEOUT), 1);
        assert_eq!(tracker.network_filter_for_game("valorant").unwrap(), "false");

        assert!(tracker.flow_established(10, tuple.clone(), now).unwrap());
        assert!(tracker.flow_deleted(10, &tuple));
        assert_eq!(tracker.network_filter_for_game("valorant").unwrap(), "false");

        assert!(tracker.flow_established(10, tuple, now).unwrap());
        tracker.set_process_snapshot(vec![]);
        assert_eq!(tracker.flow_count_for_game("valorant"), 0);
    }

    #[test]
    fn invalid_tuples_and_too_many_flows_are_rejected() {
        let invalid = UdpFlowTuple {
            local_address: "0.0.0.0".parse().unwrap(),
            local_port: 0,
            remote_address: "203.0.113.42".parse().unwrap(),
            remote_port: 27015,
        };
        assert_eq!(invalid.validate(), Err(FlowTrackingError::InvalidTuple));

        let mut tracker = GameFlowTracker::default();
        tracker.set_process_snapshot(vec![identity(1, "valorant", "VALORANT-Win64-Shipping.exe")]);
        for port in 1000..(1000 + MAX_FILTER_FLOWS as u16 + 1) {
            let mut tuple = v4_tuple();
            tuple.local_port = port;
            tracker.flow_established(1, tuple, Instant::now()).unwrap();
        }
        assert_eq!(
            tracker.network_filter_for_game("valorant").unwrap_err(),
            FlowTrackingError::TooManyFlows
        );
    }
}
