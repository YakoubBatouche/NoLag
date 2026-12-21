use crate::flow_tracking::{
    FlowTrackingError, GameProcessIdentity, UdpFlowTuple, MAX_FILTER_BYTES, MAX_FILTER_FLOWS,
};
use crate::packet_codec::ParsedUdpDatagram;
use crate::windivert_flow::{DecodedFlowEvent, FlowEventKind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, Instant};
use thiserror::Error;

pub const MAX_PACKET_FLOWS: usize = 1024;
pub const DEFAULT_PACKET_FLOW_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkInterface {
    pub index: u32,
    pub subinterface_index: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketFlowBinding {
    pub flow_id: u32,
    pub game_id: String,
    pub process_id: u32,
    pub endpoint_id: u64,
    pub tuple: UdpFlowTuple,
    pub interface: NetworkInterface,
    pub direct_fallback: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ObservedGameDestination {
    pub game_id: String,
    pub address: String,
    pub port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketDirection { Outbound, Inbound }

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PacketFlowRegistryError {
    #[error("the packet-flow registry has reached its capacity")]
    CapacityReached,
    #[error("the packet-flow ID space is exhausted; create a fresh session")]
    FlowIdExhausted,
    #[error("the selected game is not present in the latest process snapshot")]
    SelectedGameUnavailable,
    #[error("the packet-flow registry lock is poisoned")]
    LockPoisoned,
    #[error("the same UDP tuple is owned by more than one process; refusing ambiguous routing")]
    AmbiguousTuple,
    #[error("the packet-flow filter would exceed the safe tuple or byte limit")]
    FilterTooLarge,
    #[error("flow tuple is invalid: {0}")]
    InvalidTuple(#[from] FlowTrackingError),
}

#[derive(Debug, Clone)]
struct RegisteredPacketFlow {
    game_id: String,
    process_id: u32,
    endpoint_id: u64,
    tuple: UdpFlowTuple,
    flow_id: u32,
    interface: Option<NetworkInterface>,
    direct_fallback_until: Option<Instant>,
    last_seen: Instant,
}

#[derive(Debug, Default)]
pub struct PacketFlowRegistry {
    processes: HashMap<u32, GameProcessIdentity>,
    flows: HashMap<(u32, u64), RegisteredPacketFlow>,
    selected_game_id: Option<String>,
    next_flow_id: u32,
}

impl PacketFlowRegistry {
    pub fn set_process_snapshot(&mut self, processes: Vec<GameProcessIdentity>) {
        self.processes = processes.into_iter()
            .filter(|process| process.process_id != 0 && !process.game_id.is_empty())
            .map(|process| (process.process_id, process))
            .collect();
        self.flows.retain(|(pid, _), flow| {
            self.processes.get(pid).is_some_and(|process| process.game_id == flow.game_id)
        });
        if self.selected_game_id.as_ref().is_some_and(|selected| {
            !self.processes.values().any(|process| &process.game_id == selected)
        }) {
            self.selected_game_id = None;
        }
    }

    pub fn select_game(&mut self, game_id: &str) -> Result<(), PacketFlowRegistryError> {
        if !self.processes.values().any(|process| process.game_id == game_id) {
            return Err(PacketFlowRegistryError::SelectedGameUnavailable);
        }
        self.selected_game_id = Some(game_id.to_owned());
        Ok(())
    }

    pub fn selected_game_id(&self) -> Option<&str> { self.selected_game_id.as_deref() }

    /// True when the latest Windows process snapshot contains this PID as a supported game.
    pub fn contains_process(&self, process_id: u32) -> bool {
        self.processes.contains_key(&process_id)
    }


    pub fn apply_flow_event(
        &mut self,
        event: &DecodedFlowEvent,
        now: Instant,
    ) -> Result<bool, PacketFlowRegistryError> {
        let Some(process) = self.processes.get(&event.process_id) else { return Ok(false); };
        event.tuple.validate()?;
        if event.endpoint_id == 0 { return Ok(false); }
        let key = (event.process_id, event.endpoint_id);

        match event.kind {
            FlowEventKind::Established => {
                if let Some(existing) = self.flows.get_mut(&key) {
                    if existing.tuple != event.tuple {
                        existing.interface = None;
                        existing.direct_fallback_until = None;
                        existing.tuple = event.tuple.clone();
                    }
                    existing.last_seen = now;
                    return Ok(true);
                }
                if self.flows.len() >= MAX_PACKET_FLOWS {
                    return Err(PacketFlowRegistryError::CapacityReached);
                }
                if self.next_flow_id == u32::MAX {
                    return Err(PacketFlowRegistryError::FlowIdExhausted);
                }
                self.next_flow_id += 1;
                self.flows.insert(key, RegisteredPacketFlow {
                    game_id: process.game_id.clone(),
                    process_id: event.process_id,
                    endpoint_id: event.endpoint_id,
                    tuple: event.tuple.clone(),
                    flow_id: self.next_flow_id,
                    interface: None,
                    direct_fallback_until: None,
                    last_seen: now,
                });
                Ok(true)
            }
            FlowEventKind::Deleted => {
                let Some(existing) = self.flows.get(&key) else { return Ok(false); };
                if existing.tuple != event.tuple { return Ok(false); }
                self.flows.remove(&key);
                Ok(true)
            }
        }
    }

    /// Outbound packets establish the interface used for reinjection of replies.
    /// Inbound packets match the reversed tuple and are ignored until that interface
    /// has been observed. Unknown or ambiguous tuples never get redirected.
    pub fn resolve_packet(
        &mut self,
        datagram: &ParsedUdpDatagram<'_>,
        direction: PacketDirection,
        interface: NetworkInterface,
        now: Instant,
    ) -> Result<Option<PacketFlowBinding>, PacketFlowRegistryError> {
        let Some(selected) = self.selected_game_id.as_deref() else { return Ok(None); };
        let wanted = match direction {
            PacketDirection::Outbound => datagram.tuple(),
            PacketDirection::Inbound => UdpFlowTuple {
                local_address: datagram.destination_ip,
                local_port: datagram.destination_port,
                remote_address: datagram.source_ip,
                remote_port: datagram.source_port,
            },
        };

        let matches: Vec<(u32, u64)> = self.flows.iter()
            .filter(|(_, flow)| flow.game_id == selected && flow.tuple == wanted)
            .map(|(key, _)| *key)
            .collect();
        if matches.is_empty() { return Ok(None); }
        if matches.len() != 1 { return Err(PacketFlowRegistryError::AmbiguousTuple); }

        let key = matches[0];
        let flow = self.flows.get_mut(&key).expect("key selected from map");
        flow.last_seen = now;
        if direction == PacketDirection::Outbound { flow.interface = Some(interface); }
        let Some(cached_interface) = flow.interface else { return Ok(None); };

        let direct_fallback = flow.direct_fallback_until.is_some_and(|until| now < until);
        Ok(Some(PacketFlowBinding {
            flow_id: flow.flow_id,
            game_id: flow.game_id.clone(),
            process_id: flow.process_id,
            endpoint_id: flow.endpoint_id,
            tuple: flow.tuple.clone(),
            interface: cached_interface,
            direct_fallback,
        }))
    }

    pub fn expire(&mut self, now: Instant, idle_timeout: Duration) -> usize {
        let before = self.flows.len();
        self.flows.retain(|_, flow| now.saturating_duration_since(flow.last_seen) < idle_timeout);
        before - self.flows.len()
    }

    pub fn flow_count_for_game(&self, game_id: &str) -> usize {
        self.flows.values().filter(|flow| flow.game_id == game_id).count()
    }

    /// Return a bounded, deduplicated snapshot of UDP destinations observed from
    /// supported game processes. This is diagnostic data used to build an exact
    /// local relay allowlist; it does not authorize or redirect any traffic.
    pub fn observed_game_destinations(&self) -> Vec<ObservedGameDestination> {
        let unique: BTreeSet<(String, String, u16)> = self.flows.values()
            .map(|flow| (
                flow.game_id.clone(),
                flow.tuple.remote_address.to_string(),
                flow.tuple.remote_port,
            ))
            .collect();

        unique.into_iter().take(64).map(|(game_id, address, port)| {
            ObservedGameDestination { game_id, address, port }
        }).collect()
    }

    /// Resolve a tunnel reply to the original game flow and its outbound interface.
    /// A reply is not injected if the flow is no longer active or its interface has not
    /// yet been learned from an outbound packet.
    pub fn binding_for_flow_id(&self, flow_id: u32) -> Option<PacketFlowBinding> {
        self.binding_for_flow_id_at(flow_id, Instant::now())
    }

    pub fn binding_for_flow_id_at(
        &self,
        flow_id: u32,
        now: Instant,
    ) -> Option<PacketFlowBinding> {
        let selected = self.selected_game_id.as_deref()?;
        let flow = self.flows.values().find(|flow| {
            flow.flow_id == flow_id && flow.game_id == selected
        })?;
        let interface = flow.interface?;
        if flow.direct_fallback_until.is_some_and(|until| now < until) {
            return None;
        }
        Some(PacketFlowBinding {
            flow_id: flow.flow_id,
            game_id: flow.game_id.clone(),
            process_id: flow.process_id,
            endpoint_id: flow.endpoint_id,
            tuple: flow.tuple.clone(),
            interface,
            direct_fallback: false,
        })
    }


    /// Keep both directions on the original route until the recovery deadline.
    pub fn mark_direct_fallback(&mut self, flow_id: u32, until: Instant) -> bool {
        let selected_game_id = self.selected_game_id.clone();
        let Some(flow) = self.flows.values_mut().find(|flow| {
            flow.flow_id == flow_id
                && selected_game_id.as_deref() == Some(flow.game_id.as_str())
        }) else {
            return false;
        };
        flow.direct_fallback_until = Some(
            flow.direct_fallback_until.map_or(until, |current| current.max(until))
        );
        true
    }

    pub fn network_filter(&self) -> Result<String, PacketFlowRegistryError> {
        let Some(selected) = self.selected_game_id.as_deref() else { return Ok("false".to_owned()); };
        let mut tuples: Vec<UdpFlowTuple> = Vec::new();
        for flow in self.flows.values().filter(|flow| flow.game_id == selected) {
            if tuples.iter().any(|tuple| *tuple == flow.tuple) {
                return Err(PacketFlowRegistryError::AmbiguousTuple);
            }
            tuples.push(flow.tuple.clone());
        }
        tuples.sort_by_key(|tuple| (
            tuple.local_address.to_string(), tuple.local_port,
            tuple.remote_address.to_string(), tuple.remote_port,
        ));
        if tuples.is_empty() { return Ok("false".to_owned()); }
        if tuples.len() > MAX_FILTER_FLOWS {
            return Err(PacketFlowRegistryError::FilterTooLarge);
        }

        let mut filter = String::new();
        for (index, tuple) in tuples.iter().enumerate() {
            if index > 0 { filter.push_str(" or "); }
            filter.push('(');
            filter.push_str(&tuple.network_filter());
            filter.push(')');
            if filter.len() > MAX_FILTER_BYTES {
                return Err(PacketFlowRegistryError::FilterTooLarge);
            }
        }
        Ok(filter)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet_codec::{build_udp_datagram, parse_udp_datagram};

    fn identity(pid: u32, game_id: &str) -> GameProcessIdentity {
        GameProcessIdentity {
            game_id: game_id.to_owned(),
            process_id: pid,
            process_name: format!("{game_id}.exe"),
        }
    }

    fn tuple() -> UdpFlowTuple {
        UdpFlowTuple {
            local_address: "192.0.2.10".parse().unwrap(),
            local_port: 50000,
            remote_address: "198.51.100.20".parse().unwrap(),
            remote_port: 27015,
        }
    }

    fn event(kind: FlowEventKind, pid: u32, endpoint_id: u64, tuple: UdpFlowTuple) -> DecodedFlowEvent {
        DecodedFlowEvent { kind, process_id: pid, endpoint_id, parent_endpoint_id: 0, tuple }
    }

    fn parsed(packet: &[u8]) -> crate::packet_codec::ParsedUdpDatagram<'_> {
        parse_udp_datagram(packet).unwrap().unwrap()
    }

    #[test]
    fn process_snapshot_lookup_tracks_only_supported_nonzero_pids() {
        let mut registry = PacketFlowRegistry::default();
        assert!(!registry.contains_process(10));
        registry.set_process_snapshot(vec![
            identity(10, "valorant"),
            identity(0, "valorant"),
        ]);
        assert!(registry.contains_process(10));
        assert!(!registry.contains_process(0));
        registry.set_process_snapshot(vec![]);
        assert!(!registry.contains_process(10));
    }

    #[test]
    fn observed_game_destinations_are_deduplicated_and_keep_game_identity() {
        let now = Instant::now();
        let mut registry = PacketFlowRegistry::default();
        registry.set_process_snapshot(vec![
            identity(10, "valorant"),
            identity(20, "counter-strike-2"),
        ]);

        let first = tuple();
        registry.apply_flow_event(&event(FlowEventKind::Established, 10, 100, first.clone()), now).unwrap();
        registry.apply_flow_event(&event(FlowEventKind::Established, 10, 101, first), now).unwrap();

        let mut second = tuple();
        second.remote_port = 27016;
        registry.apply_flow_event(&event(FlowEventKind::Established, 20, 200, second), now).unwrap();

        let destinations = registry.observed_game_destinations();
        assert_eq!(destinations.len(), 2);
        assert!(destinations.iter().any(|item| {
            item.game_id == "valorant"
                && item.address == "198.51.100.20"
                && item.port == 27015
        }));
        assert!(destinations.iter().any(|item| {
            item.game_id == "counter-strike-2"
                && item.address == "198.51.100.20"
                && item.port == 27016
        }));
    }

    #[test]
    fn unknown_pid_and_unknown_game_never_enter_selected_flows() {
        let mut registry = PacketFlowRegistry::default();
        registry.set_process_snapshot(vec![identity(10, "valorant")]);
        let now = Instant::now();
        assert!(!registry.apply_flow_event(&event(FlowEventKind::Established, 99, 1, tuple()), now).unwrap());
        assert!(registry.select_game("league-of-legends").is_err());
        assert_eq!(registry.network_filter().unwrap(), "false");
    }

    #[test]
    fn outbound_packet_binds_interface_and_inbound_reply_uses_same_flow() {
        let mut registry = PacketFlowRegistry::default();
        registry.set_process_snapshot(vec![identity(10, "valorant")]);
        registry.select_game("valorant").unwrap();
        let now = Instant::now();
        registry.apply_flow_event(&event(FlowEventKind::Established, 10, 100, tuple()), now).unwrap();

        let outbound = build_udp_datagram(tuple().local_address, tuple().remote_address,
            tuple().local_port, tuple().remote_port, b"game packet").unwrap();
        let iface = NetworkInterface { index: 12, subinterface_index: 3 };
        let matched = registry.resolve_packet(&parsed(&outbound), PacketDirection::Outbound, iface, now)
            .unwrap().unwrap();
        assert_eq!(matched.interface, iface);

        let inbound = build_udp_datagram(tuple().remote_address, tuple().local_address,
            tuple().remote_port, tuple().local_port, b"game reply").unwrap();
        let reply = registry.resolve_packet(
            &parsed(&inbound), PacketDirection::Inbound,
            NetworkInterface { index: 0, subinterface_index: 0 }, now,
        ).unwrap().unwrap();
        assert_eq!(reply.flow_id, matched.flow_id);
        assert_eq!(reply.interface, iface);
        assert_eq!(reply.process_id, 10);
    }

    #[test]
    fn tunnel_reply_requires_active_selected_flow_and_cached_interface() {
        let mut registry = PacketFlowRegistry::default();
        registry.set_process_snapshot(vec![identity(10, "valorant")]);
        registry.select_game("valorant").unwrap();
        let now = Instant::now();
        let flow_event = event(FlowEventKind::Established, 10, 100, tuple());
        registry.apply_flow_event(&flow_event, now).unwrap();

        assert!(registry.binding_for_flow_id(1).is_none());
        let outbound = build_udp_datagram(
            tuple().local_address, tuple().remote_address,
            tuple().local_port, tuple().remote_port, b"game",
        ).unwrap();
        registry.resolve_packet(
            &parsed(&outbound),
            PacketDirection::Outbound,
            NetworkInterface { index: 7, subinterface_index: 2 },
            now,
        ).unwrap();

        let binding = registry.binding_for_flow_id(1).unwrap();
        assert_eq!(binding.process_id, 10);
        assert_eq!(binding.interface, NetworkInterface { index: 7, subinterface_index: 2 });

        registry.apply_flow_event(
            &event(FlowEventKind::Deleted, 10, 100, tuple()),
            now,
        ).unwrap();
        assert!(registry.binding_for_flow_id(1).is_none());
    }

    #[test]
    fn inbound_packet_without_observed_outbound_interface_is_not_matched() {
        let mut registry = PacketFlowRegistry::default();
        registry.set_process_snapshot(vec![identity(10, "valorant")]);
        registry.select_game("valorant").unwrap();
        let now = Instant::now();
        registry.apply_flow_event(&event(FlowEventKind::Established, 10, 100, tuple()), now).unwrap();
        let inbound = build_udp_datagram(tuple().remote_address, tuple().local_address,
            tuple().remote_port, tuple().local_port, b"reply").unwrap();
        assert!(registry.resolve_packet(
            &parsed(&inbound), PacketDirection::Inbound,
            NetworkInterface { index: 12, subinterface_index: 3 }, now,
        ).unwrap().is_none());
    }

    #[test]
    fn endpoint_reuse_and_pid_exit_remove_correct_bindings() {
        let mut registry = PacketFlowRegistry::default();
        registry.set_process_snapshot(vec![identity(10, "valorant")]);
        registry.select_game("valorant").unwrap();
        let now = Instant::now();
        registry.apply_flow_event(&event(FlowEventKind::Established, 10, 100, tuple()), now).unwrap();
        registry.apply_flow_event(&event(FlowEventKind::Established, 10, 200, tuple()), now).unwrap();
        assert!(registry.apply_flow_event(&event(FlowEventKind::Deleted, 10, 100, tuple()), now).unwrap());
        assert_eq!(registry.flow_count_for_game("valorant"), 1);
        registry.set_process_snapshot(vec![]);
        assert_eq!(registry.flow_count_for_game("valorant"), 0);
        assert_eq!(registry.network_filter().unwrap(), "false");
    }

    #[test]
    fn endpoint_tuple_change_clears_cached_interface_and_fallback() {
        let mut registry = PacketFlowRegistry::default();
        registry.set_process_snapshot(vec![identity(10, "valorant")]);
        registry.select_game("valorant").unwrap();
        let now = Instant::now();
        registry.apply_flow_event(&event(FlowEventKind::Established, 10, 100, tuple()), now).unwrap();
        let outbound = build_udp_datagram(tuple().local_address, tuple().remote_address,
            tuple().local_port, tuple().remote_port, b"packet").unwrap();
        let binding = registry.resolve_packet(&parsed(&outbound), PacketDirection::Outbound,
            NetworkInterface { index: 4, subinterface_index: 1 }, now).unwrap().unwrap();
        registry.mark_direct_fallback(binding.flow_id, now + Duration::from_secs(5));
        let mut replacement = tuple();
        replacement.remote_port = 27016;
        registry.apply_flow_event(&event(FlowEventKind::Established, 10, 100, replacement.clone()),
            now + Duration::from_millis(10)).unwrap();
        assert!(registry.binding_for_flow_id(binding.flow_id).is_none());
        let packet = build_udp_datagram(replacement.local_address, replacement.remote_address,
            replacement.local_port, replacement.remote_port, b"new tuple").unwrap();
        let updated = registry.resolve_packet(&parsed(&packet), PacketDirection::Outbound,
            NetworkInterface { index: 5, subinterface_index: 2 }, now + Duration::from_millis(20))
            .unwrap().unwrap();
        assert!(!updated.direct_fallback);
        assert_eq!(updated.interface.index, 5);
    }

    #[test]
    fn duplicate_tuple_ownership_fails_closed() {
        let mut registry = PacketFlowRegistry::default();
        registry.set_process_snapshot(vec![identity(10, "valorant"), identity(20, "valorant")]);
        registry.select_game("valorant").unwrap();
        let now = Instant::now();
        registry.apply_flow_event(&event(FlowEventKind::Established, 10, 100, tuple()), now).unwrap();
        registry.apply_flow_event(&event(FlowEventKind::Established, 20, 200, tuple()), now).unwrap();
        let outbound = build_udp_datagram(tuple().local_address, tuple().remote_address,
            tuple().local_port, tuple().remote_port, b"packet").unwrap();
        assert_eq!(
            registry.resolve_packet(&parsed(&outbound), PacketDirection::Outbound,
                NetworkInterface { index: 12, subinterface_index: 3 }, now),
            Err(PacketFlowRegistryError::AmbiguousTuple)
        );
        assert_eq!(registry.network_filter(), Err(PacketFlowRegistryError::AmbiguousTuple));
    }

    #[test]
    fn direct_fallback_keeps_outbound_and_inbound_packets_on_original_route() {
        let mut registry = PacketFlowRegistry::default();
        registry.set_process_snapshot(vec![identity(10, "valorant")]);
        registry.select_game("valorant").unwrap();
        let now = Instant::now();
        registry.apply_flow_event(&event(FlowEventKind::Established, 10, 100, tuple()), now).unwrap();
        let outbound = build_udp_datagram(tuple().local_address, tuple().remote_address,
            tuple().local_port, tuple().remote_port, b"packet").unwrap();
        let interface = NetworkInterface { index: 7, subinterface_index: 2 };
        let binding = registry.resolve_packet(&parsed(&outbound), PacketDirection::Outbound, interface, now)
            .unwrap().unwrap();
        assert!(!binding.direct_fallback);
        assert!(registry.mark_direct_fallback(binding.flow_id, now + Duration::from_secs(5)));

        let outbound_fallback = registry.resolve_packet(&parsed(&outbound), PacketDirection::Outbound, interface,
            now + Duration::from_secs(1)).unwrap().unwrap();
        assert!(outbound_fallback.direct_fallback);

        let inbound = build_udp_datagram(tuple().remote_address, tuple().local_address,
            tuple().remote_port, tuple().local_port, b"reply").unwrap();
        let inbound_fallback = registry.resolve_packet(&parsed(&inbound), PacketDirection::Inbound,
            NetworkInterface { index: 0, subinterface_index: 0 }, now + Duration::from_secs(1))
            .unwrap().unwrap();
        assert!(inbound_fallback.direct_fallback);
        assert!(registry.binding_for_flow_id(binding.flow_id).is_none());

        let recovered = registry.resolve_packet(&parsed(&outbound), PacketDirection::Outbound, interface,
            now + Duration::from_secs(6)).unwrap().unwrap();
        assert!(!recovered.direct_fallback);
        assert!(registry.binding_for_flow_id_at(binding.flow_id, now + Duration::from_secs(6)).is_some());
    }

    #[test]
    fn stale_packet_flows_expire() {
        let mut registry = PacketFlowRegistry::default();
        registry.set_process_snapshot(vec![identity(10, "valorant")]);
        registry.select_game("valorant").unwrap();
        let now = Instant::now();
        registry.apply_flow_event(&event(FlowEventKind::Established, 10, 100, tuple()), now).unwrap();
        assert_eq!(registry.expire(
            now + Duration::from_secs(121),
            DEFAULT_PACKET_FLOW_IDLE_TIMEOUT,
        ), 1);
        assert_eq!(registry.network_filter().unwrap(), "false");
    }
}
