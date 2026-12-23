//! Decoder for WinDivert FLOW-layer event addresses.
//!
//! Layout follows WinDivert 2.x WINDIVERT_ADDRESS and WINDIVERT_DATA_FLOW.
//! IPv4 addresses are represented as IPv4-mapped IPv6 values in the four-word
//! address arrays. Port values are in native host byte order. This parser has
//! no driver-loading side effects and is testable on non-Windows hosts.

use crate::flow_tracking::{FlowTrackingError, GameFlowTracker, UdpFlowTuple};
use std::net::{IpAddr, Ipv6Addr};
use std::time::Instant;
use thiserror::Error;

pub const WINDIVERT_ADDRESS_SIZE: usize = 80;
const LAYER_FLOW: u32 = 2;
const EVENT_FLOW_ESTABLISHED: u32 = 1;
const EVENT_FLOW_DELETED: u32 = 2;
const PROTOCOL_UDP: u8 = 17;
const IPV6_FLAG: u32 = 1 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowEventKind {
    Established,
    Deleted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedFlowEvent {
    pub kind: FlowEventKind,
    pub process_id: u32,
    pub endpoint_id: u64,
    pub parent_endpoint_id: u64,
    pub tuple: UdpFlowTuple,
}

impl DecodedFlowEvent {
    /// Apply this event to the currently detected game's flow map.
    /// Unknown PIDs are ignored; the tracker only accepts process IDs from the
    /// latest supported-game process snapshot.
    pub fn apply_to(
        &self,
        tracker: &mut GameFlowTracker,
        now: Instant,
    ) -> Result<bool, FlowTrackingError> {
        match self.kind {
            FlowEventKind::Established => tracker.flow_established_with_endpoint(
                self.process_id,
                self.endpoint_id,
                self.tuple.clone(),
                now,
            ),
            FlowEventKind::Deleted => Ok(tracker.flow_deleted_with_endpoint(
                self.process_id,
                self.endpoint_id,
                &self.tuple,
            )),
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WindivertFlowDecodeError {
    #[error("WinDivert address record is shorter than 80 bytes")]
    ShortAddress,
    #[error("WinDivert IPv4 flow did not contain an IPv4-mapped IPv6 address")]
    InvalidIpv4Mapping,
    #[error("WinDivert flow contains a zero local or remote UDP port")]
    InvalidPort,
}

pub fn decode_flow_event(
    record: &[u8],
) -> Result<Option<DecodedFlowEvent>, WindivertFlowDecodeError> {
    if record.len() < WINDIVERT_ADDRESS_SIZE {
        return Err(WindivertFlowDecodeError::ShortAddress);
    }

    // The first DWORD after the timestamp contains Layer:8, Event:8 and flags.
    let bitfield = u32::from_le_bytes(record[8..12].try_into().expect("fixed address slice"));
    let layer = bitfield & 0xff;
    let event = (bitfield >> 8) & 0xff;

    if layer != LAYER_FLOW {
        return Ok(None);
    }

    let kind = match event {
        EVENT_FLOW_ESTABLISHED => FlowEventKind::Established,
        EVENT_FLOW_DELETED => FlowEventKind::Deleted,
        _ => return Ok(None),
    };

    // WINDIVERT_DATA_FLOW begins at byte 16 inside the address union.
    let endpoint_id = u64::from_le_bytes(record[16..24].try_into().expect("fixed flow slice"));
    let parent_endpoint_id = u64::from_le_bytes(record[24..32].try_into().expect("fixed flow slice"));
    let process_id = u32::from_le_bytes(record[32..36].try_into().expect("fixed flow slice"));

    // This component intentionally tracks UDP only. Read protocol before decoding the
    // address fields so TCP/other flow events are ignored without unnecessary parsing.
    let protocol = record[72];
    if protocol != PROTOCOL_UDP {
        return Ok(None);
    }

    let local_address = decode_flow_address(&record[36..52], bitfield & IPV6_FLAG != 0)?;
    let remote_address = decode_flow_address(&record[52..68], bitfield & IPV6_FLAG != 0)?;

    // WinDivert's flowtrack.c example prints Flow.LocalPort/RemotePort directly as
    // host-order UINT16 values; do not byte-swap these fields as network-order ports.
    let local_port = u16::from_ne_bytes(record[68..70].try_into().expect("fixed flow slice"));
    let remote_port = u16::from_ne_bytes(record[70..72].try_into().expect("fixed flow slice"));
    if local_port == 0 || remote_port == 0 {
        return Err(WindivertFlowDecodeError::InvalidPort);
    }

    let tuple = UdpFlowTuple {
        local_address,
        local_port,
        remote_address,
        remote_port,
    };
    tuple.validate().map_err(|_| WindivertFlowDecodeError::InvalidPort)?;

    Ok(Some(DecodedFlowEvent {
        kind,
        process_id,
        endpoint_id,
        parent_endpoint_id,
        tuple,
    }))
}

fn decode_flow_address(
    bytes: &[u8],
    is_ipv6: bool,
) -> Result<IpAddr, WindivertFlowDecodeError> {
    debug_assert_eq!(bytes.len(), 16);
    let mut octets = [0_u8; 16];
    // WinDivert stores the four UINT32 address words least-significant
    // word first. Each word's bytes are interpreted in big-endian address
    // order, so reverse the word order when reconstructing the 16-byte IP.
    for (index, word) in bytes.chunks_exact(4).rev().enumerate() {
        let value = u32::from_le_bytes(word.try_into().expect("four-byte address word"));
        octets[index * 4..index * 4 + 4].copy_from_slice(&value.to_be_bytes());
    }
    let address = Ipv6Addr::from(octets);

    if is_ipv6 {
        Ok(IpAddr::V6(address))
    } else {
        address
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .ok_or(WindivertFlowDecodeError::InvalidIpv4Mapping)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_address(record: &mut [u8], offset: usize, address: IpAddr) {
        let octets = match address {
            IpAddr::V4(value) => value.to_ipv6_mapped().octets(),
            IpAddr::V6(value) => value.octets(),
        };
        // WinDivert stores UINT32 address words least-significant first.
        for (index, chunk) in record[offset..offset + 16].chunks_exact_mut(4).enumerate() {
            let source = 12 - index * 4;
            let word = u32::from_be_bytes(
                octets[source..source + 4].try_into().unwrap()
            );
            chunk.copy_from_slice(&word.to_le_bytes());
        }
    }

    fn fixture(event: u32, is_ipv6: bool, protocol: u8) -> [u8; WINDIVERT_ADDRESS_SIZE] {
        let mut record = [0_u8; WINDIVERT_ADDRESS_SIZE];
        let flags = LAYER_FLOW | (event << 8) | if is_ipv6 { IPV6_FLAG } else { 0 };
        record[8..12].copy_from_slice(&flags.to_le_bytes());
        record[16..24].copy_from_slice(&123_u64.to_le_bytes());
        record[24..32].copy_from_slice(&45_u64.to_le_bytes());
        record[32..36].copy_from_slice(&777_u32.to_le_bytes());
        let local = if is_ipv6 {
            "2001:db8::10".parse::<IpAddr>().unwrap()
        } else {
            IpAddr::V6(Ipv6Addr::from([0,0,0,0,0,0,0,0,0,0,0xff,0xff,192,168,1,10]))
        };
        let remote = if is_ipv6 {
            "2001:db8:1::42".parse::<IpAddr>().unwrap()
        } else {
            IpAddr::V6(Ipv6Addr::from([0,0,0,0,0,0,0,0,0,0,0xff,0xff,203,0,113,42]))
        };
        write_address(&mut record, 36, local);
        write_address(&mut record, 52, remote);
        record[68..70].copy_from_slice(&50000_u16.to_ne_bytes());
        record[70..72].copy_from_slice(&27015_u16.to_ne_bytes());
        record[72] = protocol;
        record
    }

    #[test]
    fn decodes_ipv4_mapped_flow_and_host_order_ports() {
        let record = fixture(EVENT_FLOW_ESTABLISHED, false, PROTOCOL_UDP);
        let event = decode_flow_event(&record).unwrap().unwrap();
        assert_eq!(event.kind, FlowEventKind::Established);
        assert_eq!(event.process_id, 777);
        assert_eq!(event.endpoint_id, 123);
        assert_eq!(event.tuple.local_address, "192.168.1.10".parse::<IpAddr>().unwrap());
        assert_eq!(event.tuple.remote_address, "203.0.113.42".parse::<IpAddr>().unwrap());
        assert_eq!(event.tuple.local_port, 50000);
        assert_eq!(event.tuple.remote_port, 27015);
    }

    #[test]
    fn decodes_native_ipv6_flow() {
        let record = fixture(EVENT_FLOW_DELETED, true, PROTOCOL_UDP);
        let event = decode_flow_event(&record).unwrap().unwrap();
        assert_eq!(event.kind, FlowEventKind::Deleted);
        assert_eq!(event.tuple.local_address, "2001:db8::10".parse::<IpAddr>().unwrap());
        assert_eq!(event.tuple.remote_address, "2001:db8:1::42".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn ignores_non_flow_events_and_non_udp_protocols() {
        let mut network = fixture(EVENT_FLOW_ESTABLISHED, false, PROTOCOL_UDP);
        let mut fields = u32::from_le_bytes(network[8..12].try_into().unwrap());
        fields = (fields & !0xff) | 0;
        network[8..12].copy_from_slice(&fields.to_le_bytes());
        assert_eq!(decode_flow_event(&network).unwrap(), None);

        let tcp = fixture(EVENT_FLOW_ESTABLISHED, false, 6);
        assert_eq!(decode_flow_event(&tcp).unwrap(), None);

        let other_event = fixture(9, false, PROTOCOL_UDP);
        assert_eq!(decode_flow_event(&other_event).unwrap(), None);
    }

    #[test]
    fn applies_established_and_deleted_events_only_for_snapshot_game_processes() {
        use crate::flow_tracking::GameProcessIdentity;
        use std::time::Instant;

        let mut tracker = GameFlowTracker::default();
        tracker.set_process_snapshot(vec![GameProcessIdentity {
            game_id: "valorant".to_owned(),
            process_id: 777,
            process_name: "VALORANT-Win64-Shipping.exe".to_owned(),
        }]);

        let established = decode_flow_event(
            &fixture(EVENT_FLOW_ESTABLISHED, false, PROTOCOL_UDP),
        ).unwrap().unwrap();
        assert!(established.apply_to(&mut tracker, Instant::now()).unwrap());
        assert_eq!(tracker.flow_count_for_game("valorant"), 1);

        let deleted = decode_flow_event(
            &fixture(EVENT_FLOW_DELETED, false, PROTOCOL_UDP),
        ).unwrap().unwrap();
        assert!(deleted.apply_to(&mut tracker, Instant::now()).unwrap());
        assert_eq!(tracker.flow_count_for_game("valorant"), 0);

        tracker.set_process_snapshot(vec![]);
        assert!(!established.apply_to(&mut tracker, Instant::now()).unwrap());
    }

    #[test]
    fn ignores_non_udp_before_parsing_address_words() {
        let mut record = fixture(EVENT_FLOW_ESTABLISHED, false, 6);
        record[36..68].fill(0);
        assert_eq!(decode_flow_event(&record).unwrap(), None);
    }

    #[test]
    fn rejects_short_records_invalid_ipv4_mapping_and_zero_ports() {
        assert_eq!(
            decode_flow_event(&[0; 32]),
            Err(WindivertFlowDecodeError::ShortAddress)
        );

        let mut invalid_mapping = fixture(EVENT_FLOW_ESTABLISHED, false, PROTOCOL_UDP);
        invalid_mapping[36..52].fill(0);
        assert_eq!(
            decode_flow_event(&invalid_mapping),
            Err(WindivertFlowDecodeError::InvalidIpv4Mapping)
        );

        let mut zero_port = fixture(EVENT_FLOW_ESTABLISHED, true, PROTOCOL_UDP);
        zero_port[68..70].fill(0);
        assert_eq!(
            decode_flow_event(&zero_port),
            Err(WindivertFlowDecodeError::InvalidPort)
        );
    }
}
