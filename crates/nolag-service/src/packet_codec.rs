//! Minimal, strict IPv4/IPv6 UDP packet codec for the Windows divert datapath.
//!
//! This module does not open drivers or touch sockets. It parses network-layer IP
//! packets and constructs new UDP/IP packets with valid checksums. Unsupported
//! fragments and IPv6 extension headers are rejected so the caller can fail open
//! and re-inject the original packet unchanged.

use crate::flow_tracking::UdpFlowTuple;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use thiserror::Error;

const IPV4_MIN_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;
const UDP_HEADER: usize = 8;
const UDP_PROTOCOL: u8 = 17;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PacketCodecError {
    #[error("packet is shorter than the required network and transport headers")]
    ShortPacket,
    #[error("unsupported IP version")]
    UnsupportedIpVersion,
    #[error("IPv4 header length is invalid")]
    InvalidIpv4HeaderLength,
    #[error("IP total length is invalid or exceeds the captured bytes")]
    InvalidIpLength,
    #[error("fragmented UDP packets are not supported by this routing mode")]
    FragmentedPacket,
    #[error("IPv6 extension headers are not supported by this routing mode")]
    UnsupportedIpv6Extension,
    #[error("UDP length is invalid")]
    InvalidUdpLength,
    #[error("UDP source and destination ports must be non-zero")]
    InvalidUdpPort,
    #[error("source and destination addresses use different IP families")]
    AddressFamilyMismatch,
    #[error("UDP datagram is too large for the selected IP family")]
    DatagramTooLarge,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUdpDatagram<'a> {
    pub source_ip: IpAddr,
    pub destination_ip: IpAddr,
    pub source_port: u16,
    pub destination_port: u16,
    pub payload: &'a [u8],
    pub ip_header_length: usize,
    pub total_length: usize,
}

impl ParsedUdpDatagram<'_> {
    pub fn tuple(&self) -> UdpFlowTuple {
        UdpFlowTuple {
            local_address: self.source_ip,
            local_port: self.source_port,
            remote_address: self.destination_ip,
            remote_port: self.destination_port,
        }
    }
}

/// Parse a raw network-layer IPv4 or IPv6 packet. Non-UDP packets return Ok(None).
pub fn parse_udp_datagram(
    packet: &[u8],
) -> Result<Option<ParsedUdpDatagram<'_>>, PacketCodecError> {
    let version = packet.first().ok_or(PacketCodecError::ShortPacket)? >> 4;
    match version {
        4 => parse_ipv4_udp(packet),
        6 => parse_ipv6_udp(packet),
        _ => Err(PacketCodecError::UnsupportedIpVersion),
    }
}

fn parse_ipv4_udp(packet: &[u8]) -> Result<Option<ParsedUdpDatagram<'_>>, PacketCodecError> {
    if packet.len() < IPV4_MIN_HEADER {
        return Err(PacketCodecError::ShortPacket);
    }
    let header_length = ((packet[0] & 0x0f) as usize) * 4;
    if header_length < IPV4_MIN_HEADER || header_length > packet.len() {
        return Err(PacketCodecError::InvalidIpv4HeaderLength);
    }
    let total_length = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if total_length < header_length + UDP_HEADER || total_length > packet.len() {
        return Err(PacketCodecError::InvalidIpLength);
    }
    if packet[9] != UDP_PROTOCOL {
        return Ok(None);
    }

    let flags_offset = u16::from_be_bytes([packet[6], packet[7]]);
    let more_fragments = flags_offset & 0x2000 != 0;
    let fragment_offset = flags_offset & 0x1fff;
    if more_fragments || fragment_offset != 0 {
        return Err(PacketCodecError::FragmentedPacket);
    }

    let source_ip = IpAddr::V4(Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]));
    let destination_ip =
        IpAddr::V4(Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]));
    parse_udp_payload(packet, header_length, total_length, source_ip, destination_ip)
}

fn parse_ipv6_udp(packet: &[u8]) -> Result<Option<ParsedUdpDatagram<'_>>, PacketCodecError> {
    if packet.len() < IPV6_HEADER {
        return Err(PacketCodecError::ShortPacket);
    }
    let payload_length = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let total_length = IPV6_HEADER + payload_length;
    if payload_length < UDP_HEADER || total_length > packet.len() {
        return Err(PacketCodecError::InvalidIpLength);
    }
    if packet[6] != UDP_PROTOCOL {
        // Extension headers can eventually contain UDP, but they need a separate bounded
        // chain parser. Reject those explicitly; ordinary TCP/ICMPv6 packets are unrelated
        // traffic and are simply ignored.
        if matches!(packet[6], 0 | 43 | 44 | 50 | 51 | 60 | 135 | 139 | 140) {
            return Err(PacketCodecError::UnsupportedIpv6Extension);
        }
        return Ok(None);
    }
    let source_ip = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).unwrap()));
    let destination_ip =
        IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).unwrap()));
    parse_udp_payload(packet, IPV6_HEADER, total_length, source_ip, destination_ip)
}

fn parse_udp_payload<'a>(
    packet: &'a [u8],
    ip_header_length: usize,
    total_length: usize,
    source_ip: IpAddr,
    destination_ip: IpAddr,
) -> Result<Option<ParsedUdpDatagram<'a>>, PacketCodecError> {
    if ip_header_length + UDP_HEADER > total_length {
        return Err(PacketCodecError::InvalidIpLength);
    }
    let udp = &packet[ip_header_length..total_length];
    let source_port = u16::from_be_bytes([udp[0], udp[1]]);
    let destination_port = u16::from_be_bytes([udp[2], udp[3]]);
    let udp_length = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    if source_port == 0 || destination_port == 0 {
        return Err(PacketCodecError::InvalidUdpPort);
    }
    if udp_length < UDP_HEADER || udp_length != udp.len() {
        return Err(PacketCodecError::InvalidUdpLength);
    }
    Ok(Some(ParsedUdpDatagram {
        source_ip,
        destination_ip,
        source_port,
        destination_port,
        payload: &udp[UDP_HEADER..udp_length],
        ip_header_length,
        total_length: ip_header_length + udp_length,
    }))
}

/// Build a fresh inbound/outbound IPv4 or IPv6 UDP datagram with valid checksums.
/// The caller supplies the source/destination tuple appropriate for the injection direction.
pub fn build_udp_datagram(
    source_ip: IpAddr,
    destination_ip: IpAddr,
    source_port: u16,
    destination_port: u16,
    payload: &[u8],
) -> Result<Vec<u8>, PacketCodecError> {
    if source_port == 0 || destination_port == 0 {
        return Err(PacketCodecError::InvalidUdpPort);
    }
    if source_ip.is_ipv4() != destination_ip.is_ipv4() {
        return Err(PacketCodecError::AddressFamilyMismatch);
    }
    let udp_length = UDP_HEADER + payload.len();
    if udp_length > u16::MAX as usize {
        return Err(PacketCodecError::DatagramTooLarge);
    }

    match (source_ip, destination_ip) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            let total_length = IPV4_MIN_HEADER + udp_length;
            if total_length > u16::MAX as usize {
                return Err(PacketCodecError::DatagramTooLarge);
            }
            let mut packet = vec![0_u8; total_length];
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&(total_length as u16).to_be_bytes());
            packet[4..6].copy_from_slice(&0_u16.to_be_bytes());
            packet[6..8].copy_from_slice(&0x4000_u16.to_be_bytes()); // Don't fragment.
            packet[8] = 64;
            packet[9] = UDP_PROTOCOL;
            packet[12..16].copy_from_slice(&source.octets());
            packet[16..20].copy_from_slice(&destination.octets());
            let udp_start = IPV4_MIN_HEADER;
            write_udp_header(&mut packet[udp_start..udp_start + UDP_HEADER], source_port, destination_port, udp_length);
            packet[udp_start + UDP_HEADER..].copy_from_slice(payload);
            let udp_checksum = ipv4_udp_checksum(source, destination, &packet[udp_start..]);
            packet[udp_start + 6..udp_start + 8]
                .copy_from_slice(&udp_checksum.to_be_bytes());
            let ip_checksum = internet_checksum(&packet[..IPV4_MIN_HEADER]);
            packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());
            Ok(packet)
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            let mut packet = vec![0_u8; IPV6_HEADER + udp_length];
            packet[0] = 0x60;
            packet[4..6].copy_from_slice(&(udp_length as u16).to_be_bytes());
            packet[6] = UDP_PROTOCOL;
            packet[7] = 64;
            packet[8..24].copy_from_slice(&source.octets());
            packet[24..40].copy_from_slice(&destination.octets());
            let udp_start = IPV6_HEADER;
            write_udp_header(&mut packet[udp_start..udp_start + UDP_HEADER], source_port, destination_port, udp_length);
            packet[udp_start + UDP_HEADER..].copy_from_slice(payload);
            let udp_checksum = ipv6_udp_checksum(source, destination, &packet[udp_start..]);
            packet[udp_start + 6..udp_start + 8]
                .copy_from_slice(&udp_checksum.to_be_bytes());
            Ok(packet)
        }
        _ => Err(PacketCodecError::AddressFamilyMismatch),
    }
}

fn write_udp_header(header: &mut [u8], source_port: u16, destination_port: u16, udp_length: usize) {
    header[0..2].copy_from_slice(&source_port.to_be_bytes());
    header[2..4].copy_from_slice(&destination_port.to_be_bytes());
    header[4..6].copy_from_slice(&(udp_length as u16).to_be_bytes());
    header[6..8].fill(0);
}

fn ipv4_udp_checksum(source: Ipv4Addr, destination: Ipv4Addr, udp: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(12 + udp.len() + 1);
    pseudo.extend_from_slice(&source.octets());
    pseudo.extend_from_slice(&destination.octets());
    pseudo.push(0);
    pseudo.push(UDP_PROTOCOL);
    pseudo.extend_from_slice(&(udp.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(udp);
    let checksum = internet_checksum(&pseudo);
    if checksum == 0 { 0xffff } else { checksum }
}

fn ipv6_udp_checksum_raw(source: Ipv6Addr, destination: Ipv6Addr, udp: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(40 + udp.len() + 1);
    pseudo.extend_from_slice(&source.octets());
    pseudo.extend_from_slice(&destination.octets());
    pseudo.extend_from_slice(&(udp.len() as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, UDP_PROTOCOL]);
    pseudo.extend_from_slice(udp);
    internet_checksum(&pseudo)
}

/// Encode a computed checksum for an IPv6 UDP header. A mathematical zero is
/// transmitted as 0xFFFF because an IPv6 UDP checksum field must not be zero.
fn ipv6_udp_checksum(source: Ipv6Addr, destination: Ipv6Addr, udp: &[u8]) -> u16 {
    let checksum = ipv6_udp_checksum_raw(source, destination, udp);
    if checksum == 0 { 0xffff } else { checksum }
}

/// Standard one's-complement checksum over network-order 16-bit words.
fn internet_checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0_u64;
    let mut chunks = bytes.chunks_exact(2);
    for word in &mut chunks {
        sum += u16::from_be_bytes([word[0], word[1]]) as u64;
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += (last as u64) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_udp_round_trips_with_valid_lengths_and_ports() {
        let source: IpAddr = "192.0.2.10".parse().unwrap();
        let destination: IpAddr = "198.51.100.20".parse().unwrap();
        let packet = build_udp_datagram(source, destination, 50000, 27015, b"match-state").unwrap();
        let parsed = parse_udp_datagram(&packet).unwrap().unwrap();
        assert_eq!(parsed.source_ip, source);
        assert_eq!(parsed.destination_ip, destination);
        assert_eq!(parsed.source_port, 50000);
        assert_eq!(parsed.destination_port, 27015);
        assert_eq!(parsed.payload, b"match-state");
        assert_eq!(parsed.total_length, packet.len());
        assert_eq!(internet_checksum(&packet[..IPV4_MIN_HEADER]), 0);
    }

    #[test]
    fn ipv6_udp_round_trips_with_mandatory_nonzero_checksum() {
        let source: IpAddr = "2001:db8::10".parse().unwrap();
        let destination: IpAddr = "2001:db8:1::20".parse().unwrap();
        let packet = build_udp_datagram(source, destination, 60000, 27016, b"ipv6-state").unwrap();
        let parsed = parse_udp_datagram(&packet).unwrap().unwrap();
        assert_eq!(parsed.source_ip, source);
        assert_eq!(parsed.destination_ip, destination);
        assert_eq!(parsed.payload, b"ipv6-state");
        assert_ne!(&packet[IPV6_HEADER + 6..IPV6_HEADER + 8], &[0, 0]);
        let udp_checksum = u16::from_be_bytes([
            packet[IPV6_HEADER + 6],
            packet[IPV6_HEADER + 7],
        ]);
        let udp_payload = &packet[IPV6_HEADER..];
        assert_eq!(
            ipv6_udp_checksum_raw(
                match source { IpAddr::V6(value) => value, _ => unreachable!() },
                match destination { IpAddr::V6(value) => value, _ => unreachable!() },
                udp_payload,
            ),
            0,
            "IPv6 UDP pseudo-header checksum should validate to zero"
        );
        assert_ne!(udp_checksum, 0);
    }

    #[test]
    fn rejects_fragments_extensions_and_malformed_lengths() {
        let source: IpAddr = "192.0.2.1".parse().unwrap();
        let destination: IpAddr = "198.51.100.2".parse().unwrap();
        let mut packet = build_udp_datagram(source, destination, 50000, 27015, b"x").unwrap();
        packet[6..8].copy_from_slice(&0x2000_u16.to_be_bytes());
        assert_eq!(parse_udp_datagram(&packet), Err(PacketCodecError::FragmentedPacket));

        let source6: IpAddr = "2001:db8::1".parse().unwrap();
        let destination6: IpAddr = "2001:db8::2".parse().unwrap();
        let mut packet6 = build_udp_datagram(source6, destination6, 50000, 27015, b"x").unwrap();
        packet6[6] = 44;
        assert_eq!(parse_udp_datagram(&packet6), Err(PacketCodecError::UnsupportedIpv6Extension));

        let mut truncated = build_udp_datagram(source, destination, 50000, 27015, b"x").unwrap();
        truncated[2..4].copy_from_slice(&100_u16.to_be_bytes());
        assert_eq!(parse_udp_datagram(&truncated), Err(PacketCodecError::InvalidIpLength));
    }

    #[test]
    fn ignores_non_udp_ipv6_but_fails_open_for_extension_headers() {
        let source: IpAddr = "2001:db8::1".parse().unwrap();
        let destination: IpAddr = "2001:db8::2".parse().unwrap();
        let mut tcp = build_udp_datagram(source, destination, 50000, 27015, b"x").unwrap();
        tcp[6] = 6;
        assert_eq!(parse_udp_datagram(&tcp).unwrap(), None);

        let mut fragment = build_udp_datagram(source, destination, 50000, 27015, b"x").unwrap();
        fragment[6] = 44;
        assert_eq!(
            parse_udp_datagram(&fragment),
            Err(PacketCodecError::UnsupportedIpv6Extension)
        );
    }

    #[test]
    fn rejects_udp_length_that_does_not_match_ip_payload_length() {
        let source: IpAddr = "192.0.2.1".parse().unwrap();
        let destination: IpAddr = "198.51.100.2".parse().unwrap();
        let mut packet = build_udp_datagram(source, destination, 50000, 27015, b"payload").unwrap();
        packet[24..26].copy_from_slice(&8_u16.to_be_bytes());
        assert_eq!(parse_udp_datagram(&packet), Err(PacketCodecError::InvalidUdpLength));
    }

    #[test]
    fn rejects_invalid_ports_and_mixed_families() {
        assert_eq!(
            build_udp_datagram("192.0.2.1".parse().unwrap(), "198.51.100.2".parse().unwrap(), 0, 1, b""),
            Err(PacketCodecError::InvalidUdpPort)
        );
        assert_eq!(
            build_udp_datagram("192.0.2.1".parse().unwrap(), "2001:db8::2".parse().unwrap(), 1, 1, b""),
            Err(PacketCodecError::AddressFamilyMismatch)
        );
    }
}
