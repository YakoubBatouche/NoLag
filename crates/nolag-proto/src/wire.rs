use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use thiserror::Error;

pub const PROTOCOL_VERSION: u8 = 1;
/// Fixed header layout: 1 version + 1 kind + 8 session + 1 path + 1 flags +
/// 4 sequence + 4 flow + 8 monotonic timestamp + 16 source IP + 16 dest IP +
/// 2 source port + 2 destination port.
pub const HEADER_LEN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum PacketKind {
    Data = 1,
    Probe = 2,
    ProbeReply = 3,
    Keepalive = 4,
    PathState = 5,
    FecParity = 6,
    Close = 7,
    HandshakeInit = 8,
    HandshakeReply = 9,
}

impl TryFrom<u8> for PacketKind {
    type Error = WireError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Data),
            2 => Ok(Self::Probe),
            3 => Ok(Self::ProbeReply),
            4 => Ok(Self::Keepalive),
            5 => Ok(Self::PathState),
            6 => Ok(Self::FecParity),
            7 => Ok(Self::Close),
            8 => Ok(Self::HandshakeInit),
            9 => Ok(Self::HandshakeReply),
            other => Err(WireError::UnknownPacketKind(other)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelHeader {
    pub version: u8,
    pub kind: PacketKind,
    pub session_id: u64,
    pub path_id: u8,
    pub flags: u8,
    pub sequence: u32,
    pub flow_id: u32,
    /// Monotonic microseconds; never wall-clock time.
    pub sent_at_micros: u64,
    pub source_ip: IpAddr,
    pub destination_ip: IpAddr,
    pub source_port: u16,
    pub destination_port: u16,
}

impl Default for TunnelHeader {
    fn default() -> Self {
        Self {
            version: PROTOCOL_VERSION,
            kind: PacketKind::Keepalive,
            session_id: 0,
            path_id: 0,
            flags: 0,
            sequence: 0,
            flow_id: 0,
            sent_at_micros: 0,
            source_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            destination_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            source_port: 0,
            destination_port: 0,
        }
    }
}

impl TunnelHeader {
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0_u8; HEADER_LEN];
        out[0] = self.version;
        out[1] = self.kind as u8;
        out[2..10].copy_from_slice(&self.session_id.to_be_bytes());
        out[10] = self.path_id;
        out[11] = self.flags;
        out[12..16].copy_from_slice(&self.sequence.to_be_bytes());
        out[16..20].copy_from_slice(&self.flow_id.to_be_bytes());
        out[20..28].copy_from_slice(&self.sent_at_micros.to_be_bytes());
        out[28..44].copy_from_slice(&ip_to_wire(self.source_ip));
        out[44..60].copy_from_slice(&ip_to_wire(self.destination_ip));
        out[60..62].copy_from_slice(&self.source_port.to_be_bytes());
        out[62..64].copy_from_slice(&self.destination_port.to_be_bytes());
        out
    }

    pub fn decode(input: &[u8]) -> Result<Self, WireError> {
        if input.len() < HEADER_LEN {
            return Err(WireError::ShortHeader(input.len()));
        }
        let version = input[0];
        if version != PROTOCOL_VERSION {
            return Err(WireError::UnsupportedVersion(version));
        }
        let flags = input[11];
        if flags != 0 {
            return Err(WireError::UnsupportedFlags(flags));
        }
        Ok(Self {
            version,
            kind: PacketKind::try_from(input[1])?,
            session_id: u64::from_be_bytes(input[2..10].try_into().expect("fixed slice")),
            path_id: input[10],
            flags,
            sequence: u32::from_be_bytes(input[12..16].try_into().expect("fixed slice")),
            flow_id: u32::from_be_bytes(input[16..20].try_into().expect("fixed slice")),
            sent_at_micros: u64::from_be_bytes(input[20..28].try_into().expect("fixed slice")),
            source_ip: ip_from_wire(input[28..44].try_into().expect("fixed slice")),
            destination_ip: ip_from_wire(input[44..60].try_into().expect("fixed slice")),
            source_port: u16::from_be_bytes(input[60..62].try_into().expect("fixed slice")),
            destination_port: u16::from_be_bytes(input[62..64].try_into().expect("fixed slice")),
        })
    }
}

fn ip_to_wire(address: IpAddr) -> [u8; 16] {
    match address {
        IpAddr::V4(ip) => {
            let mut bytes = [0_u8; 16];
            bytes[10] = 0xff;
            bytes[11] = 0xff;
            bytes[12..16].copy_from_slice(&ip.octets());
            bytes
        }
        IpAddr::V6(ip) => ip.octets(),
    }
}

fn ip_from_wire(bytes: [u8; 16]) -> IpAddr {
    if bytes[..10] == [0; 10] && bytes[10] == 0xff && bytes[11] == 0xff {
        IpAddr::V4(Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]))
    } else {
        IpAddr::V6(Ipv6Addr::from(bytes))
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WireError {
    #[error("tunnel header is too short: {0} bytes")]
    ShortHeader(usize),
    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u8),
    #[error("unsupported protocol flags: {0:#04x}")]
    UnsupportedFlags(u8),
    #[error("unknown packet kind: {0}")]
    UnknownPacketKind(u8),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(source_ip: IpAddr, destination_ip: IpAddr) -> TunnelHeader {
        TunnelHeader {
            version: PROTOCOL_VERSION,
            kind: PacketKind::Data,
            session_id: 0x0102_0304_0506_0708,
            path_id: 2,
            flags: 0,
            sequence: 42,
            flow_id: 9,
            sent_at_micros: 123_456,
            source_ip,
            destination_ip,
            source_port: 27015,
            destination_port: 27016,
        }
    }

    #[test]
    fn header_round_trips_ipv4_and_ipv6() {
        let cases = [
            sample("192.0.2.10".parse().unwrap(), "198.51.100.20".parse().unwrap()),
            sample("2001:db8::1".parse().unwrap(), "2001:db8::2".parse().unwrap()),
        ];
        for header in cases {
            assert_eq!(TunnelHeader::decode(&header.encode()).unwrap(), header);
        }
    }

    #[test]
    fn decoder_rejects_short_header_unknown_kind_version_and_flags() {
        assert!(matches!(TunnelHeader::decode(&[0; 12]), Err(WireError::ShortHeader(_))));
        let mut bytes = TunnelHeader::default().encode();
        bytes[1] = 255;
        assert_eq!(TunnelHeader::decode(&bytes), Err(WireError::UnknownPacketKind(255)));
        let mut bytes = TunnelHeader::default().encode();
        bytes[0] = 255;
        assert_eq!(TunnelHeader::decode(&bytes), Err(WireError::UnsupportedVersion(255)));
        let mut bytes = TunnelHeader::default().encode();
        bytes[11] = 1;
        assert_eq!(TunnelHeader::decode(&bytes), Err(WireError::UnsupportedFlags(1)));
    }
}
