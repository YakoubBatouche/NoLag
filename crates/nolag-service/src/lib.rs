#[cfg(windows)]
pub(crate) const RELEASE_GAME: &str = "league-of-legends";

#[cfg(windows)]
pub mod league_profile;
pub mod client;
pub mod handover;
pub mod wireguard_trial;
pub mod flow_tracking;
pub mod windivert_flow;
pub mod discovery;
pub mod protocol;
pub mod packet_codec;
pub mod packet_flow_registry;

#[cfg(windows)]
pub mod connection;

#[cfg(windows)]
pub mod windows_service;

#[cfg(windows)]
pub mod windivert_observer;

pub use client::{send_request, IpcClientError};
pub use flow_tracking::{FlowTrackingError, GameFlowTracker, GameProcessIdentity, UdpFlowTuple};
pub use discovery::{DetectedGame, UdpEndpoint, GameDiscoveryError, discover_supported_games};
pub use packet_codec::{build_udp_datagram, parse_udp_datagram, PacketCodecError, ParsedUdpDatagram};
pub use packet_flow_registry::{NetworkInterface, PacketDirection, PacketFlowBinding, PacketFlowRegistry, PacketFlowRegistryError};
pub use protocol::{
    handle_request, IpcCommand, IpcError, IpcRequest, IpcResponse, ServiceStatus,
    IPC_PROTOCOL_VERSION, MAX_IPC_LINE_BYTES,
};
