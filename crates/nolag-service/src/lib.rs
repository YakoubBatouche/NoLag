pub mod client;
pub mod discovery;
pub mod protocol;

#[cfg(windows)]
pub mod windows_service;

pub use client::{send_request, IpcClientError};
pub use discovery::{DetectedGame, UdpEndpoint, GameDiscoveryError, discover_supported_games};
pub use protocol::{
    handle_request, IpcCommand, IpcError, IpcRequest, IpcResponse, ServiceStatus,
    IPC_PROTOCOL_VERSION, MAX_IPC_LINE_BYTES,
};
