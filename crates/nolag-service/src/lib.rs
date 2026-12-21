pub mod client;
pub mod protocol;

#[cfg(windows)]
pub mod windows_service;

pub use client::{send_request, IpcClientError};
pub use protocol::{
    handle_request, IpcCommand, IpcError, IpcRequest, IpcResponse, ServiceStatus,
    IPC_PROTOCOL_VERSION, MAX_IPC_LINE_BYTES,
};
