//! Client-side transport for the local NoLag Windows service.
//! The protocol types stay cross-platform; only the named-pipe transport is Windows-only.

use crate::protocol::{IpcRequest, IpcResponse, MAX_IPC_LINE_BYTES};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum IpcClientError {
    #[error("NoLag service IPC is available only in the Windows desktop application")]
    UnsupportedPlatform,
    #[error("failed to encode or decode the service IPC message: {0}")]
    Json(#[from] serde_json::Error),
    #[error("service IPC transport failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("connection attempt cancelled")]
    Cancelled,
    #[error("timed out waiting for the NoLag service pipe")]
    Timeout,
    #[error("service IPC message exceeded the 16 KiB limit")]
    MessageTooLarge,
    #[error("service response did not match the request ID or protocol version")]
    InvalidResponse,
}

pub async fn send_request(request: IpcRequest) -> Result<IpcResponse, IpcClientError> {
    let request_id = request.request_id.clone();
    let mut encoded = serde_json::to_vec(&request)?;
    if encoded.len() + 1 > MAX_IPC_LINE_BYTES {
        return Err(IpcClientError::MessageTooLarge);
    }
    encoded.push(b'\n');

    #[cfg(windows)]
    {
        windows_pipe::send(encoded, request_id, &request.command).await
    }
    #[cfg(not(windows))]
    {
        let _ = (encoded, request_id);
        Err(IpcClientError::UnsupportedPlatform)
    }
}

#[cfg(windows)]
mod windows_pipe {
    use super::*;
    use crate::protocol::IPC_PROTOCOL_VERSION;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::windows::named_pipe::ClientOptions;
    use tokio::time::{sleep, timeout};

    const PIPE_NAME: &str = r"\\.\pipe\NoLag.Control.v1";
    const IPC_TIMEOUT: Duration = Duration::from_secs(6);
    const CONNECT_TIMEOUT: Duration = Duration::from_secs(45);
    static CANCEL: std::sync::OnceLock<tokio::sync::watch::Sender<u64>> = std::sync::OnceLock::new();

    pub async fn send(
        encoded_request: Vec<u8>,
        expected_request_id: String,
        command: &crate::protocol::IpcCommand,
    ) -> Result<IpcResponse, IpcClientError> {
        use crate::protocol::IpcCommand;
        let cancel = CANCEL.get_or_init(|| tokio::sync::watch::channel(0).0);
        if matches!(command, IpcCommand::Disconnect) {
            cancel.send_modify(|n| *n = n.wrapping_add(1));
        }
        let connecting = matches!(command, IpcCommand::Connect { .. });
        let mut cancelled = cancel.subscribe();
        let operation = async {
            let mut pipe = timeout(IPC_TIMEOUT, async { loop {
                match ClientOptions::new().open(PIPE_NAME) {
                    Ok(pipe) => break Ok::<_, IpcClientError>(pipe),
                    Err(error)
                        if error.kind() == std::io::ErrorKind::NotFound
                            || error.raw_os_error() == Some(windows_sys::Win32::Foundation::ERROR_PIPE_BUSY as i32) =>
                    {
                        sleep(Duration::from_millis(25)).await;
                    }
                    Err(error) => return Err(IpcClientError::Io(error)),
                }
            }}).await.map_err(|_| IpcClientError::Timeout)??;

            pipe.write_all(&encoded_request).await?;
            pipe.flush().await?;

            let mut response = Vec::with_capacity(1024);
            let mut chunk = [0_u8; 2048];
            loop {
                let read = pipe.read(&mut chunk).await?;
                if read == 0 {
                    return Err(IpcClientError::InvalidResponse);
                }
                if let Some(newline) = chunk[..read].iter().position(|byte| *byte == b'\n') {
                    if response.len() + newline > MAX_IPC_LINE_BYTES {
                        return Err(IpcClientError::MessageTooLarge);
                    }
                    response.extend_from_slice(&chunk[..newline]);
                    break;
                }
                if response.len() + read > MAX_IPC_LINE_BYTES {
                    return Err(IpcClientError::MessageTooLarge);
                }
                response.extend_from_slice(&chunk[..read]);
            }

            let decoded: IpcResponse = serde_json::from_slice(&response)?;
            if decoded.protocol_version != IPC_PROTOCOL_VERSION
                || decoded.request_id.as_deref() != Some(expected_request_id.as_str())
            {
                return Err(IpcClientError::InvalidResponse);
            }
            Ok(decoded)
        };

        // A disconnect also drops a connect still waiting to open its pipe.
        let deadline = if connecting { CONNECT_TIMEOUT } else { IPC_TIMEOUT };
        tokio::select! {
            biased;
            _ = cancelled.changed(), if connecting => Err(IpcClientError::Cancelled),
            result = timeout(deadline, operation) => result.map_err(|_| IpcClientError::Timeout)?,
        }
    }
}
