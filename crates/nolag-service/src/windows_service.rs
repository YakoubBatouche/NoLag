use crate::protocol::{handle_request, MAX_IPC_LINE_BYTES};
use std::ffi::{c_void, OsStr, OsString};
use std::io;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::ptr::null_mut;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::{PipeMode, NamedPipeServer, ServerOptions};
use tokio::sync::mpsc;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
    ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_dispatcher;
use windows_sys::Win32::Foundation::{GetLastError, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use winreg::enums::HKEY_LOCAL_MACHINE;
use winreg::RegKey;

const SERVICE_NAME: &str = "NoLagNetworkService";
const PIPE_NAME: &str = r"\\.\pipe\NoLag.Control.v1";
const REGISTRY_KEY: &str = r"SOFTWARE\NoLag";
const INSTALLER_SID_VALUE: &str = "InstallerUserSid";
const MAX_CONNECTIONS: usize = 32;
const MAX_PIPE_INSTANCES: usize = MAX_CONNECTIONS + 1;
const IPC_READ_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
struct FlowObserverStatus {
    active: bool,
    message: String,
}

windows_service::define_windows_service!(ffi_service_main, service_main);

pub fn run_dispatcher() -> windows_service::Result<()> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
}

fn service_main(_arguments: Vec<OsString>) {
    if let Err(error) = run_service() {
        eprintln!("NoLag service stopped: {error}");
    }
}

fn service_status(state: ServiceState, accept_stop: bool, exit_code: u32) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if accept_stop {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: ServiceExitCode::Win32(exit_code),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    }
}

fn run_service() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (stop_tx, stop_rx) = mpsc::unbounded_channel::<()>();
    let handler = move |event| -> ServiceControlHandlerResult {
        match event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = stop_tx.send(());
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };
    let status = service_control_handler::register(SERVICE_NAME, handler)?;
    status.set_service_status(service_status(ServiceState::Running, true, 0))?;

    // FLOW observation is optional: a missing or untrusted driver package must not
    // prevent the control service from starting. This observer never redirects packets.
    let flow_observer = match crate::windivert_observer::WinDivertFlowObserver::start() {
        Ok(observer) => {
            eprintln!("NoLag FLOW observer active; game flow metadata only, packet routing disabled.");
            Some(observer)
        }
        Err(error) => {
            eprintln!("NoLag FLOW observer unavailable; packet routing remains disabled: {error}");
            None
        }
    };
    let observer_status = if flow_observer.is_some() {
        FlowObserverStatus {
            active: true,
            message: "FLOW observer active. It tracks game UDP flow metadata only; no packets are being redirected.".to_owned(),
        }
    } else {
        FlowObserverStatus {
            active: false,
            message: "FLOW observer unavailable. Install the verified WinDivert package to enable game flow metadata; no packets are being redirected.".to_owned(),
        }
    };

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let result = runtime.block_on(serve_named_pipe(stop_rx, observer_status));
    drop(flow_observer);
    let exit_code = if result.is_ok() { 0 } else { 1 };
    status.set_service_status(service_status(ServiceState::Stopped, false, exit_code))?;
    result?;
    Ok(())
}

fn installer_user_sid() -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let key = hklm.open_subkey(REGISTRY_KEY)?;
    let sid: String = key.get_value(INSTALLER_SID_VALUE)?;
    let parts: Vec<&str> = sid.split('-').collect();
    let valid = parts.len() >= 5
        && parts[0] == "S"
        && parts[1] == "1"
        && parts.iter().skip(2).all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()));
    if !valid || sid.len() > 184 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "InstallerUserSid in HKLM\\SOFTWARE\\NoLag is missing or malformed",
        ).into());
    }
    Ok(sid)
}

fn create_pipe(first_instance: bool) -> io::Result<NamedPipeServer> {
    let sid = installer_user_sid()
        .map_err(|error| io::Error::new(io::ErrorKind::PermissionDenied, error.to_string()))?;
    // SYSTEM receives full access. Only the SID written by the elevated installer
    // receives generic read/write. The DACL is protected; no Users/Everyone ACE exists.
    let sddl = format!("D:P(A;;GA;;;SY)(A;;GRGW;;;{sid})");
    let mut wide: Vec<u16> = OsStr::new(&sddl).encode_wide().collect();
    wide.push(0);

    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    let converted = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    };
    if converted == 0 || descriptor.is_null() {
        let error = unsafe { GetLastError() };
        return Err(io::Error::from_raw_os_error(error as i32));
    }

    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let mut options = ServerOptions::new();
    options
        .pipe_mode(PipeMode::Byte)
        .reject_remote_clients(true)
        .max_instances(MAX_PIPE_INSTANCES)
        .first_pipe_instance(first_instance);

    // Tokio calls CreateNamedPipe synchronously and copies the security descriptor.
    // The descriptor is released immediately afterward with LocalFree.
    let created = unsafe {
        options.create_with_security_attributes_raw(
            PIPE_NAME,
            &attributes as *const SECURITY_ATTRIBUTES as *mut c_void,
        )
    };
    unsafe {
        LocalFree(descriptor as _);
    }
    created
}

async fn serve_named_pipe(
    mut shutdown: mpsc::UnboundedReceiver<()>,
    observer_status: FlowObserverStatus,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut listening = create_pipe(true)?;
    let permits = std::sync::Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        tokio::select! {
            connected = listening.connect() => {
                connected?;
                // Always replace the listening instance immediately after accepting a
                // client. If at capacity, drop that connection instead of leaving the
                // listener stuck in the connected state.
                let connected_pipe = listening;
                listening = create_pipe(false)?;
                match permits.clone().try_acquire_owned() {
                    Ok(permit) => {
                        let status = observer_status.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(error) = handle_connection(connected_pipe, status).await {
                                eprintln!("NoLag IPC request failed: {error}");
                            }
                        });
                    }
                    Err(_) => drop(connected_pipe),
                }
            }
            signal = shutdown.recv() => {
                let _ = signal;
                break;
            }
        }
    }
    Ok(())
}

async fn handle_connection(
    mut pipe: NamedPipeServer,
    observer_status: FlowObserverStatus,
) -> io::Result<()> {
    let mut line = Vec::with_capacity(1024);
    let mut chunk = [0_u8; 2048];
    let mut oversized = false;

    let read_result = timeout(IPC_READ_TIMEOUT, async {
        loop {
            let read = pipe.read(&mut chunk).await?;
            if read == 0 {
                return Ok::<(), io::Error>(());
            }
            let available = &chunk[..read];
            if let Some(newline) = available.iter().position(|byte| *byte == b'\n') {
                if line.len() + newline + 1 > MAX_IPC_LINE_BYTES {
                    oversized = true;
                } else {
                    line.extend_from_slice(&available[..=newline]);
                }
                break;
            }
            if line.len() + read > MAX_IPC_LINE_BYTES {
                oversized = true;
                break;
            }
            line.extend_from_slice(available);
        }
        Ok(())
    }).await;

    match read_result {
        Err(_) => return Ok(()), // idle or incomplete clients are closed after the deadline
        Ok(Err(error)) => return Err(error),
        Ok(Ok(())) => {}
    }
    if oversized {
        // Make the shared parser emit its stable request_too_large error.
        line.resize(MAX_IPC_LINE_BYTES + 1, b' ');
    }
    if line.is_empty() {
        return Ok(());
    }

    let mut response = handle_request(&line);
    response.status.flow_observer_active = observer_status.active;
    response.status.flow_observer_message = observer_status.message.clone();
    if observer_status.active {
        response.status.message = observer_status.message.clone();
    }

    let mut bytes = serde_json::to_vec(&response).unwrap_or_else(|_| {
        br#"{"protocolVersion":1,"requestId":null,"ok":false,"status":{"serviceVersion":"0.1.0","serviceState":"error","captureBackend":"unavailable","captureAvailable":false,"trafficRedirected":false,"flowObserverActive":false,"flowObserverMessage":"The service could not serialize its response.","activeGameId":null,"activeRegionId":null,"message":"The service could not serialize its response."},"error":{"code":"serialization_error","message":"The service could not serialize its response."}}"#.to_vec()
    });
    if bytes.len() > MAX_IPC_LINE_BYTES {
        response = handle_request(b"{}");
        response.status.flow_observer_active = observer_status.active;
        response.status.flow_observer_message = observer_status.message.clone();
        bytes = serde_json::to_vec(&response).unwrap_or_default();
    }
    bytes.push(b'\n');
    pipe.write_all(&bytes).await?;
    pipe.flush().await?;
    Ok(())
}
