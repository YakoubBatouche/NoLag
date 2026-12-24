use crate::protocol::{handle_request, IpcCommand, IpcError, IpcRequest, IpcResponse, ServiceStatus, IPC_PROTOCOL_VERSION, MAX_IPC_LINE_BYTES};
use std::ffi::{c_void, OsStr, OsString};
use std::io::{self, Write};
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::ptr::null_mut;
use std::time::Duration;
use std::net::{IpAddr, SocketAddr};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::{PipeMode, NamedPipeServer, ServerOptions};
use tokio::sync::mpsc;
use tokio::sync::{watch, Mutex as AsyncMutex, Semaphore};
use tokio::time::timeout;
use windows_service::service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState,
    ServiceStatus as ScmServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_dispatcher;
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, LocalFree, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::System::Registry::RegFlushKey;
use windows_sys::Win32::System::Threading::{OpenProcess, WaitForSingleObject};
use std::path::{Path, PathBuf};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};
use winreg::RegKey;
use nolag_crypto::provision::{SignedSessionProvision, MAX_SESSION_UDP_DESTINATIONS};
use zeroize::{Zeroize, Zeroizing};
use nolag_proto::RouteMode;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const SERVICE_NAME: &str = "NoLagNetworkService";
const PIPE_NAME: &str = r"\\.\pipe\NoLag.Control.v1";
const REGISTRY_KEY: &str = r"SOFTWARE\NoLag";
const COORDINATOR_URL_VALUE: &str = "CoordinatorUrl";
const COORDINATOR_DEVICE_TOKEN_VALUE: &str = "CoordinatorDeviceToken";
const MAX_CONNECTIONS: usize = 32;
const MAX_PIPE_INSTANCES: usize = MAX_CONNECTIONS + 1;
const IPC_READ_TIMEOUT: Duration = Duration::from_secs(5);

const SERVICE_STOP_TIMEOUT: Duration = Duration::from_secs(30);
// Win32 SYNCHRONIZE access right; windows-sys exposes this in a different module across releases.
const PROCESS_SYNCHRONIZE: u32 = 0x0010_0000;
const SERVICE_POLL_INTERVAL: Duration = Duration::from_millis(250);

fn is_service_not_found(error: &windows_service::Error) -> bool {
    matches!(error, windows_service::Error::Winapi(io_error) if io_error.raw_os_error() == Some(1060))
}

fn wait_for_process_exit(pid: u32, deadline: Instant) -> Result<(), Box<dyn std::error::Error>> {
    let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
    if handle.is_null() {
        let code = unsafe { GetLastError() };
        // ERROR_INVALID_PARAMETER means the PID no longer exists.
        if code == 87 {
            return Ok(());
        }
        return Err(io::Error::from_raw_os_error(code as i32).into());
    }

    let remaining = deadline.saturating_duration_since(Instant::now());
    let millis = remaining.as_millis().min(u32::MAX as u128) as u32;
    let result = unsafe { WaitForSingleObject(handle, millis) };
    unsafe { CloseHandle(handle); }
    match result {
        WAIT_OBJECT_0 => Ok(()),
        WAIT_TIMEOUT => Err("NoLag service process did not exit before the 30-second deadline.".into()),
        WAIT_FAILED => Err(io::Error::last_os_error().into()),
        _ => Err(format!("Unexpected process wait result: {result}").into()),
    }
}

fn stop_and_wait(name: &str) -> Result<(), Box<dyn std::error::Error>> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = match manager.open_service(
        name,
        ServiceAccess::QUERY_STATUS | ServiceAccess::STOP,
    ) {
        Ok(service) => service,
        Err(error) if is_service_not_found(&error) => return Ok(()),
        Err(error) => return Err(error.into()),
    };

    let deadline = Instant::now() + SERVICE_STOP_TIMEOUT;
    let mut stop_requested = false;
    let mut last_process_id = None;

    loop {
        let status = service.query_status()?;
        if status.process_id.is_some() {
            last_process_id = status.process_id;
        }

        match status.current_state {
            ServiceState::Stopped => break,
            ServiceState::Running | ServiceState::Paused if !stop_requested => {
                service.stop()?;
                stop_requested = true;
            }
            _ => {}
        }

        if Instant::now() >= deadline {
            return Err(format!("{name} did not reach Stopped within 30 seconds.").into());
        }
        std::thread::sleep(SERVICE_POLL_INTERVAL);
    }

    if let Some(pid) = last_process_id {
        // Give process teardown its own full grace period after SCM reports Stopped.
        wait_for_process_exit(pid, Instant::now() + SERVICE_STOP_TIMEOUT)?;
    }
    Ok(())
}

fn normalized_driver_image_path(value: &str) -> Option<PathBuf> {
    let mut image = value.trim().trim_matches('"').to_owned();
    if let Some(rest) = image.strip_prefix(r"\??\") {
        image = rest.to_owned();
    } else if let Some(rest) = image.strip_prefix(r"\\?\") {
        image = rest.to_owned();
    }
    // A kernel-driver ImagePath is expected to be a single absolute file path.
    // Do not guess when SCM contains a service command line or a relative path.
    let path = PathBuf::from(image);
    if !path.is_absolute() || path.components().any(|component| matches!(component, std::path::Component::ParentDir)) {
        return None;
    }
    path.canonicalize().ok()
}

pub fn release_driver(install_dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    stop_and_wait(SERVICE_NAME)?;

    let install_root = install_dir.canonicalize()?;
    let expected_driver = install_root.join("drivers").join("WinDivert64.sys").canonicalize()?;
    let system = RegKey::predef(HKEY_LOCAL_MACHINE);
    let driver_service = match system.open_subkey_with_flags(
        r"SYSTEM\CurrentControlSet\Services\WinDivert",
        KEY_READ,
    ) {
        Ok(key) => key,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };

    let image_path: String = driver_service.get_value("ImagePath")?;
    let Some(actual_driver) = normalized_driver_image_path(&image_path) else {
        eprintln!("WinDivert service ImagePath could not be safely resolved; leaving the driver service untouched.");
        return Ok(());
    };
    if !actual_driver.as_os_str().to_string_lossy().eq_ignore_ascii_case(&expected_driver.as_os_str().to_string_lossy()) {
        eprintln!(
            "WinDivert service belongs to another installation ({}); leaving it untouched.",
            actual_driver.display()
        );
        return Ok(());
    }

    stop_and_wait("WinDivert")?;
    Ok(())
}

pub fn start_service_for_rollback() -> Result<(), Box<dyn std::error::Error>> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(
        SERVICE_NAME,
        ServiceAccess::QUERY_STATUS | ServiceAccess::START,
    )?;
    let deadline = Instant::now() + SERVICE_STOP_TIMEOUT;

    loop {
        let status = service.query_status()?;
        match status.current_state {
            ServiceState::Running => return Ok(()),
            ServiceState::Stopped => {
                let no_arguments: [&OsStr; 0] = [];
                service.start(&no_arguments)?;
            }
            _ => {}
        }
        if Instant::now() >= deadline {
            return Err("NoLagNetworkService did not restart during MSI rollback.".into());
        }
        std::thread::sleep(SERVICE_POLL_INTERVAL);
    }
}

pub fn purge_machine_config(install_dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    // WinDivert may leave its SCM registration behind after the kernel driver
    // is stopped. Remove it only when the service ImagePath resolves to this
    // exact NoLag installation; another product may use the same service name.
    let install_root = install_dir.canonicalize()?;
    let expected_driver = install_root.join("drivers").join("WinDivert64.sys").canonicalize()?;
    let system = RegKey::predef(HKEY_LOCAL_MACHINE);
    let driver_key = match system.open_subkey_with_flags(
        r"SYSTEM\CurrentControlSet\Services\WinDivert",
        KEY_READ,
    ) {
        Ok(key) => Some(key),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    if let Some(driver_key) = driver_key {
        let image: String = driver_key.get_value("ImagePath")?;
        drop(driver_key);
        if let Some(actual_driver) = normalized_driver_image_path(&image) {
            if actual_driver.as_os_str().to_string_lossy().eq_ignore_ascii_case(&expected_driver.as_os_str().to_string_lossy()) {
                stop_and_wait("WinDivert")?;
                let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
                match manager.open_service(
                    "WinDivert",
                    ServiceAccess::QUERY_STATUS | ServiceAccess::DELETE,
                ) {
                    Ok(service) => service.delete()?,
                    Err(error) if is_service_not_found(&error) => {}
                    Err(error) => return Err(error.into()),
                }
            } else {
                eprintln!("WinDivert ImagePath belongs to another product; preserving that service registration.");
            }
        } else {
            eprintln!("WinDivert ImagePath could not be resolved safely; preserving that service registration.");
        }
    }

    match system.delete_subkey_all(REGISTRY_KEY) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

#[derive(Clone)]
struct FlowObserverStatus {
    message: String,
}


struct ServiceRuntime {
    observer: Option<Arc<crate::windivert_observer::WinDivertFlowObserver>>,
    observer_status: FlowObserverStatus,
    trial: crate::wireguard_trial::windows::host::control::Controller,
    connect_lock: AsyncMutex<()>,
    connect_cancel: watch::Sender<u64>,
    active_connection: AsyncMutex<Option<crate::connection::windows::ActiveConnection>>,
}

impl ServiceRuntime {
    fn new(
        observer: Option<Arc<crate::windivert_observer::WinDivertFlowObserver>>,
        observer_status: FlowObserverStatus,
    ) -> Self {
        let (connect_cancel, _) = watch::channel(0_u64);
        Self {
            observer,
            observer_status,
            trial: crate::wireguard_trial::windows::host::provision::bootstrap(),
            connect_lock: AsyncMutex::new(()),
            connect_cancel,
            active_connection: AsyncMutex::new(None),
        }
    }

    async fn status(&self) -> ServiceStatus {
        let active = self.active_connection.lock().await;
        let flow_observer_active = self.observer.as_ref()
            .map(|observer| observer.is_active())
            .unwrap_or(false);
        let redirected = active.as_ref()
            .map(|connection| connection.is_healthy())
            .unwrap_or(false)
            && flow_observer_active;
        let (game_id, region_id) = if redirected {
            active.as_ref()
                .map(|connection| (Some(connection.game_id.clone()), Some(connection.region_id.clone())))
                .unwrap_or((None, None))
        } else {
            (None, None)
        };
        let observed_game_destinations = self.observer.as_ref()
            .and_then(|observer| {
                observer.packet_flow_registry().lock().ok()
                    .map(|registry| registry.observed_game_destinations(Instant::now()).into_iter().filter(|row| row.game_id == crate::RELEASE_GAME).collect::<Vec<_>>())
            })
            .unwrap_or_default();
        let capture_available = flow_observer_active;
        let message = if redirected {
            format!(
                "Game traffic for {} is being redirected through the authenticated NoLag relay in {}.",
                game_id.as_deref().unwrap_or("the selected game"),
                region_id.as_deref().unwrap_or("the selected region")
            )
        } else if capture_available {
            "WinDivert is available. No game traffic is currently being redirected.".to_owned()
        } else {
            "The Windows packet-capture backend is unavailable. No game traffic is being redirected.".to_owned()
        };

        let flow_observer_message = if redirected {
            "FLOW observation is active and the selected game's exact UDP flows are being handled by the NETWORK bridge.".to_owned()
        } else if flow_observer_active {
            format!(
                "{} {}",
                self.observer_status.message,
                self.observer.as_ref().map(|observer| observer.diagnostics()).unwrap_or_default()
            )
        } else if self.observer.is_some() {
            "The WinDivert FLOW observer stopped unexpectedly. Restart the NoLag service before connecting.".to_owned()
        } else {
            self.observer_status.message.clone()
        };

        let trial_state=self.trial.status();
        let coordinator_paired = coordinator_settings().is_ok();
        let game_test=crate::wireguard_trial::windows::host::provision::league_build();
        let verified=game_test && trial_state==crate::wireguard_trial::Status::Verified;
        let message=if game_test && self.trial.busy() {
            "Practice Tool destination route in progress. Check tunnel status before leaving.".into()
        } else {message};
        ServiceStatus {
            league_trial: crate::wireguard_trial::windows::host::provision::league_build(),
            wireguard_trial: trial_state,
            trial_destination: self.trial.destination.clone(),
            tunnel_bytes: self.trial.verified_bytes(),
            private_echo: self.trial.completed_echo(),
            service_version: crate::protocol::SERVICE_VERSION.to_owned(),
            service_state: if redirected || verified { "connected" } else { "ready" }.to_owned(),
            capture_backend: if capture_available { "WinDivert".to_owned() } else { "unavailable".to_owned() },
            capture_available,
            traffic_redirected: redirected || verified,
            relay_sample: None,
            probe_identity: provision_identity(&[PRIMARY]),
            pair_identity: load_pair().ok().map(|(_, _, identity)| identity),
            local_samples: None,
            flow_observer_active,
            flow_observer_message,
            coordinator_paired,
            observed_game_destinations,
            active_game_id: if verified {Some(crate::RELEASE_GAME.into())} else {game_id},
            active_region_id: if verified {Some("Stockholm".into())} else {region_id},
            message,
        }
    }

    async fn pair_device(&self, coordinator_url: &str, pairing_code: &str) -> Result<(), String> {
        let _guard = self.connect_lock.try_lock()
            .map_err(|_| "A connection operation is in progress.".to_owned())?;
        if self.trial.busy() || self.active_connection.lock().await.is_some() {
            return Err("Disconnect the active route before pairing this device.".to_owned());
        }
        enroll_coordinator_device(coordinator_url, pairing_code).await
    }

    async fn issue_fresh_session(
        &self,
        observer: &crate::windivert_observer::WinDivertFlowObserver,
        game_id: &str,
        region_id: &str,
    ) -> Result<(SignedSessionProvision, [u8; 32]), String> {
        if !observer.is_active() {
            return Err("The WinDivert FLOW observer is unavailable. Restart the NoLag service before connecting.".to_owned());
        }

        // A paired device always uses the authenticated HTTPS coordinator. An
        // unpaired device may use only an explicitly imported, signed v1
        // provision whose relay is the local loopback listener. This keeps the
        // documented same-PC integration test independent of AWS while making
        // it impossible for an unpaired client to choose a remote relay.
        if coordinator_settings().is_ok() {
            request_fresh_session(observer, game_id, region_id).await
        } else {
            load_local_loopback_session(game_id, region_id)
        }
    }

    async fn compare_local(&self, game: &str, region: &str)
        -> Result<[Option<crate::protocol::RelaySample>; 2], String>
    {
        let _guard = self.connect_lock.try_lock().map_err(|_| "Connection operation in progress.")?;
        if self.trial.busy() || self.active_connection.lock().await.is_some() {
            return Err("Disconnect before comparing local relays.".to_owned());
        }
        let now = unix_now().ok_or("Invalid system clock.")?;
        let ([first, second], key, _) = load_pair()?;
        let load = |signed: SignedSessionProvision| -> Result<_, String> {
            if signed.claims.game_id != game || signed.claims.region_id != region {
                return Err("Select the game and region matching the signed pair.".to_owned());
            }
            crate::connection::ProvisionedConnection::from_signed(
                signed, &key, now, vec![std::net::SocketAddr::from(([127, 0, 0, 1], 0))],
                RouteMode::SingleBest, None,
            ).map_err(|_| "Invalid signed local comparison provision.".to_owned())
        };
        let pair = [load(first)?, load(second)?];
        crate::connection::windows::compare_local(pair).await.map_err(|e| e.to_string())
    }

    async fn measure(&self, game: &str, region: &str) -> Result<crate::protocol::RelaySample, String> {
        // A new handshake replaces the relay state for this provision's session ID.
        // Serialize with Connect and refuse even an unhealthy pending game session.
        let _guard = self.connect_lock.try_lock().map_err(|_| "Connection operation in progress.")?;
        if self.trial.busy() || self.active_connection.lock().await.is_some() {
            return Err("Disconnect before testing the relay.".to_owned());
        }
        let observer = self.observer.as_ref().ok_or("The WinDivert FLOW observer is unavailable.")?;
        let (signed, public_key) = self.issue_fresh_session(observer, game, region).await?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)
            .map_err(|_| "Invalid system clock.")?.as_secs();
        let bind = if signed.claims.relay_addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let provision = crate::connection::ProvisionedConnection::from_signed(
            signed, &public_key, now, vec![bind.parse().expect("valid UDP bind")],
            RouteMode::SingleBest, None,
        ).map_err(|_| "Invalid or expired signed relay session.")?;
        timeout(Duration::from_secs(4), crate::connection::windows::measure(provision))
            .await.map_err(|_| "Relay measurement timed out.")?
            .map_err(|_| "Could not authenticate or measure the provisioned relay.".to_owned())
    }

    // Roll back only the attempt owned by this server pipe, never a newer session.
    async fn abandon(&self, owner: &Arc<()>) {
        let mut active = self.active_connection.lock().await;
        if active.as_ref().and_then(|c| c.owner.as_ref())
            .is_some_and(|current| Arc::ptr_eq(current, owner)) {
            drop(active.take());
        }
    }

    async fn disconnect(&self) {
        // Signal before waiting for the connection mutex so an attempt waiting for
        // game-flow metadata is cancelled promptly instead of blocking shutdown.
        self.connect_cancel.send_modify(|generation| {
            *generation = generation.wrapping_add(1);
        });
        let _connect_guard = self.connect_lock.lock().await;
        let mut active = self.active_connection.lock().await;
        if let Some(mut connection) = active.take() {
            connection.stop();
        }
    }

    async fn reap_unhealthy_connection(&self) {
        let _connect_guard = self.connect_lock.lock().await;
        let flow_observer_active = self.observer.as_ref()
            .map(|observer| observer.is_active())
            .unwrap_or(false);
        let mut active = self.active_connection.lock().await;
        let unhealthy = active.as_ref()
            .map(|connection| !connection.is_healthy() || !flow_observer_active)
            .unwrap_or(false);
        if unhealthy {
            if let Some(mut connection) = active.take() {
                eprintln!(
                    "NoLag FLOW observer or NETWORK capture worker stopped unexpectedly for {}. Closing the WinDivert handle and returning the flow to the normal Windows network path.",
                    connection.game_id
                );
                connection.stop();
            }
        }
    }

    async fn connect(
        &self,
        game_id: &str,
        region_id: &str,
        routing_mode: &str,
        owner: Arc<()>,
    ) -> Result<(), (String, String)> {
        // Never queue an old Connect behind another connection operation.
        let mut cancellation = self.connect_cancel.subscribe();
        let _connect_guard = self.connect_lock.try_lock().map_err(|_| (
            "connection_busy".to_owned(), "Another connection operation is in progress.".to_owned(),
        ))?;
        if self.trial.busy() || self.active_connection.lock().await.is_some() {
            return Err((
                "already_connected".to_owned(),
                "A NoLag session is already active. Disconnect it before selecting another game or region.".to_owned(),
            ));
        }

        let observer = self.observer.as_ref().ok_or_else(|| (
            "capture_backend_unavailable".to_owned(),
            "The verified WinDivert runtime is not installed or could not be loaded. No Windows traffic filters were changed.".to_owned(),
        ))?;
        if !observer.is_active() {
            return Err((
                "capture_backend_unavailable".to_owned(),
                "The WinDivert FLOW observer is no longer active. Restart the NoLag service before connecting.".to_owned(),
            ));
        }

        observer.select_game(game_id).map_err(|error| (
            "game_unavailable".to_owned(),
            format!("League is not currently detected by the FLOW observer: {error}"),
        ))?;
        let (signed, public_key) = self.issue_fresh_session(observer, game_id, region_id).await.map_err(|message| (
            "provisioning_unavailable".to_owned(),
            message,
        ))?;

        if signed.claims.game_id != game_id || !signed.claims.region_id.eq_ignore_ascii_case(region_id) {
            return Err((
                "provision_selection_mismatch".to_owned(),
                "The installed signed session provision does not match the selected game and region. Refresh the session provision before connecting.".to_owned(),
            ));
        }

        let route_mode = match routing_mode {
            "smart" => RouteMode::Smart,
            "single_best" => RouteMode::SingleBest,
            "always_multipath" => return Err((
                "multipath_not_available".to_owned(),
                "This build currently binds one local UDP interface. Choose Smart or Single Best until multi-interface binding is available.".to_owned(),
            )),
            // The current desktop IPC does not include a path selector. For manual
            // mode, choose the only provisioned path (path 0) rather than guessing
            // between multiple interfaces.
            "manual" if signed.claims.max_paths == 1 => RouteMode::Manual,
            "manual" => return Err((
                "manual_path_selection_required".to_owned(),
                "Manual routing needs an explicit path selection. Choose Smart or Single Best until the path selector is available.".to_owned(),
            )),
            _ => return Err((
                "invalid_routing_mode".to_owned(),
                "The selected routing mode is not supported by this service version.".to_owned(),
            )),
        };
        let manual_path_id = if route_mode == RouteMode::Manual { Some(0) } else { None };
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| (
                "system_clock_invalid".to_owned(),
                "Windows system time is earlier than the Unix epoch; a signed relay session cannot be validated.".to_owned(),
            ))?
            .as_secs();

        // A single wildcard bind lets Windows choose the active interface. Additional
        // paths are intentionally disabled until the UI exposes an explicit interface
        // selection and the user can verify each path.
        let local_binds = vec!["0.0.0.0:0".parse().expect("valid wildcard UDP bind")];
        let provision = crate::connection::ProvisionedConnection::from_signed(
            signed,
            &public_key,
            now_unix,
            local_binds,
            route_mode,
            manual_path_id,
        ).map_err(|error| (
            "invalid_session_provision".to_owned(),
            format!("The signed relay session could not be validated: {error}"),
        ))?;

        let connect_future = crate::connection::windows::connect(
            observer,
            provision,
            Duration::from_secs(3),
            Duration::from_secs(30),
        );
        let mut connection = tokio::select! {
            biased;
            _ = cancellation.changed() => {
                return Err(("connection_cancelled".to_owned(), "Connection cancelled.".to_owned()));
            }
            _ = tokio::time::sleep(Duration::from_secs(38)) => {
                return Err(("connection_timeout".to_owned(), "Connection deadline reached.".to_owned()));
            }
            result = connect_future => result.map_err(|error| (
                "connection_failed".to_owned(),
                format!("NoLag could not establish the authenticated game route: {error}. Normal Windows routing remains in place."),
            ))?,
        };

        let mut active = self.active_connection.lock().await;
        if cancellation.has_changed().unwrap_or(true) {
            return Err(("connection_cancelled".to_owned(), "Connection cancelled.".to_owned()));
        }
        connection.owner = Some(owner);
        *active = Some(connection);
        Ok(())
    }
}

const PRIMARY: &str = "SignedSessionProvisionJson";
const LOCAL_PAIR: &str = "LocalProbePairJson";

fn unix_now() -> Option<u64> {
    Some(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs())
}

// Signed bytes bind the complete claims and secret. Return only an opaque digest.
// Re-evaluate on status refresh so replacement or expiry invalidates old samples.
fn provision_identity(names: &[&str]) -> Option<String> {
    use sha2::{Digest, Sha256};
    let now = unix_now()?;
    let mut digest = Sha256::new();
    for name in names {
        let (signed, key) = load_provision(name).ok()?;
        signed.verify_with_public_key_bytes(&key, now).ok()?;
        digest.update(key);
        digest.update(signed.signature_bytes());
    }
    Some(format!("{:x}", digest.finalize()))
}

fn load_signed_session_provision() -> Result<(SignedSessionProvision, [u8; 32]), String> {
    load_provision(PRIMARY)
}

fn validate_local_loopback_session(
    signed: SignedSessionProvision,
    public_key: [u8; 32],
    game_id: &str,
    region_id: &str,
    now_unix: u64,
) -> Result<(SignedSessionProvision, [u8; 32]), String> {
    signed.verify_with_public_key_bytes(&public_key, now_unix)
        .map_err(|_| "The local loopback session signature or expiry check failed.".to_owned())?;

    let claims = &signed.claims;
    let loopback_relay = SocketAddr::from(([127, 0, 0, 1], 4434));
    // A local test session must still carry the v2 exact UDP destination grants
    // required by the NETWORK bridge. Its signed relay is pinned to this machine's
    // loopback listener; the relay applies a second allowlist from relay-policy.json.
    if claims.version != nolag_crypto::provision::SESSION_PROVISION_VERSION_V2
        || claims.game_id != game_id
        || !claims.region_id.eq_ignore_ascii_case(region_id)
        || claims.relay_addr != loopback_relay
        || claims.max_paths != 1
        || claims.allowed_udp_destinations.is_empty()
        || claims.allowed_udp_destinations.len() > MAX_SESSION_UDP_DESTINATIONS
    {
        return Err("The imported local test session must use the loopback relay, one path, and a non-empty exact UDP destination allowlist.".to_owned());
    }

    Ok((signed, public_key))
}

fn load_local_loopback_session(
    game_id: &str,
    region_id: &str,
) -> Result<(SignedSessionProvision, [u8; 32]), String> {
    let (signed, public_key) = load_signed_session_provision().map_err(|_| {
        "This PC is not paired with the remote coordinator and has no local loopback session installed. Pair it under Account, or initialize the local relay test first.".to_owned()
    })?;
    let now_unix = unix_now().ok_or_else(|| "The Windows system clock is invalid.".to_owned())?;
    validate_local_loopback_session(signed, public_key, game_id, region_id, now_unix)
}

fn coordinator() -> Result<(RegKey, [u8; 32]), String> {
    const PUBLIC_KEY_VALUE: &str = "CoordinatorPublicKey";
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let key = hklm.open_subkey(REGISTRY_KEY).map_err(|_| {
        "No signed relay session is installed. Configure HKLM\\SOFTWARE\\NoLag with a coordinator public key and a fresh signed session provision.".to_owned()
    })?;
    let public_key_hex: String = key.get_value(PUBLIC_KEY_VALUE).map_err(|_| {
        "The coordinator verification key is missing from HKLM\\SOFTWARE\\NoLag\\CoordinatorPublicKey.".to_owned()
    })?;
    let public_key_hex = public_key_hex.trim();
    if public_key_hex.len() != 64 || !public_key_hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("CoordinatorPublicKey must be exactly 64 hexadecimal characters (32 bytes).".to_owned());
    }
    let mut public_key = [0_u8; 32];
    for (index, pair) in public_key_hex.as_bytes().chunks_exact(2).enumerate() {
        let pair = std::str::from_utf8(pair).map_err(|_| "CoordinatorPublicKey is not valid hexadecimal.".to_owned())?;
        public_key[index] = u8::from_str_radix(pair, 16)
            .map_err(|_| "CoordinatorPublicKey is not valid hexadecimal.".to_owned())?;
    }
    Ok((key, public_key))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CoordinatorEnrollmentRequest<'a> {
    pairing_code: &'a str,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CoordinatorEnrollmentResponse {
    device_token: String,
    coordinator_public_key: String,
    paired_at_unix: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CoordinatorSessionRequest<'a> {
    game_id: &'a str,
    region_id: &'a str,
    destinations: Vec<SocketAddr>,
}

fn parse_https_coordinator_url(raw: &str) -> Result<reqwest::Url, String> {
    let mut url = reqwest::Url::parse(raw.trim())
        .map_err(|_| "Enter a valid HTTPS coordinator URL.".to_owned())?;
    if url.scheme() != "https" || url.host_str().is_none()
        || !url.username().is_empty() || url.password().is_some()
        || url.query().is_some() || url.fragment().is_some()
        || (url.path() != "/" && !url.path().is_empty())
    {
        return Err("The coordinator must be a plain HTTPS origin, without credentials, path, query or fragment.".to_owned());
    }
    url.set_path("");
    Ok(url)
}

fn coordinator_api_url(base: &reqwest::Url, path: &str) -> reqwest::Url {
    let mut url = base.clone();
    url.set_path(path);
    url.set_query(None);
    url.set_fragment(None);
    url
}

fn decode_public_key_hex(value: &str) -> Result<[u8; 32], String> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("The coordinator returned an invalid signing public key.".to_owned());
    }
    let bytes = hex::decode(value)
        .map_err(|_| "The coordinator signing public key is not valid hexadecimal.".to_owned())?;
    bytes.as_slice().try_into()
        .map_err(|_| "The coordinator signing public key must be 32 bytes.".to_owned())
}

async fn enroll_coordinator_device(coordinator_url: &str, pairing_code: &str) -> Result<(), String> {
    if !(32..=128).contains(&pairing_code.len()) {
        return Err("The one-time pairing code must contain 32–128 characters.".to_owned());
    }
    let base = parse_https_coordinator_url(coordinator_url)?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| "Could not initialise secure HTTPS for device pairing.".to_owned())?;
    let response = client.post(coordinator_api_url(&base, "/v1/enroll"))
        .json(&CoordinatorEnrollmentRequest { pairing_code })
        .send().await
        .map_err(|_| "Could not reach the HTTPS coordinator. Check the URL and server certificate.".to_owned())?;
    if !response.status().is_success() {
        return Err(format!("Device pairing was rejected by the coordinator (HTTP {}).", response.status().as_u16()));
    }
    let mut enrolled: CoordinatorEnrollmentResponse = response.json().await
        .map_err(|_| "The coordinator returned an invalid pairing response.".to_owned())?;
    let mut token = Zeroizing::new(std::mem::take(&mut enrolled.device_token));
    if token.len() != 64 || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        token.zeroize();
        return Err("The coordinator returned an invalid device token.".to_owned());
    }
    let public_key = decode_public_key_hex(&enrolled.coordinator_public_key)?;
    let base_string = base.as_str().to_owned();
    let public_key_string = hex::encode(public_key);
    let mut token_registry_value = Zeroizing::new(token.as_str().to_owned());
    let root = RegKey::predef(HKEY_LOCAL_MACHINE);
    let key = root.open_subkey_with_flags(REGISTRY_KEY, KEY_READ | KEY_WRITE)
        .map_err(|_| "The protected HKLM\\SOFTWARE\\NoLag registry key is unavailable.".to_owned())?;
    key.set_value(COORDINATOR_URL_VALUE, &base_string)
        .map_err(|_| "Could not store the coordinator URL in the protected machine registry.".to_owned())?;
    key.set_value("CoordinatorPublicKey", &public_key_string)
        .map_err(|_| "Could not store the coordinator verification key.".to_owned())?;
    key.set_value(COORDINATOR_DEVICE_TOKEN_VALUE, &*token_registry_value)
        .map_err(|_| "Could not store the device token in the protected machine registry.".to_owned())?;
    flush_coordinator_registry(&key)?;
    token.zeroize();
    token_registry_value.zeroize();
    let _ = enrolled.paired_at_unix;
    Ok(())
}

fn flush_coordinator_registry(key: &RegKey) -> Result<(), String> {
    let status = unsafe { RegFlushKey(key.raw_handle()) };
    if status == 0 {
        Ok(())
    } else {
        Err(format!("Windows could not durably flush the protected NoLag registry key (error {status})."))
    }
}

fn coordinator_settings() -> Result<(reqwest::Url, Zeroizing<String>, [u8; 32]), String> {
    let (key, public_key) = coordinator()?;
    let url: String = key.get_value(COORDINATOR_URL_VALUE)
        .map_err(|_| "This device is not paired. Open Account and pair it with your private HTTPS coordinator.".to_owned())?;
    let token: String = key.get_value(COORDINATOR_DEVICE_TOKEN_VALUE)
        .map_err(|_| "The private coordinator device token is missing. Pair this device again.".to_owned())?;
    if token.len() != 64 || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("The stored private coordinator device token is invalid. Pair this device again.".to_owned());
    }
    Ok((parse_https_coordinator_url(&url)?, Zeroizing::new(token), public_key))
}

fn is_public_unicast_destination(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            let shared = octets[0] == 100 && (64..=127).contains(&octets[1]);
            let documentation = (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
                || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
                || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113);
            let benchmarking = octets[0] == 198 && (18..=19).contains(&octets[1]);
            !ip.is_private() && !ip.is_loopback() && !ip.is_link_local()
                && !ip.is_broadcast() && !ip.is_multicast() && !ip.is_unspecified()
                && !shared && !documentation && !benchmarking
                && !(octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
                && !(octets[0] == 192 && octets[1] == 88 && octets[2] == 99)
                && octets[0] != 0 && octets[0] < 224 && octets[0] != 255
        }
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            (segments[0] & 0xe000) == 0x2000
                && !(segments[0] == 0x2001 && segments[1] == 0x0db8)
                && !ip.is_loopback() && !ip.is_multicast() && !ip.is_unspecified()
                && ip.to_ipv4_mapped().is_none()
        }
    }
}

fn exact_session_destination_list(
    destinations: &std::collections::BTreeSet<SocketAddr>,
) -> Result<Vec<SocketAddr>, String> {
    if destinations.is_empty() {
        return Err("No public League game-server UDP endpoint has been observed yet. Start the Practice Tool, enter the match and retry Connect.".to_owned());
    }
    if destinations.len() > MAX_SESSION_UDP_DESTINATIONS {
        return Err(format!(
            "{} active public League UDP endpoints were observed, but a signed session can authorize at most {}. No partial session was created; retry after unused flows close.",
            destinations.len(),
            MAX_SESSION_UDP_DESTINATIONS,
        ));
    }
    Ok(destinations.iter().copied().collect())
}

async fn request_fresh_session(
    observer: &crate::windivert_observer::WinDivertFlowObserver,
    game_id: &str,
    region_id: &str,
) -> Result<(SignedSessionProvision, [u8; 32]), String> {
    if game_id != crate::RELEASE_GAME {
        return Err("This NoLag build issues sessions for League of Legends only.".to_owned());
    }
    let (base, device_token, public_key) = coordinator_settings()?;
    let registry = observer.packet_flow_registry();
    let destinations = {
        let tracker = registry.lock()
            .map_err(|_| "The League UDP flow registry is unavailable.".to_owned())?;
        tracker.active_game_destinations(game_id).into_iter()
            .filter(|endpoint| endpoint.port() != 0 && is_public_unicast_destination(endpoint.ip()))
            .collect::<std::collections::BTreeSet<_>>()
    };
    let destination_list = exact_session_destination_list(&destinations)?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| "Could not initialise the secure coordinator connection.".to_owned())?;
    let response = client.post(coordinator_api_url(&base, "/v1/session"))
        .bearer_auth(device_token.as_str())
        .json(&CoordinatorSessionRequest {
            game_id,
            region_id,
            destinations: destination_list.clone(),
        })
        .send().await
        .map_err(|_| "The HTTPS coordinator could not issue a League session. Check your internet connection and pairing.".to_owned())?;
    if !response.status().is_success() {
        return Err(format!("The coordinator refused a fresh League session (HTTP {}).", response.status().as_u16()));
    }
    if response.content_length().is_some_and(|size| size > MAX_IPC_LINE_BYTES as u64) {
        return Err("The signed League session response exceeded the supported size limit.".to_owned());
    }
    let signed: SignedSessionProvision = response.json().await
        .map_err(|_| "The coordinator returned an invalid signed session.".to_owned())?;
    let now = unix_now().ok_or_else(|| "The Windows system clock is invalid.".to_owned())?;
    signed.verify_with_public_key_bytes(&public_key, now)
        .map_err(|_| "The coordinator session signature or expiry check failed.".to_owned())?;
    let expected = destination_list.into_iter().collect::<std::collections::BTreeSet<_>>();
    let granted = signed.claims.allowed_udp_destinations.iter().copied().collect::<std::collections::BTreeSet<_>>();
    if signed.claims.version != nolag_crypto::provision::SESSION_PROVISION_VERSION_V2
        || signed.claims.game_id != game_id || !signed.claims.region_id.eq_ignore_ascii_case(region_id)
        || !is_public_unicast_destination(signed.claims.relay_addr.ip())
        || signed.claims.relay_addr.port() == 0 || granted != expected
    {
        return Err("The signed coordinator session does not match the observed League UDP endpoints.".to_owned());
    }
    let json = Zeroizing::new(serde_json::to_string(&signed)
        .map_err(|_| "Could not securely encode the signed League session.".to_owned())?);
    let root = RegKey::predef(HKEY_LOCAL_MACHINE);
    let key = root.open_subkey_with_flags(REGISTRY_KEY, KEY_READ | KEY_WRITE)
        .map_err(|_| "The protected NoLag machine registry is unavailable.".to_owned())?;
    key.set_value(PRIMARY, &*json)
        .map_err(|_| "Could not store the short-lived League session securely.".to_owned())?;
    flush_coordinator_registry(&key)?;
    Ok((signed, public_key))
}

fn registry_material(name: &str) -> Result<(zeroize::Zeroizing<String>, [u8; 32]), String> {
    let (key, public_key) = coordinator()?;
    let provision_json: String = key.get_value(name).map_err(|_| {
        if name != PRIMARY {
            return "Two signed local diagnostic provisions are required.".to_owned();
        }
        "The signed relay session is missing from HKLM\\SOFTWARE\\NoLag\\SignedSessionProvisionJson.".to_owned()
    })?;

    let json = zeroize::Zeroizing::new(provision_json);
    if json.len() > MAX_IPC_LINE_BYTES {
        return Err("The signed session provision exceeds the supported 16 KiB limit.".to_owned());
    }
    Ok((json, public_key))
}

fn load_provision(name: &str) -> Result<(SignedSessionProvision, [u8; 32]), String> {
    let (json, key) = registry_material(name)?;
    let signed = serde_json::from_str(&json)
        .map_err(|_| "Invalid signed provision JSON.".to_owned())?;
    Ok((signed, key))
}

type VerifiedPair = ([SignedSessionProvision; 2], [u8; 32], String);

fn load_pair() -> Result<VerifiedPair, String> {
    let (json, key) = registry_material(LOCAL_PAIR)?;
    verify_pair(json.as_bytes(), key)
}

fn verify_pair(bytes: &[u8], key: [u8; 32]) -> Result<VerifiedPair, String> {
    use sha2::{Digest, Sha256};
    if bytes.len() > MAX_IPC_LINE_BYTES {
        return Err("Pair is too large.".to_owned());
    }
    let pair: [SignedSessionProvision; 2] = serde_json::from_slice(bytes)
        .map_err(|_| "Invalid signed pair JSON.".to_owned())?;
    let now = unix_now().ok_or("Invalid system clock.")?;
    nolag_crypto::provision::verify_league_loopback_pair(&pair, &key, now)
        .map_err(|_| "Invalid, expired or non-independent local pair.".to_owned())?;
    let mut digest = Sha256::new();
    digest.update(key);
    for item in &pair {
        digest.update(item.signature_bytes());
    }
    Ok((pair, key, format!("{:x}", digest.finalize())))
}

/// Operator preflight only. Read bounded input from stdin and use the same
/// signed pair verifier as the running service. Never echo the provision.
pub fn check_pair_stdin() -> Result<(), String> {
    use std::io::Read;
    use sha2::{Digest, Sha256};
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    std::io::stdin().take((MAX_IPC_LINE_BYTES + 1) as u64)
        .read_to_end(&mut bytes).map_err(|_| "Could not read pair.")?;
    let (_, key) = coordinator()?;
    verify_pair(&bytes, key)?;
    println!("VERIFIED {:x}", Sha256::digest(&*bytes));
    Ok(())
}

fn valid_runtime_request_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn runtime_response(
    request_id: Option<String>,
    ok: bool,
    status: ServiceStatus,
    error: Option<IpcError>,
) -> IpcResponse {
    IpcResponse {
        protocol_version: IPC_PROTOCOL_VERSION,
        request_id,
        ok,
        status,
        error,
    }
}

async fn handle_runtime_request(line: &[u8], runtime: &ServiceRuntime, owner: &Arc<()>) -> IpcResponse {
    let request: IpcRequest = match serde_json::from_slice(line) {
        Ok(request) => request,
        Err(_) => {
            let mut response = handle_request(line);
            response.status = runtime.status().await;
            return response;
        }
    };
    let status = runtime.status().await;
    if request.protocol_version != IPC_PROTOCOL_VERSION || !valid_runtime_request_id(&request.request_id) {
        let mut response = handle_request(line);
        response.status = status;
        return response;
    }
    let request_id = Some(request.request_id);

    // Keep the catalog for future releases. Only League may initiate work here.
    match &request.command {
        IpcCommand::Connect { game_id, .. } | IpcCommand::Probe { game_id, .. } |
        IpcCommand::CompareLocal { game_id, .. } if game_id != crate::RELEASE_GAME => {
            return runtime_response(request_id, false, status, Some(IpcError {
                code: "game_unavailable".to_owned(),
                message: "This version supports League of Legends only.".to_owned(),
            }));
        }
        _ => {}
    }

    match request.command {
        IpcCommand::PairDevice { coordinator_url, mut pairing_code } => {
            let result = runtime.pair_device(&coordinator_url, &pairing_code).await;
            pairing_code.zeroize();
            match result {
                Ok(()) => runtime_response(request_id, true, runtime.status().await, None),
                Err(message) => runtime_response(request_id, false, runtime.status().await, Some(IpcError {
                    code: "pairing_failed".to_owned(),
                    message,
                })),
            }
        }
        IpcCommand::Ping | IpcCommand::GetStatus => {
            runtime_response(request_id, true, status, None)
        }
        IpcCommand::StartPrivateTrial {} | IpcCommand::StartLeagueTrial {} | IpcCommand::StopPrivateTrial {} => {
            let start = !matches!(request.command, IpcCommand::StopPrivateTrial {});
            let correct = matches!(request.command, IpcCommand::StartLeagueTrial {}) ==
                crate::wireguard_trial::windows::host::provision::league_build();
            let accepted = if start {
                if let Ok(_guard) = runtime.connect_lock.try_lock() {
                    correct && runtime.active_connection.lock().await.is_none() && runtime.trial.request(true)
                } else { false }
            } else { runtime.trial.request(false) };
            runtime_response(request_id, accepted, runtime.status().await, (!accepted).then(|| IpcError {
                code: "trial_unavailable".into(),
                message: "No verified trial is available for this action.".into(),
            }))
        }
        IpcCommand::Connect { game_id, region_id, routing_mode } => {
            // Reuse the shared protocol validator for game/region slugs and the
            // documented routing-mode contract before performing any OS operation.
            let validated = handle_request(line);
            if let Some(error) = validated.error {
                if error.code != "capture_backend_unavailable" {
                    return runtime_response(request_id, false, status, Some(error));
                }
            }
            match runtime.connect(&game_id, &region_id, &routing_mode, owner.clone()).await {
                Ok(()) => runtime_response(request_id, true, runtime.status().await, None),
                Err((code, message)) => runtime_response(
                    request_id,
                    false,
                    runtime.status().await,
                    Some(IpcError { code, message }),
                ),
            }
        }
        IpcCommand::Disconnect => {
            runtime.disconnect().await;
            runtime_response(request_id, true, runtime.status().await, None)
        }
        IpcCommand::CompareLocal { game_id, region_id } => {
            let mut response = handle_request(line);
            if response.error.as_ref().map(|e| e.code.as_str()) != Some("probe_backend_unavailable") {
                response.status = status;
                return response;
            }
            let result = runtime.compare_local(&game_id, &region_id).await;
            let mut current = runtime.status().await;
            match result {
                Ok(samples) if current.pair_identity.is_some() && current.pair_identity == status.pair_identity => {
                    current.local_samples = Some(samples);
                    runtime_response(request_id, true, current, None)
                }
                other => runtime_response(request_id, false, current, Some(IpcError {
                    code: "comparison_unavailable".to_owned(),
                    message: other.err().unwrap_or_else(|| "Local provisions changed during testing.".to_owned()),
                })),
            }
        }
        IpcCommand::Probe { game_id, region_id } => {
            let mut response = handle_request(line);
            response.status = status;
            if response.error.as_ref().map(|e| e.code.as_str()) != Some("probe_backend_unavailable") {
                return response;
            }
            // measure() deliberately obtains and installs a fresh signed provision
            // before probing. Comparing against the pre-request identity would reject
            // every successful first test (and every refreshed session) as "changed".
            match runtime.measure(&game_id, &region_id).await {
                Ok(sample) => {
                    let mut status = runtime.status().await;
                    if status.probe_identity.is_none() {
                        return runtime_response(request_id, false, status, Some(IpcError {
                            code: "probe_provision_missing".to_owned(),
                            message: "The fresh signed relay provision could not be confirmed after testing.".to_owned(),
                        }));
                    }
                    status.relay_sample = Some(sample);
                    runtime_response(request_id, true, status, None)
                }
                Err(message) => runtime_response(request_id, false, runtime.status().await,
                    Some(IpcError { code: "probe_unavailable".to_owned(), message })),
            }
        }
    }
}

fn startup_log(event: &str) {
    // Program Files stays immutable after installation. LocalSystem writes
    // diagnostics to ProgramData instead of creating untracked files beside
    // the service executable, so Windows Installer can remove the install
    // directory completely during uninstall.
    let Some(program_data) = std::env::var_os("PROGRAMDATA").map(std::path::PathBuf::from) else {
        return;
    };
    let directory = program_data.join("NoLag").join("logs");
    if std::fs::create_dir_all(&directory).is_err() {
        return;
    }
    let path = directory.join("service-startup.log");
    if let Ok(mut file) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let timestamp = SystemTime::now().duration_since(UNIX_EPOCH)
            .map(|value| value.as_secs()).unwrap_or_default();
        let _ = writeln!(file, "{timestamp} {event}");
        let _ = file.sync_data();
    }
}

windows_service::define_windows_service!(ffi_service_main, service_main);

pub fn run_dispatcher() -> windows_service::Result<()> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
}

fn service_main(_arguments: Vec<OsString>) {
    std::panic::set_hook(Box::new(|info| {
        if let Some(location) = info.location() {
            startup_log(&format!("panic at {}:{}:{}", location.file(), location.line(), location.column()));
        } else {
            startup_log("panic without source location");
        }
    }));
    startup_log("service entrypoint entered");
    if let Err(error) = run_service() {
        startup_log(&format!("run_service returned error: {error}"));
        eprintln!("NoLag service stopped: {error}");
    } else {
        startup_log("run_service completed normally");
    }
}

fn service_status(state: ServiceState, accept_stop: bool, exit_code: u32) -> ScmServiceStatus {
    // Keep SCM in StartPending until bootstrap and the protected IPC listener exist.
    // StartService must not report success while the desktop still cannot connect.
    let starting = matches!(&state, ServiceState::StartPending);
    ScmServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if accept_stop {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: ServiceExitCode::Win32(exit_code),
        checkpoint: if starting { 1 } else { 0 },
        wait_hint: if starting { Duration::from_secs(30) } else { Duration::default() },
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
    startup_log("registering SCM control handler");
    let status = service_control_handler::register(SERVICE_NAME, handler)?;
    startup_log("SCM control handler registered");
    status.set_service_status(service_status(ServiceState::StartPending, false, 0))?;
    startup_log("SCM StartPending accepted");

    // Finish all bootstrap work and create the protected pipe before reporting
    // Running. Otherwise StartService can return while the desktop still sees
    // ERROR_PIPE_BUSY / ERROR_SEM_TIMEOUT because no listener exists yet.
    let startup = (|| -> Result<_, Box<dyn std::error::Error + Send + Sync>> {
        // FLOW observation is optional: a missing or untrusted driver package must
        // not prevent the control service from starting. This observer never redirects packets.
        startup_log("starting optional FLOW observer bootstrap");
        let flow_observer = if crate::wireguard_trial::windows::host::provision::approved_build() {
            None
        } else { match crate::windivert_observer::WinDivertFlowObserver::start() {
            Ok(observer) => {
                eprintln!("NoLag FLOW observer active; game flow metadata only, packet routing disabled.");
                Some(observer)
            }
            Err(error) => {
                eprintln!("NoLag FLOW observer unavailable; packet routing remains disabled: {error}");
                None
            }
        }
        };
        let observer_status = if flow_observer.is_some() {
            FlowObserverStatus {
                message: "FLOW observer active. It tracks game UDP flow metadata only; no packets are being redirected.".to_owned(),
            }
        } else {
            FlowObserverStatus {
                message: "FLOW observer unavailable. Install the verified WinDivert package to enable game flow metadata; no packets are being redirected.".to_owned(),
            }
        };

        startup_log("FLOW observer bootstrap complete; constructing service runtime");
        let service_runtime = Arc::new(ServiceRuntime::new(flow_observer.map(Arc::new), observer_status));
        startup_log("service runtime constructed; building Tokio runtime");
        let async_runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        startup_log("Tokio runtime built; entering it to create the protected named pipe");
        // Tokio's Windows named-pipe wrapper registers the handle with the
        // runtime IOCP driver in PollEvented::new. Build the listener while
        // this runtime is entered, then drop the guard before block_on below.
        let listening = {
            let _runtime_guard = async_runtime.enter();
            create_pipe(true)?
        };
        startup_log("protected named pipe created");
        Ok((service_runtime, async_runtime, listening))
    })();

    let (service_runtime, async_runtime, listening) = match startup {
        Ok(startup) => startup,
        Err(error) => {
            startup_log(&format!("startup failed before service became Running: {error}"));
            let _ = status.set_service_status(service_status(ServiceState::Stopped, false, 1));
            return Err(error);
        }
    };
    startup_log("reporting SCM Running");
    if let Err(error) = status.set_service_status(service_status(ServiceState::Running, true, 0)) {
        startup_log(&format!("SCM Running update failed: {error}"));
        let _ = status.set_service_status(service_status(ServiceState::Stopped, false, 1));
        return Err(error.into());
    }
    startup_log("SCM Running accepted; entering named pipe loop");

    let result = async_runtime.block_on(async {
        let watchdog_runtime = service_runtime.clone();
        let watchdog = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(250));
            loop {
                interval.tick().await;
                watchdog_runtime.reap_unhealthy_connection().await;
            }
        });

        let result = serve_named_pipe(stop_rx, service_runtime.clone(), listening).await;
        watchdog.abort();
        service_runtime.trial.request(false);
        let until = std::time::Instant::now() + Duration::from_secs(30);
        while service_runtime.trial.busy() && std::time::Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        service_runtime.disconnect().await;
        result
    });
    startup_log("named pipe loop exited; restoring owned network state");
    let restored = !service_runtime.trial.busy();
    drop(service_runtime);
    let exit_code = if restored && result.is_ok() { 0 } else { 1 };
    status.set_service_status(service_status(ServiceState::Stopped, false, exit_code))?;
    startup_log("SCM Stopped reported");
    result?;
    Ok(())
}
fn create_pipe(first_instance: bool) -> io::Result<NamedPipeServer> {
    // A normal Windows desktop install should not need a per-user registry SID
    // written by a custom elevated installer. Grant the local Interactive group
    // access, while keeping full control with SYSTEM. Remote named-pipe clients
    // are separately rejected below. This is the standard local-desktop trust
    // boundary for the single-user gaming workstation this service supports.
    const PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GRGW;;;IU)";
    let mut wide: Vec<u16> = OsStr::new(PIPE_SDDL).encode_wide().collect();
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
    runtime: Arc<ServiceRuntime>,
    mut listening: NamedPipeServer,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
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
                        let runtime = runtime.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(error) = handle_connection(connected_pipe, runtime).await {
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
    runtime: Arc<ServiceRuntime>,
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

    // This pipe accepts one request. EOF or unexpected extra input while
    // waiting for game flow cancels the future before it can start capture.
    let owner = Arc::new(());
    let connecting = matches!(serde_json::from_slice::<IpcRequest>(&line),
        Ok(IpcRequest { command: IpcCommand::Connect { .. }, .. }));
    let request = handle_runtime_request(&line, &runtime, &owner);
    let mut response = if connecting {
        match while_attached(&mut pipe, request).await {
            Some(response) => response,
            None => {
                runtime.abandon(&owner).await;
                return Ok(());
            }
        }
    } else {
        request.await
    };

    let encoded = serde_json::to_vec(&response);
    if connecting && encoded.is_err() {
        runtime.abandon(&owner).await;
    }
    let mut bytes = encoded.unwrap_or_else(|_| {
        br#"{"protocolVersion":1,"requestId":null,"ok":false,"status":{"serviceVersion":"0.1.0","serviceState":"error","captureBackend":"unavailable","captureAvailable":false,"trafficRedirected":false,"flowObserverActive":false,"flowObserverMessage":"The service could not serialize its response.","activeGameId":null,"activeRegionId":null,"message":"The service could not serialize its response."},"error":{"code":"serialization_error","message":"The service could not serialize its response."}}"#.to_vec()
    });
    if bytes.len() > MAX_IPC_LINE_BYTES {
        if connecting { runtime.abandon(&owner).await; }
        response = handle_runtime_request(b"{}", &runtime, &owner).await;
        bytes = serde_json::to_vec(&response).unwrap_or_default();
    }
    bytes.push(b'\n');
    let result = timeout(Duration::from_secs(2), async {
        pipe.write_all(&bytes).await?;
        pipe.flush().await
    }).await.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
    if connecting && result.is_err() {
        runtime.abandon(&owner).await;
    }
    result
}

async fn while_attached<R, F>(reader: &mut R, request: F) -> Option<F::Output>
where
    R: tokio::io::AsyncRead + Unpin,
    F: std::future::Future,
{
    let mut extra = [0u8; 1];
    tokio::select! {
        biased;
        _ = reader.read(&mut extra) => None,
        response = request => Some(response),
    }
}

#[cfg(test)]
mod cancellation_tests {
    use super::*;

    #[tokio::test]
    async fn windows_pipe_disconnect_cancels_pending_league_connect() {
        use tokio::net::windows::named_pipe::ClientOptions;
        timeout(Duration::from_secs(5), async {
            let name = format!(r"\\.\pipe\NoLag.Test.{}.{}",
                std::process::id(), SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos());
            let mut server = ServerOptions::new().first_pipe_instance(true)
                .reject_remote_clients(true).create(&name).unwrap();
            let mut client = ClientOptions::new().open(&name).unwrap();
            server.connect().await.unwrap();
            let request = IpcRequest {
                protocol_version: IPC_PROTOCOL_VERSION,
                request_id: "cancel-test".into(),
                command: IpcCommand::Connect {
                    game_id: "league-of-legends".into(),
                    region_id: "frankfurt".into(),
                    routing_mode: "balanced".into(),
                },
            };
            let mut bytes = serde_json::to_vec(&request).unwrap();
            bytes.push(b'\n');
            client.write_all(&bytes).await.unwrap();
            let mut frame = vec![0; bytes.len()];
            server.read_exact(&mut frame).await.unwrap();
            let parsed: IpcRequest = serde_json::from_slice(&frame).unwrap();
            assert!(matches!(parsed.command, IpcCommand::Connect { .. }));
            let (flow, ready) = tokio::sync::oneshot::channel::<()>();
            let handler = tokio::spawn(async move {
                server.write_all(b"pending\n").await.unwrap();
                while_attached(&mut server, async { ready.await.unwrap(); true }).await
            });
            let mut ack = [0; 8];
            client.read_exact(&mut ack).await.unwrap();
            assert_eq!(&ack, b"pending\n");
            drop(client);
            assert_eq!(handler.await.unwrap(), None);
            assert!(flow.send(()).is_err());
        }).await.unwrap();
    }

    #[tokio::test]
    async fn closing_pipe_discards_delayed_flow() {
        let (client, mut service) = tokio::io::duplex(64);
        let (flow, ready) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            while_attached(&mut service, async { ready.await.unwrap(); true }).await
        });
        tokio::task::yield_now().await;
        drop(client);
        assert_eq!(timeout(Duration::from_secs(1), task).await.unwrap().unwrap(), None);
        assert!(flow.send(()).is_err());
    }

    #[tokio::test]
    async fn attached_client_can_wait_for_flow() {
        let (_client, mut service) = tokio::io::duplex(64);
        let result = while_attached(&mut service, async {
            tokio::task::yield_now().await;
            true
        }).await;
        assert_eq!(result, Some(true));
    }
}

#[cfg(test)]
mod session_destination_tests {
    use super::*;

    #[test]
    fn rejects_an_over_limit_set_instead_of_silently_truncating_it() {
        let destinations = (0..=MAX_SESSION_UDP_DESTINATIONS)
            .map(|index| SocketAddr::from(([8, 8, 8, 8], 1_000 + index as u16)))
            .collect::<std::collections::BTreeSet<_>>();
        let error = exact_session_destination_list(&destinations).unwrap_err();
        assert!(error.contains("at most"));
        assert!(error.contains("No partial session"));
    }

    #[test]
    fn retains_every_destination_within_the_signed_limit() {
        let destinations = (0..MAX_SESSION_UDP_DESTINATIONS)
            .map(|index| SocketAddr::from(([8, 8, 8, 8], 1_000 + index as u16)))
            .collect::<std::collections::BTreeSet<_>>();
        let expected = destinations.iter().copied().collect::<Vec<_>>();
        assert_eq!(exact_session_destination_list(&destinations).unwrap(), expected);
    }

    #[test]
    fn rejects_an_empty_destination_set() {
        let destinations = std::collections::BTreeSet::new();
        assert!(exact_session_destination_list(&destinations).is_err());
    }
}

#[cfg(test)]
mod local_loopback_session_tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use nolag_crypto::provision::{
        SessionProvisionClaims, SESSION_PROVISION_VERSION, SESSION_PROVISION_VERSION_V2,
    };

    fn signed_provision(
        game_id: &str,
        region_id: &str,
        relay_addr: SocketAddr,
        issued_at_unix: u64,
        expires_at_unix: u64,
        version: u16,
        allowed_udp_destinations: Vec<SocketAddr>,
    ) -> (SignedSessionProvision, [u8; 32]) {
        let signing_key = SigningKey::from_bytes(&[0x35; 32]);
        let claims = SessionProvisionClaims {
            version,
            game_id: game_id.to_owned(),
            region_id: region_id.to_owned(),
            relay_addr,
            session_id: 42,
            issued_at_unix,
            expires_at_unix,
            max_paths: 1,
            allowed_udp_destinations,
        };
        let signed = SignedSessionProvision::sign(
            claims,
            [0x71; 32],
            &signing_key,
            issued_at_unix,
        ).expect("fixture provision must be valid");
        (signed, signing_key.verifying_key().to_bytes())
    }

    #[test]
    fn accepts_only_a_fresh_signed_local_league_session() {
        let relay = SocketAddr::from(([127, 0, 0, 1], 4434));
        let (signed, key) = signed_provision(
            "league-of-legends", "stockholm", relay, 1_000, 4_600,
            SESSION_PROVISION_VERSION_V2, vec!["1.1.1.1:53".parse().unwrap()],
        );
        assert!(validate_local_loopback_session(
            signed, key, "league-of-legends", "stockholm", 1_000,
        ).is_ok());
    }

    #[test]
    fn rejects_non_loopback_relays_and_non_local_ports() {
        let (remote, remote_key) = signed_provision(
            "league-of-legends", "stockholm",
            "203.0.113.20:4434".parse().unwrap(), 1_000, 4_600,
            SESSION_PROVISION_VERSION_V2, vec!["1.1.1.1:53".parse().unwrap()],
        );
        assert!(validate_local_loopback_session(
            remote, remote_key, "league-of-legends", "stockholm", 1_000,
        ).is_err());

        let (wrong_port, wrong_port_key) = signed_provision(
            "league-of-legends", "stockholm",
            "127.0.0.1:4435".parse().unwrap(), 1_000, 4_600,
            SESSION_PROVISION_VERSION_V2, vec!["1.1.1.1:53".parse().unwrap()],
        );
        assert!(validate_local_loopback_session(
            wrong_port, wrong_port_key, "league-of-legends", "stockholm", 1_000,
        ).is_err());
    }

    #[test]
    fn rejects_legacy_local_sessions_without_exact_udp_grants() {
        let relay = SocketAddr::from(([127, 0, 0, 1], 4434));
        let (legacy, key) = signed_provision(
            "league-of-legends", "stockholm", relay, 1_000, 4_600,
            SESSION_PROVISION_VERSION, Vec::new(),
        );
        assert!(validate_local_loopback_session(
            legacy, key, "league-of-legends", "stockholm", 1_000,
        ).is_err());
    }

    #[test]
    fn rejects_wrong_game_region_and_expired_sessions() {
        let relay = SocketAddr::from(([127, 0, 0, 1], 4434));
        let (wrong_game, wrong_game_key) = signed_provision(
            "valorant", "stockholm", relay, 1_000, 4_600,
            SESSION_PROVISION_VERSION, Vec::new(),
        );
        assert!(validate_local_loopback_session(
            wrong_game, wrong_game_key, "league-of-legends", "stockholm", 1_000,
        ).is_err());

        let (wrong_region, wrong_region_key) = signed_provision(
            "league-of-legends", "frankfurt", relay, 1_000, 4_600,
            SESSION_PROVISION_VERSION_V2, vec!["1.1.1.1:53".parse().unwrap()],
        );
        assert!(validate_local_loopback_session(
            wrong_region, wrong_region_key, "league-of-legends", "stockholm", 1_000,
        ).is_err());

        let (expired, expired_key) = signed_provision(
            "league-of-legends", "stockholm", relay, 1_000, 1_100,
            SESSION_PROVISION_VERSION_V2, vec!["1.1.1.1:53".parse().unwrap()],
        );
        assert!(validate_local_loopback_session(
            expired, expired_key, "league-of-legends", "stockholm", 1_100,
        ).is_err());
    }
}

