//! Receive-only WinDivert FLOW observer.
//!
//! This module provides a receive-only FLOW observer plus an explicit-opt-in
//! Network-layer tunnel bridge. The bridge is never started by the service unless
//! the caller supplies an authenticated tunnel session and a selected game's exact
//! UDP flow set. The desktop Connect command remains fail-closed without provisioning.

use crate::discovery::{discover_supported_games, GameDiscoveryError};
use crate::flow_tracking::GameProcessIdentity;
use crate::packet_codec::{build_udp_datagram, parse_udp_datagram};
use crate::packet_flow_registry::{
    NetworkInterface, PacketDirection, PacketFlowRegistry,
    RECENT_DESTINATION_RETENTION,
};
use crate::windivert_flow::decode_flow_event;
use nolag_core::TunnelClientError;
use crate::handover::WorkerRoutes;
use libloading::os::windows::{
    Library,
    LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
    LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use std::collections::BTreeSet;
use std::ffi::{c_char, c_void, CString};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use sha2::{Digest, Sha256};
use tokio::runtime::Handle;
use thiserror::Error;
use windows_sys::Win32::Foundation::{GetLastError, HWND};

const WINDIVERT_LAYER_NETWORK: i32 = 0;
const WINDIVERT_LAYER_FLOW: i32 = 2;
const WINDIVERT_OUTBOUND_FLAG: u32 = 1 << 17;
const WINDIVERT_IPV6_FLAG: u32 = 1 << 20;
const WINDIVERT_FLAG_SNIFF: u64 = 1;
const WINDIVERT_FLAG_RECV_ONLY: u64 = 4;
const WINDIVERT_SHUTDOWN_RECV: u32 = 1;
const WINDIVERT_ADDRESS_SIZE: usize = 80;
const WINDIVERT_ERROR_NO_DATA: u32 = 232;
const WINDIVERT_ERROR_OPERATION_ABORTED: u32 = 995;
const PROCESS_REFRESH_INTERVAL: Duration = Duration::from_secs(5);

// Exact upstream WinDivert 2.2.2-A x64 file hashes. The DLL is unsigned upstream,
// so its integrity is pinned by SHA-256; the kernel driver is both hash-pinned and
// Authenticode-verified before any WinDivert code is loaded.
const WINDIVERT_DLL_SHA256: &str =
    "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2";
const WINDIVERT_SYS_SHA256: &str =
    "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2";

type WinDivertOpenFn = unsafe extern "system" fn(
    filter: *const c_char,
    layer: i32,
    priority: i16,
    flags: u64,
) -> *mut c_void;

type WinDivertRecvFn = unsafe extern "system" fn(
    handle: *mut c_void,
    packet: *mut c_void,
    packet_len: u32,
    recv_len: *mut u32,
    address: *mut c_void,
) -> i32;

type WinDivertSendFn = unsafe extern "system" fn(
    handle: *mut c_void,
    packet: *const c_void,
    packet_len: u32,
    sent_len: *mut u32,
    address: *const c_void,
) -> i32;

type WinDivertCalcChecksumsFn = unsafe extern "system" fn(
    packet: *mut c_void,
    packet_len: u32,
    address: *mut c_void,
    flags: u64,
) -> i32;

type WinDivertShutdownFn =
    unsafe extern "system" fn(handle: *mut c_void, how: u32) -> i32;
type WinDivertCloseFn = unsafe extern "system" fn(handle: *mut c_void) -> i32;

#[derive(Debug, Error)]
pub enum FlowObserverError {
    #[error("could not locate the installed NoLag driver package: {0}")]
    DriverPackageMissing(String),
    #[error("WinDivert package trust verification failed for {path}: {reason}")]
    UntrustedPackage { path: String, reason: String },
    #[error("could not safely load the installed WinDivert runtime: {0}")]
    LibraryLoad(String),
    #[error("WinDivert runtime is missing the required export {0}")]
    MissingExport(&'static str),
    #[error("WinDivert FLOW observer could not open its receive-only handle (Windows error {0})")]
    OpenFailed(u32),
    #[error("WinDivert FLOW observer stopped unexpectedly")]
    ObserverUnavailable,
    #[error("WinDivert FLOW observer worker could not be started: {0}")]
    WorkerStart(String),
    #[error("game process discovery failed: {0}")]
    Discovery(#[from] GameDiscoveryError),
    #[error("no active selected-game UDP flows are available for network capture")]
    NoActiveNetworkFlows,
    #[error("the active tunnel has no usable relay path")]
    NoActiveRelayPath,
    #[error("the WinDivert NETWORK handle could not be opened (Windows error {0})")]
    NetworkOpenFailed(u32),
    #[error("the WinDivert NETWORK worker could not be started: {0}")]
    NetworkWorkerStart(String),
    #[error("the active game flow registry is unavailable: {0}")]
    NetworkRegistry(String),
}

struct WinDivertApi {
    _library: Library,
    open: WinDivertOpenFn,
    recv: WinDivertRecvFn,
    send: WinDivertSendFn,
    calc_checksums: WinDivertCalcChecksumsFn,
    shutdown: WinDivertShutdownFn,
    close: WinDivertCloseFn,
}

impl WinDivertApi {
    fn load(dll_path: &Path) -> Result<Self, FlowObserverError> {
        // Load only from the fixed protected installation directory; do not consult
        // PATH, the current directory or user-controlled environment variables.
        let library = unsafe {
            Library::load_with_flags(
                dll_path,
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        }
        .map_err(|error| FlowObserverError::LibraryLoad(error.to_string()))?;

        unsafe {
            let open = *library
                .get::<WinDivertOpenFn>(b"WinDivertOpen\0")
                .map_err(|_| FlowObserverError::MissingExport("WinDivertOpen"))?;
            let recv = *library
                .get::<WinDivertRecvFn>(b"WinDivertRecv\0")
                .map_err(|_| FlowObserverError::MissingExport("WinDivertRecv"))?;
            let send = *library
                .get::<WinDivertSendFn>(b"WinDivertSend\0")
                .map_err(|_| FlowObserverError::MissingExport("WinDivertSend"))?;
            let calc_checksums = *library
                .get::<WinDivertCalcChecksumsFn>(b"WinDivertHelperCalcChecksums\0")
                .map_err(|_| FlowObserverError::MissingExport("WinDivertHelperCalcChecksums"))?;
            let shutdown = *library
                .get::<WinDivertShutdownFn>(b"WinDivertShutdown\0")
                .map_err(|_| FlowObserverError::MissingExport("WinDivertShutdown"))?;
            let close = *library
                .get::<WinDivertCloseFn>(b"WinDivertClose\0")
                .map_err(|_| FlowObserverError::MissingExport("WinDivertClose"))?;
            Ok(Self { _library: library, open, recv, send, calc_checksums, shutdown, close })
        }
    }
}

#[derive(Default)]
struct FlowObserverCounters {
    events_received: AtomicU64,
    events_decoded: AtomicU64,
    accepted_game_events: AtomicU64,
    ignored_events: AtomicU64,
    decode_errors: AtomicU64,
    registry_errors: AtomicU64,
    last_receive_error: AtomicU32,
}

impl FlowObserverCounters {
    fn diagnostics(&self) -> String {
        format!(
            "FLOW diagnostics — received: {}; decoded: {}; accepted game events: {}; ignored/unmatched: {}; decode errors: {}; registry errors: {}; last receive error: {}.",
            self.events_received.load(Ordering::Relaxed),
            self.events_decoded.load(Ordering::Relaxed),
            self.accepted_game_events.load(Ordering::Relaxed),
            self.ignored_events.load(Ordering::Relaxed),
            self.decode_errors.load(Ordering::Relaxed),
            self.registry_errors.load(Ordering::Relaxed),
            self.last_receive_error.load(Ordering::Relaxed),
        )
    }
}

pub struct WinDivertFlowObserver {
    api: Arc<WinDivertApi>,
    counters: Arc<FlowObserverCounters>,
    handle: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    tracker: Arc<Mutex<PacketFlowRegistry>>,
    worker: Option<JoinHandle<()>>,
    process_refresher: Option<JoinHandle<()>>,
}

impl WinDivertFlowObserver {
    /// Start FLOW-only observation after pinning the exact runtime files and verifying
    /// the kernel driver's Authenticode signature. The expected files are
    /// <install-dir>\\drivers\\WinDivert.dll and WinDivert64.sys. Nothing is downloaded automatically.
    pub fn start() -> Result<Self, FlowObserverError> {
        let install_dir = std::env::current_exe()
            .map_err(|error| FlowObserverError::DriverPackageMissing(error.to_string()))?
            .parent()
            .ok_or_else(|| FlowObserverError::DriverPackageMissing(
                "the service executable has no parent directory".to_owned()
            ))?
            .to_path_buf();
        let driver_dir = install_dir.join("drivers");
        let dll_path = driver_dir.join("WinDivert.dll");
        let sys_path = driver_dir.join("WinDivert64.sys");

        // WinDivert 2.2.2-A ships an unsigned user-mode DLL and a signed kernel driver.
        // Pin both exact files, then additionally validate the driver's Authenticode chain.
        verify_pinned_file_sha256(&dll_path, WINDIVERT_DLL_SHA256)?;
        verify_pinned_file_sha256(&sys_path, WINDIVERT_SYS_SHA256)?;
        verify_installed_driver_signature(&sys_path)?;

        // The package directory must be ACL-protected by the installer. Safe DLL search
        // flags prevent loading dependencies from the current directory or PATH.
        let api = Arc::new(WinDivertApi::load(&dll_path)?);

        // Snapshot supported game PIDs before opening the driver handle; if discovery fails,
        // the function exits without an open handle to leak.
        let tracker = Arc::new(Mutex::new(PacketFlowRegistry::default()));
        refresh_process_snapshot(&tracker)?;

        let filter = CString::new("udp").expect("fixed FLOW filter is valid");
        let handle = unsafe {
            (api.open)(
                filter.as_ptr(),
                WINDIVERT_LAYER_FLOW,
                0,
                WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY,
            )
        };
        if handle.is_null() || handle as isize == -1 {
            return Err(FlowObserverError::OpenFailed(unsafe { GetLastError() }));
        }

        let stop = Arc::new(AtomicBool::new(false));
        let counters = Arc::new(FlowObserverCounters::default());
        let shared_handle = Arc::new(AtomicUsize::new(handle as usize));

        let worker_api = api.clone();
        let worker_tracker = tracker.clone();
        let worker_stop = stop.clone();
        let worker_shared_handle = shared_handle.clone();
        let worker_counters = counters.clone();
        let handle_value = handle as usize;
        let worker = match thread::Builder::new()
            .name("NoLag-WinDivert-FLOW".to_owned())
            .spawn(move || {
                receive_flow_events(
                    worker_api,
                    handle_value,
                    worker_tracker,
                    worker_stop,
                    worker_shared_handle,
                    worker_counters,
                );
            })
        {
            Ok(worker) => worker,
            Err(error) => {
                unsafe { (api.close)(handle); }
                return Err(FlowObserverError::WorkerStart(error.to_string()));
            }
        };

        let refresh_tracker = tracker.clone();
        let refresh_stop = stop.clone();
        let process_refresher = match thread::Builder::new()
            .name("NoLag-Game-Process-Refresh".to_owned())
            .spawn(move || {
                while !refresh_stop.load(Ordering::Acquire) {
                    thread::park_timeout(PROCESS_REFRESH_INTERVAL);
                    if refresh_stop.load(Ordering::Acquire) {
                        break;
                    }
                    if let Err(error) = refresh_process_snapshot(&refresh_tracker) {
                        eprintln!("NoLag game process refresh failed: {error}");
                    }
                }
            })
        {
            Ok(refresher) => refresher,
            Err(error) => {
                stop.store(true, Ordering::Release);
                let _ = unsafe { (api.shutdown)(handle, WINDIVERT_SHUTDOWN_RECV) };
                let _ = worker.join();
                return Err(FlowObserverError::WorkerStart(error.to_string()));
            }
        };

        Ok(Self {
            api,
            counters,
            handle: shared_handle,
            stop,
            tracker,
            worker: Some(worker),
            process_refresher: Some(process_refresher),
        })
    }

    /// Report whether the FLOW receive worker still owns its native handle.
    pub fn is_active(&self) -> bool {
        !self.stop.load(Ordering::Acquire)
            && self.handle.load(Ordering::Acquire) != 0
            && self.worker
                .as_ref()
                .map(|worker| !worker.is_finished())
                .unwrap_or(false)
            && self.process_refresher
                .as_ref()
                .map(|worker| !worker.is_finished())
                .unwrap_or(false)
    }

    pub fn packet_flow_registry(&self) -> Arc<Mutex<PacketFlowRegistry>> {
        self.tracker.clone()
    }

    /// A read-only snapshot for the Diagnostics page. It exposes counters only,
    /// never packet contents or routing state.
    pub fn diagnostics(&self) -> String {
        self.counters.diagnostics()
    }

    pub fn select_game(&self, game_id: &str) -> Result<(), crate::packet_flow_registry::PacketFlowRegistryError> {
        self.tracker
            .lock()
            .map_err(|_| crate::packet_flow_registry::PacketFlowRegistryError::LockPoisoned)?
            .select_game(game_id)
    }

    /// Start an exact-flow Network-layer bridge for the selected game.
    ///
    /// This is intentionally separate from FLOW observation. It requires a previously
    /// authenticated relay session and an explicit active-path list. The generated filter
    /// contains only the currently registered game UDP 5-tuples; an empty or ambiguous
    /// flow set is rejected before a NETWORK handle is opened.
    pub fn start_network_bridge(
        &self,
        routes: WorkerRoutes,
        runtime: Handle,
        allowed_destinations: &BTreeSet<SocketAddr>,
    ) -> Result<WinDivertNetworkBridge, FlowObserverError> {
        if !self.is_active() {
            return Err(FlowObserverError::ObserverUnavailable);
        }
        let filter = self.tracker
            .lock()
            .map_err(|_| FlowObserverError::NetworkRegistry("packet-flow registry lock is poisoned".to_owned()))?
            .network_filter_for_destinations(allowed_destinations)
            .map_err(|error| FlowObserverError::NetworkRegistry(error.to_string()))?;
        if filter == "false" {
            return Err(FlowObserverError::NoActiveNetworkFlows);
        }
        let lease = routes.try_lease()
            .ok_or(FlowObserverError::ObserverUnavailable)?;
        let route = lease.as_ref().ok_or(FlowObserverError::ObserverUnavailable)?;
        let path_ids = route.paths();
        let valid_paths = route.session().path_ids();
        let unique_paths: std::collections::HashSet<u8> = path_ids.iter().copied().collect();
        if path_ids.is_empty()
            || path_ids.len() > 3
            || unique_paths.len() != path_ids.len()
            || path_ids.iter().any(|path| !valid_paths.contains(path)) {
            return Err(FlowObserverError::NoActiveRelayPath);
        }

        let filter_c = CString::new(filter.as_bytes())
            .map_err(|error| FlowObserverError::NetworkRegistry(error.to_string()))?;
        let handle = unsafe {
            (self.api.open)(
                filter_c.as_ptr(),
                WINDIVERT_LAYER_NETWORK,
                0,
                0,
            )
        };
        if handle.is_null() || handle as isize == -1 {
            return Err(FlowObserverError::NetworkOpenFailed(unsafe { GetLastError() }));
        }

        let shared_handle = Arc::new(AtomicUsize::new(handle as usize));
        let stop = Arc::new(AtomicBool::new(false));

        let capture_api = self.api.clone();
        let capture_registry = self.tracker.clone();
        let capture_routes = routes.clone();
        let capture_runtime = runtime.clone();
        let capture_handle = handle as usize;
        let capture_stop = stop.clone();
        let capture_thread = match thread::Builder::new()
            .name("NoLag-WinDivert-NETWORK-RX".to_owned())
            .spawn(move || {
                capture_network_packets(
                    capture_api,
                    capture_handle,
                    capture_registry,
                    capture_routes,
                    capture_runtime,
                    capture_stop,
                );
            }) {
            Ok(worker) => worker,
            Err(error) => {
                unsafe { (self.api.close)(handle); }
                return Err(FlowObserverError::NetworkWorkerStart(error.to_string()));
            }
        };

        let reply_api = self.api.clone();
        let reply_registry = self.tracker.clone();
        let reply_routes = routes.clone();
        let reply_handle = shared_handle.clone();
        let reply_stop = stop.clone();
        let reply_runtime = runtime.clone();
        let reply_thread = match thread::Builder::new()
            .name("NoLag-WinDivert-NETWORK-TX".to_owned())
            .spawn(move || {
                inject_tunnel_replies(
                    reply_api,
                    reply_handle,
                    reply_registry,
                    reply_routes,
                    reply_runtime,
                    reply_stop,
                );
            }) {
            Ok(worker) => worker,
            Err(error) => {
                stop.store(true, Ordering::Release);
                let _ = unsafe { (self.api.shutdown)(handle, WINDIVERT_SHUTDOWN_RECV) };
                let _ = capture_thread.join();
                unsafe { (self.api.close)(handle); }
                return Err(FlowObserverError::NetworkWorkerStart(error.to_string()));
            }
        };

        Ok(WinDivertNetworkBridge {
            api: self.api.clone(),
            handle: shared_handle,
            stop,
            capture_thread: Some(capture_thread),
            reply_thread: Some(reply_thread),
            filter,
        })
    }

    pub fn stop(&mut self) {
        let already_stopped = self.stop.swap(true, Ordering::AcqRel);
        let handle_value = self.handle.swap(0, Ordering::AcqRel);
        if !already_stopped && handle_value != 0 {
            let handle = handle_value as *mut c_void;
            // FLOW layer is SNIFF | RECV_ONLY; shutdown only stops future receive events.
            let _ = unsafe { (self.api.shutdown)(handle, WINDIVERT_SHUTDOWN_RECV) };
        }
        // Always join both workers, even when the receive thread marked the observer
        // stopped itself after a fatal native error. Dropping JoinHandles detaches them.
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        if let Some(refresher) = self.process_refresher.take() {
            refresher.thread().unpark();
            let _ = refresher.join();
        }
    }
}

impl Drop for WinDivertFlowObserver {
    fn drop(&mut self) {
        self.stop();
    }
}

fn refresh_process_snapshot(
    tracker: &Arc<Mutex<PacketFlowRegistry>>,
) -> Result<(), FlowObserverError> {
    let games = discover_supported_games()?;
    let processes = games
        .into_iter()
        .map(|game| GameProcessIdentity {
            game_id: game.game_id,
            process_id: game.process_id,
            process_name: game.process_name,
        })
        .collect();
    let mut registry = tracker
        .lock()
        .map_err(|_| FlowObserverError::NetworkRegistry("packet-flow registry lock is poisoned".to_owned()))?;
    registry.set_process_snapshot(processes);
    let expired = registry.expire_recent_destinations(Instant::now(), RECENT_DESTINATION_RETENTION);
    if expired > 0 {
        eprintln!("NoLag expired {expired} old game UDP destination observations.");
    }
    Ok(())
}

fn receive_flow_events(
    api: Arc<WinDivertApi>,
    handle_value: usize,
    tracker: Arc<Mutex<PacketFlowRegistry>>,
    stop: Arc<AtomicBool>,
    shared_handle: Arc<AtomicUsize>,
    counters: Arc<FlowObserverCounters>,
) {
    let handle = handle_value as *mut c_void;
    // Ten u64 words provide 8-byte alignment for the native 80-byte address record.
    let mut address = [0_u64; WINDIVERT_ADDRESS_SIZE / 8];
    // A new game's first UDP flow event can arrive between the five-second process
    // snapshots. Refresh on an unknown PID, but rate-limit scans to avoid turning
    // arbitrary background UDP activity into repeated process-table enumeration.
    let mut last_unknown_pid_refresh = Instant::now() - Duration::from_secs(2);
    while !stop.load(Ordering::Acquire) {
        let received = unsafe {
            (api.recv)(
                handle,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                address.as_mut_ptr() as *mut c_void,
            )
        };
        if received == 0 {
            let error = unsafe { GetLastError() };
            if stop.load(Ordering::Acquire)
                || error == WINDIVERT_ERROR_NO_DATA
                || error == WINDIVERT_ERROR_OPERATION_ABORTED
            {
                break;
            }
            counters.last_receive_error.store(error, Ordering::Relaxed);
            eprintln!("NoLag WinDivert FLOW receive failed with Windows error {error}");
            break;
        }

        let bytes = unsafe {
            std::slice::from_raw_parts(
                address.as_ptr() as *const u8,
                WINDIVERT_ADDRESS_SIZE,
            )
        };
        counters.events_received.fetch_add(1, Ordering::Relaxed);
        match decode_flow_event(bytes) {
            Ok(Some(event)) => {
                counters.events_decoded.fetch_add(1, Ordering::Relaxed);
                let known_process = tracker
                    .lock()
                    .map(|registry| registry.contains_process(event.process_id))
                    .unwrap_or(false);
                if !known_process
                    && last_unknown_pid_refresh.elapsed() >= Duration::from_secs(1)
                {
                    if let Err(error) = refresh_process_snapshot(&tracker) {
                        eprintln!("NoLag could not refresh supported game PIDs for a new FLOW event: {error}");
                    }
                    last_unknown_pid_refresh = Instant::now();
                }

                if let Ok(mut registry) = tracker.lock() {
                    match registry.apply_flow_event(&event, Instant::now()) {
                        Ok(true) => {
                            counters.accepted_game_events.fetch_add(1, Ordering::Relaxed);
                        }
                        Ok(false) => {
                            counters.ignored_events.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(error) => {
                            counters.registry_errors.fetch_add(1, Ordering::Relaxed);
                            eprintln!("NoLag rejected game UDP flow event: {error}");
                        }
                    }
                } else {
                    counters.registry_errors.fetch_add(1, Ordering::Relaxed);
                }
            }
            Ok(None) => {
                counters.ignored_events.fetch_add(1, Ordering::Relaxed);
            }
            Err(error) => {
                counters.decode_errors.fetch_add(1, Ordering::Relaxed);
                eprintln!("NoLag ignored malformed WinDivert FLOW event: {error}");
            }
        }
    }
    // A receive-worker exit is terminal for the observer. Stop the process refresher
    // as well, including on unexpected native receive errors.
    stop.store(true, Ordering::Release);
    // Publish the closed state before CloseHandle so Stop cannot race a stale handle.
    shared_handle.store(0, Ordering::Release);
    unsafe {
        (api.close)(handle);
    }
}

fn verify_pinned_file_sha256(path: &Path, expected: &str) -> Result<(), FlowObserverError> {
    if !path.is_file() {
        return Err(FlowObserverError::DriverPackageMissing(path.display().to_string()));
    }
    let contents = std::fs::read(path).map_err(|error| {
        FlowObserverError::DriverPackageMissing(format!("{} ({error})", path.display()))
    })?;
    let actual = format!("{:x}", Sha256::digest(&contents));
    if actual != expected {
        return Err(FlowObserverError::UntrustedPackage {
            path: path.display().to_string(),
            reason: format!("SHA-256 mismatch for pinned WinDivert 2.2.2-A file (expected {expected}, got {actual})"),
        });
    }
    Ok(())
}

fn verify_installed_driver_signature(path: &Path) -> Result<(), FlowObserverError> {
    use std::os::windows::ffi::OsStrExt;
    use std::mem::size_of;
    use windows_sys::Win32::Security::WinTrust::{
        WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2,
        WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
        WTD_CHOICE_FILE, WTD_DISABLE_MD2_MD4, WTD_REVOKE_WHOLECHAIN,
        WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
        WTD_UICONTEXT_INSTALL,
    };

    if !path.is_file() {
        return Err(FlowObserverError::DriverPackageMissing(path.display().to_string()));
    }

    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);
    let mut file_info = WINTRUST_FILE_INFO::default();
    file_info.cbStruct = size_of::<WINTRUST_FILE_INFO>() as u32;
    file_info.pcwszFilePath = wide.as_ptr();

    let mut trust_data = WINTRUST_DATA::default();
    trust_data.cbStruct = size_of::<WINTRUST_DATA>() as u32;
    trust_data.dwUIChoice = WTD_UI_NONE;
    trust_data.fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN;
    trust_data.dwUnionChoice = WTD_CHOICE_FILE;
    trust_data.Anonymous = WINTRUST_DATA_0 { pFile: &mut file_info };
    trust_data.dwStateAction = WTD_STATEACTION_VERIFY;
    trust_data.dwProvFlags = WTD_DISABLE_MD2_MD4;
    trust_data.dwUIContext = WTD_UICONTEXT_INSTALL;

    // The LocalSystem service has no interactive desktop. WinVerifyTrust generic
    // Authenticode policy verifies the trust chain and signature; production releases
    // still require a separately pinned vendor identity and signed driver manifest.
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let result = unsafe {
        WinVerifyTrust(
            -1isize as HWND,
            &mut action,
            &mut trust_data as *mut WINTRUST_DATA as *mut c_void,
        )
    };

    trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
    let _ = unsafe {
        WinVerifyTrust(
            -1isize as HWND,
            &mut action as *mut _,
            &mut trust_data as *mut WINTRUST_DATA as *mut c_void,
        )
    };

    if result != 0 {
        return Err(FlowObserverError::UntrustedPackage {
            path: path.display().to_string(),
            reason: format!("WinVerifyTrust returned 0x{:08X}", result as u32),
        });
    }
    Ok(())
}

const MAX_NETWORK_PACKET_SIZE: usize = 65_575;
const NETWORK_RECEIVE_TIMEOUT: Duration = Duration::from_millis(200);

pub struct WinDivertNetworkBridge {
    api: Arc<WinDivertApi>,
    handle: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    capture_thread: Option<JoinHandle<()>>,
    reply_thread: Option<JoinHandle<()>>,
    filter: String,
}

impl WinDivertNetworkBridge {
    pub fn filter(&self) -> &str { &self.filter }

    pub fn is_active(&self) -> bool {
        !self.stop.load(Ordering::Acquire)
            && self.handle.load(Ordering::Acquire) != 0
            && self.capture_thread.as_ref().map(|worker| !worker.is_finished()).unwrap_or(false)
            && self.reply_thread.as_ref().map(|worker| !worker.is_finished()).unwrap_or(false)
    }

    pub fn stop(&mut self) {
        // Always perform native cleanup, even when a worker already marked the
        // bridge unhealthy. The handle must be shut down, joined and closed.
        self.stop.store(true, Ordering::Release);
        let handle_value = self.handle.load(Ordering::Acquire);
        if handle_value != 0 {
            let handle = handle_value as *mut c_void;
            // Shutdown only receive. The reply worker may finish an in-flight send before
            // it sees the stop flag and exits; the native handle is closed after both join.
            let _ = unsafe { (self.api.shutdown)(handle, WINDIVERT_SHUTDOWN_RECV) };
        }
        if let Some(worker) = self.capture_thread.take() {
            let _ = worker.join();
        }
        if let Some(worker) = self.reply_thread.take() {
            let _ = worker.join();
        }
        let handle_value = self.handle.swap(0, Ordering::AcqRel);
        if handle_value != 0 {
            unsafe { (self.api.close)(handle_value as *mut c_void); }
        }
    }
}

impl Drop for WinDivertNetworkBridge {
    fn drop(&mut self) { self.stop(); }
}

fn network_packet_metadata(address: &[u8]) -> Option<(PacketDirection, NetworkInterface)> {
    if address.len() < WINDIVERT_ADDRESS_SIZE { return None; }
    let bitfield = u32::from_le_bytes(address[8..12].try_into().ok()?);
    let layer = bitfield & 0xff;
    if layer != WINDIVERT_LAYER_NETWORK as u32 { return None; }
    let direction = if bitfield & WINDIVERT_OUTBOUND_FLAG != 0 {
        PacketDirection::Outbound
    } else {
        PacketDirection::Inbound
    };
    let index = u32::from_le_bytes(address[16..20].try_into().ok()?);
    let subinterface_index = u32::from_le_bytes(address[20..24].try_into().ok()?);
    Some((direction, NetworkInterface { index, subinterface_index }))
}

fn send_captured_packet(
    api: &WinDivertApi,
    handle: *mut c_void,
    packet: &[u8],
    address: &[u64; WINDIVERT_ADDRESS_SIZE / 8],
) -> bool {
    let mut sent = 0_u32;
    unsafe {
        (api.send)(
            handle,
            packet.as_ptr() as *const c_void,
            packet.len() as u32,
            &mut sent,
            address.as_ptr() as *const c_void,
        ) != 0 && sent as usize == packet.len()
    }
}

fn capture_network_packets(
    api: Arc<WinDivertApi>,
    handle_value: usize,
    registry: Arc<Mutex<PacketFlowRegistry>>,
    routes: WorkerRoutes,
    runtime: Handle,
    stop: Arc<AtomicBool>,
) {
    let handle = handle_value as *mut c_void;
    let mut packet = vec![0_u8; MAX_NETWORK_PACKET_SIZE];
    let mut address = [0_u64; WINDIVERT_ADDRESS_SIZE / 8];

    loop {
        let mut received = 0_u32;
        let ok = unsafe {
            (api.recv)(
                handle,
                packet.as_mut_ptr() as *mut c_void,
                packet.len() as u32,
                &mut received,
                address.as_mut_ptr() as *mut c_void,
            )
        };
        if ok == 0 {
            let error = unsafe { GetLastError() };
            if stop.load(Ordering::Acquire)
                && (error == WINDIVERT_ERROR_NO_DATA || error == WINDIVERT_ERROR_OPERATION_ABORTED)
            {
                break;
            }
            if error == WINDIVERT_ERROR_NO_DATA {
                continue;
            }
            if error == WINDIVERT_ERROR_OPERATION_ABORTED {
                if stop.load(Ordering::Acquire) { break; }
                eprintln!("NoLag NETWORK receive was aborted unexpectedly (Windows error {error}).");
                break;
            }
            eprintln!("NoLag NETWORK receive failed with Windows error {error}; stopping capture.");
            break;
        }
        if received == 0 || received as usize > packet.len() {
            continue;
        }

        let original = &packet[..received as usize];
        if stop.load(Ordering::Acquire) {
            if !send_captured_packet(&api, handle, original, &address) {
                    stop.store(true, Ordering::Release);
                eprintln!("NoLag could not reinject a queued packet while stopping the tunnel.");
            }
            continue;
        }
        let Some((direction, interface)) = network_packet_metadata(unsafe {
            std::slice::from_raw_parts(
                address.as_ptr() as *const u8,
                WINDIVERT_ADDRESS_SIZE,
            )
        }) else {
            if !send_captured_packet(&api, handle, original, &address) {
                    stop.store(true, Ordering::Release);
                eprintln!("NoLag could not reinject a packet with unknown NETWORK metadata.");
            }
            continue;
        };

        let datagram = match parse_udp_datagram(original) {
            Ok(Some(datagram)) => datagram,
            Ok(None) | Err(_) => {
                if !send_captured_packet(&api, handle, original, &address) {
                    stop.store(true, Ordering::Release);
                    eprintln!("NoLag could not reinject an unsupported or malformed UDP packet.");
                }
                continue;
            }
        };

        let binding = {
            match registry.lock() {
                Ok(mut registry) => registry.resolve_packet(
                    &datagram,
                    direction,
                    interface,
                    std::time::Instant::now(),
                ),
                Err(_) => Err(crate::packet_flow_registry::PacketFlowRegistryError::LockPoisoned),
            }
        };

        match (direction, binding) {
            (PacketDirection::Outbound, Ok(Some(binding))) => {
                if binding.direct_fallback {
                    if !send_captured_packet(&api, handle, original, &address) {
                    stop.store(true, Ordering::Release);
                        eprintln!("NoLag direct fallback reinjection failed while recovery timer was active.");
                    }
                    continue;
                }
                let lease = runtime.block_on(routes.lease());
                let Some(route) = lease.as_ref().filter(|_| !stop.load(Ordering::Acquire)) else {
                    if let Ok(mut registry) = registry.lock() {
                        let _ = registry.mark_direct_fallback(
                            binding.flow_id,
                            std::time::Instant::now() + Duration::from_secs(5),
                        );
                    }
                    if !send_captured_packet(&api, handle, original, &address) {
                    stop.store(true, Ordering::Release);
                        eprintln!("NoLag direct fallback reinjection failed: no relay paths are active.");
                    }
                    continue;
                };
                let result = runtime.block_on(route.session().send_game_packet(
                    binding.flow_id,
                    datagram.source_ip,
                    datagram.source_port,
                    datagram.destination_ip,
                    datagram.destination_port,
                    datagram.payload,
                    route.paths(),
                ));
                match result {
                    Ok(sent) if sent > 0 => {
                        // At least one authenticated relay copy was sent. Do not also
                        // inject the original packet directly.
                    }
                    Ok(_) | Err(_) => {
                        if let Ok(mut registry) = registry.lock() {
                            let _ = registry.mark_direct_fallback(
                                binding.flow_id,
                                std::time::Instant::now() + Duration::from_secs(5),
                            );
                        }
                        if !send_captured_packet(&api, handle, original, &address) {
                    stop.store(true, Ordering::Release);
                            eprintln!("NoLag could not restore direct game traffic after tunnel send failure.");
                        }
                    }
                }
            }
            (PacketDirection::Inbound, Ok(Some(binding))) => {
                if binding.direct_fallback {
                    if !send_captured_packet(&api, handle, original, &address) {
                    stop.store(true, Ordering::Release);
                        eprintln!("NoLag could not reinject a direct reply during tunnel recovery.");
                    }
                }
                // Otherwise the direct response is suppressed; an authenticated relay reply
                // is injected by the RX worker below.
            }
            (_, Ok(None)) | (_, Err(_)) => {
                // Unknown, stale, ambiguous or no-longer-selected traffic remains on the
                // original Windows route, unchanged.
                if !send_captured_packet(&api, handle, original, &address) {
                    stop.store(true, Ordering::Release);
                    eprintln!("NoLag could not reinject a packet outside the selected game flow set.");
                }
            }
        }
    }
    // A fatal receive failure makes this bridge unhealthy. Stop new receives
    // immediately; the service watchdog will join the workers and close the handle.
    if !stop.swap(true, Ordering::AcqRel) {
        let _ = unsafe { (api.shutdown)(handle, WINDIVERT_SHUTDOWN_RECV) };
    }
}

fn make_inbound_network_address(interface: NetworkInterface, is_ipv6: bool) -> [u64; WINDIVERT_ADDRESS_SIZE / 8] {
    let mut address = [0_u64; WINDIVERT_ADDRESS_SIZE / 8];
    let bytes = unsafe {
        std::slice::from_raw_parts_mut(
            address.as_mut_ptr() as *mut u8,
            WINDIVERT_ADDRESS_SIZE,
        )
    };
    // NETWORK layer, inbound direction, no event flags. IPv6 is a metadata flag;
    // the IP version is also present in the packet header.
    let bitfield = if is_ipv6 { WINDIVERT_IPV6_FLAG } else { 0 };
    bytes[8..12].copy_from_slice(&bitfield.to_le_bytes());
    bytes[16..20].copy_from_slice(&interface.index.to_le_bytes());
    bytes[20..24].copy_from_slice(&interface.subinterface_index.to_le_bytes());
    address
}

fn inject_tunnel_replies(
    api: Arc<WinDivertApi>,
    handle: Arc<AtomicUsize>,
    registry: Arc<Mutex<PacketFlowRegistry>>,
    routes: WorkerRoutes,
    runtime: Handle,
    stop: Arc<AtomicBool>,
) {
    while !stop.load(Ordering::Acquire) {
        // Keep this lease through the native send, including tuple validation.
        let lease = runtime.block_on(routes.lease());
        let Some(route) = lease.as_ref() else {
            stop.store(true, Ordering::Release);
            break;
        };
        let received = runtime.block_on(route.session().recv_game_packet(NETWORK_RECEIVE_TIMEOUT));
        if stop.load(Ordering::Acquire) { break; }
        let packet = match received {
            Ok(packet) => packet,
            Err(TunnelClientError::ReceiveTimeout) => continue,
            Err(error) => {
                if stop.load(Ordering::Acquire) { break; }
                // A closed/faulted tunnel receiver is terminal for this bridge.
                // Mark it unhealthy so the service watchdog closes the WinDivert
                // handle and restores the selected game's normal Windows route.
                eprintln!("NoLag tunnel reply receiver failed; stopping the capture bridge: {error}");
                stop.store(true, Ordering::Release);
                break;
            }
        };

        let binding = match registry.lock() {
            Ok(registry) => registry.binding_for_flow_id(packet.flow_id),
            Err(_) => None,
        };
        let Some(binding) = binding else {
            // The game process exited or the FLOW endpoint was deleted; never inject a
            // late tunnel datagram into a reused socket or a different game's traffic.
            continue;
        };

        if packet.source_ip != binding.tuple.remote_address
            || packet.source_port != binding.tuple.remote_port
            || packet.destination_ip != binding.tuple.local_address
            || packet.destination_port != binding.tuple.local_port
        {
            eprintln!("NoLag rejected a tunnel reply whose tuple no longer matches its game flow.");
            continue;
        }

        let mut raw = match build_udp_datagram(
            packet.source_ip,
            packet.destination_ip,
            packet.source_port,
            packet.destination_port,
            &packet.payload,
        ) {
            Ok(raw) => raw,
            Err(error) => {
                eprintln!("NoLag could not construct a returned UDP packet: {error}");
                continue;
            }
        };
        let mut address = make_inbound_network_address(
            binding.interface,
            packet.source_ip.is_ipv6(),
        );
        let address_ptr = address.as_mut_ptr() as *mut c_void;
        let checksums_ok = unsafe {
            (api.calc_checksums)(
                raw.as_mut_ptr() as *mut c_void,
                raw.len() as u32,
                address_ptr,
                0,
            )
        };
        if checksums_ok == 0 {
            if let Ok(mut registry) = registry.lock() {
                let _ = registry.mark_direct_fallback(
                    binding.flow_id,
                    std::time::Instant::now() + Duration::from_secs(5),
                );
            }
            eprintln!("NoLag could not calculate checksums for an inbound tunnel reply.");
            continue;
        }

        let handle_value = handle.load(Ordering::Acquire);
        if handle_value == 0 || stop.load(Ordering::Acquire) { break; }
        let mut sent = 0_u32;
        let send_ok = unsafe {
            (api.send)(
                handle_value as *mut c_void,
                raw.as_ptr() as *const c_void,
                raw.len() as u32,
                &mut sent,
                address.as_ptr() as *const c_void,
            )
        };
        if send_ok == 0 || sent as usize != raw.len() {
            if let Ok(mut registry) = registry.lock() {
                let _ = registry.mark_direct_fallback(
                    binding.flow_id,
                    std::time::Instant::now() + Duration::from_secs(5),
                );
            }
            let error = unsafe { GetLastError() };
            eprintln!("NoLag failed to inject an inbound tunnel reply (Windows error {error}); direct fallback is enabled.");
        }
    }
}


#[cfg(test)]
mod network_bridge_tests {
    use super::*;

    #[test]
    fn network_metadata_decodes_layer_direction_and_interface() {
        let mut address = [0_u8; WINDIVERT_ADDRESS_SIZE];
        let bits = WINDIVERT_LAYER_NETWORK as u32 | WINDIVERT_OUTBOUND_FLAG;
        address[8..12].copy_from_slice(&bits.to_le_bytes());
        address[16..20].copy_from_slice(&12_u32.to_le_bytes());
        address[20..24].copy_from_slice(&3_u32.to_le_bytes());
        assert_eq!(network_packet_metadata(&address), Some((
            PacketDirection::Outbound,
            NetworkInterface { index: 12, subinterface_index: 3 },
        )));

        address[8..12].copy_from_slice(&(WINDIVERT_LAYER_NETWORK as u32).to_le_bytes());
        assert_eq!(network_packet_metadata(&address), Some((
            PacketDirection::Inbound,
            NetworkInterface { index: 12, subinterface_index: 3 },
        )));

        address[8..12].copy_from_slice(&2_u32.to_le_bytes());
        assert_eq!(network_packet_metadata(&address), None);
    }

    #[test]
    fn inbound_injection_address_preserves_interface_and_ip_version() {
        let ipv6 = make_inbound_network_address(
            NetworkInterface { index: 41, subinterface_index: 8 }, true
        );
        let bytes = unsafe { std::slice::from_raw_parts(ipv6.as_ptr() as *const u8, WINDIVERT_ADDRESS_SIZE) };
        let bits = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
        assert_eq!(bits & 0xff, WINDIVERT_LAYER_NETWORK as u32);
        assert_eq!(bits & WINDIVERT_OUTBOUND_FLAG, 0);
        assert_ne!(bits & WINDIVERT_IPV6_FLAG, 0);
        assert_eq!(u32::from_le_bytes(bytes[16..20].try_into().unwrap()), 41);
        assert_eq!(u32::from_le_bytes(bytes[20..24].try_into().unwrap()), 8);

        let ipv4 = make_inbound_network_address(
            NetworkInterface { index: 7, subinterface_index: 1 }, false
        );
        let bytes = unsafe { std::slice::from_raw_parts(ipv4.as_ptr() as *const u8, WINDIVERT_ADDRESS_SIZE) };
        let bits = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
        assert_eq!(bits & WINDIVERT_IPV6_FLAG, 0);
    }
}
