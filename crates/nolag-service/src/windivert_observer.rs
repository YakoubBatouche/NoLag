//! Receive-only WinDivert FLOW observer.
//!
//! This module does not open the NETWORK layer and cannot capture, drop or inject
//! game packets. It only observes flow establishment/deletion events so the
//! process-owned 5-tuple tracker can be populated. Connect remains unavailable
//! until a separate, reviewed Network-layer tunnel worker exists.

use crate::discovery::{discover_supported_games, GameDiscoveryError};
use crate::flow_tracking::GameProcessIdentity;
use crate::packet_flow_registry::PacketFlowRegistry;
use crate::windivert_flow::decode_flow_event;
use libloading::os::windows::{
    Library,
    LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
    LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use std::ffi::{c_char, c_void, CString};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use thiserror::Error;
use windows_sys::Win32::Foundation::{GetLastError, HWND};

const WINDIVERT_LAYER_FLOW: i32 = 2;
const WINDIVERT_FLAG_SNIFF: u64 = 1;
const WINDIVERT_FLAG_RECV_ONLY: u64 = 4;
const WINDIVERT_SHUTDOWN_RECV: u32 = 1;
const WINDIVERT_ADDRESS_SIZE: usize = 80;
const WINDIVERT_ERROR_NO_DATA: u32 = 232;
const WINDIVERT_ERROR_OPERATION_ABORTED: u32 = 995;
const PROCESS_REFRESH_INTERVAL: Duration = Duration::from_secs(5);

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
    #[error("WinDivert FLOW observer worker could not be started: {0}")]
    WorkerStart(String),
    #[error("game process discovery failed: {0}")]
    Discovery(#[from] GameDiscoveryError),
}

struct WinDivertApi {
    _library: Library,
    open: WinDivertOpenFn,
    recv: WinDivertRecvFn,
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
            let shutdown = *library
                .get::<WinDivertShutdownFn>(b"WinDivertShutdown\0")
                .map_err(|_| FlowObserverError::MissingExport("WinDivertShutdown"))?;
            let close = *library
                .get::<WinDivertCloseFn>(b"WinDivertClose\0")
                .map_err(|_| FlowObserverError::MissingExport("WinDivertClose"))?;
            Ok(Self { _library: library, open, recv, shutdown, close })
        }
    }
}

pub struct WinDivertFlowObserver {
    api: Arc<WinDivertApi>,
    handle: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    tracker: Arc<Mutex<PacketFlowRegistry>>,
    worker: Option<JoinHandle<()>>,
    process_refresher: Option<JoinHandle<()>>,
}

impl WinDivertFlowObserver {
    /// Start FLOW-only observation after trust-checking both installed runtime files.
    /// The expected files are <install-dir>\\drivers\\WinDivert.dll and
    /// <install-dir>\\drivers\\WinDivert64.sys. Nothing is downloaded automatically.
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

        // Verify both files before loading any code or asking Windows to install a driver.
        for path in [&dll_path, &sys_path] {
            verify_installed_driver_file(path)?;
        }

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
        let shared_handle = Arc::new(AtomicUsize::new(handle as usize));

        let worker_api = api.clone();
        let worker_tracker = tracker.clone();
        let worker_stop = stop.clone();
        let worker_shared_handle = shared_handle.clone();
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
            handle: shared_handle,
            stop,
            tracker,
            worker: Some(worker),
            process_refresher: Some(process_refresher),
        })
    }

    pub fn packet_flow_registry(&self) -> Arc<Mutex<PacketFlowRegistry>> {
        self.tracker.clone()
    }

    pub fn select_game(&self, game_id: &str) -> Result<(), crate::packet_flow_registry::PacketFlowRegistryError> {
        self.tracker
            .lock()
            .map_err(|_| crate::packet_flow_registry::PacketFlowRegistryError::LockPoisoned)?
            .select_game(game_id)
    }

    pub fn stop(&mut self) {
        if self.stop.swap(true, Ordering::AcqRel) {
            return;
        }
        let handle_value = self.handle.swap(0, Ordering::AcqRel);
        let handle = handle_value as *mut c_void;
        if handle_value != 0 {
            // FLOW layer is SNIFF | RECV_ONLY; shutdown only stops future receive events.
            let _ = unsafe { (self.api.shutdown)(handle, WINDIVERT_SHUTDOWN_RECV) };
        }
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
    if let Ok(mut tracker) = tracker.lock() {
        tracker.set_process_snapshot(processes);
    }
    Ok(())
}

fn receive_flow_events(
    api: Arc<WinDivertApi>,
    handle_value: usize,
    tracker: Arc<Mutex<PacketFlowRegistry>>,
    stop: Arc<AtomicBool>,
    shared_handle: Arc<AtomicUsize>,
) {
    let handle = handle_value as *mut c_void;
    // Ten u64 words provide 8-byte alignment for the native 80-byte address record.
    let mut address = [0_u64; WINDIVERT_ADDRESS_SIZE / 8];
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
            eprintln!("NoLag WinDivert FLOW receive failed with Windows error {error}");
            break;
        }

        let bytes = unsafe {
            std::slice::from_raw_parts(
                address.as_ptr() as *const u8,
                WINDIVERT_ADDRESS_SIZE,
            )
        };
        match decode_flow_event(bytes) {
            Ok(Some(event)) => {
                if let Ok(mut tracker) = tracker.lock() {
                    if let Err(error) = tracker.apply_flow_event(
                        &event,
                        std::time::Instant::now(),
                    ) {
                        eprintln!("NoLag rejected game UDP flow event: {error}");
                    }
                }
            }
            Ok(None) => {}
            Err(error) => eprintln!("NoLag ignored malformed WinDivert FLOW event: {error}"),
        }
    }
    // Publish the closed state before CloseHandle so Stop cannot race a stale handle.
    shared_handle.store(0, Ordering::Release);
    unsafe {
        (api.close)(handle);
    }
}

fn verify_installed_driver_file(path: &Path) -> Result<(), FlowObserverError> {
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
