#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use nolag_service::{discover_supported_games, send_request, DetectedGame, IpcRequest, IpcResponse};
use std::{
    env,
    fs::{create_dir_all, OpenOptions},
    io::Write,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

#[tauri::command]
async fn service_request(request: IpcRequest) -> Result<IpcResponse, String> {
    send_request(request).await.map_err(|error| error.to_string())
}

#[tauri::command]
fn discover_games() -> Result<Vec<DetectedGame>, String> {
    discover_supported_games().map_err(|error| error.to_string())
}

fn startup_log_path() -> Option<PathBuf> {
    env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .map(|root| root.join("NoLag").join("logs").join("startup.log"))
}

fn write_startup_log(message: &str) -> Option<PathBuf> {
    let path = startup_log_path()?;
    let directory = path.parent()?;
    if create_dir_all(directory).is_err() {
        return None;
    }
    let mut file = OpenOptions::new().create(true).append(true).open(&path).ok()?;
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default();
    let _ = writeln!(file, "[{timestamp}] {message}");
    Some(path)
}

#[cfg(windows)]
fn show_startup_error(message: &str) {
    use std::iter;

    #[link(name = "user32")]
    unsafe extern "system" {
        fn MessageBoxW(
            window: *mut core::ffi::c_void,
            text: *const u16,
            caption: *const u16,
            kind: u32,
        ) -> i32;
    }

    let text = message.encode_utf16().chain(iter::once(0)).collect::<Vec<_>>();
    let caption = "NoLag could not start"
        .encode_utf16()
        .chain(iter::once(0))
        .collect::<Vec<_>>();
    unsafe {
        let _ = MessageBoxW(std::ptr::null_mut(), text.as_ptr(), caption.as_ptr(), 0x10);
    }
}

#[cfg(not(windows))]
fn show_startup_error(message: &str) {
    eprintln!("{message}");
}

fn report_startup_error(details: &str) {
    let log_path = write_startup_log(&format!("STARTUP ERROR: {details}"));
    let mut message = format!(
        "NoLag could not start its desktop window.\n\nWindows reported: {details}"
    );
    if let Some(path) = log_path {
        message.push_str(&format!("\n\nDiagnostic log: {}", path.display()));
    }
    show_startup_error(&message);
}

fn main() {
    let _ = write_startup_log("NoLag desktop process started.");
    let result = tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![service_request, discover_games])
        .run(tauri::generate_context!());

    match result {
        Ok(()) => {
            let _ = write_startup_log("NoLag desktop event loop exited normally.");
        }
        Err(error) => report_startup_error(&error.to_string()),
    }
}
