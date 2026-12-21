#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use nolag_service::{send_request, IpcRequest, IpcResponse};

#[tauri::command]
async fn service_request(request: IpcRequest) -> Result<IpcResponse, String> {
    send_request(request).await.map_err(|error| error.to_string())
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![service_request])
        .run(tauri::generate_context!())
        .expect("failed to run NoLag desktop application");
}
