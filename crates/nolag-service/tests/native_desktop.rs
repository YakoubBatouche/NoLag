//! Only on disposable GitHub-hosted Windows runners. Exercise the real desktop
//! client against a local, synthetic pipe. No service registration or capture.
#![cfg(windows)]
use nolag_service::protocol::{IpcCommand, IpcError, IpcRequest, IpcResponse, RelaySample, ServiceStatus};
use std::{env, time::Duration};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::ServerOptions;

#[tokio::test]
#[ignore = "requires an isolated hosted Windows runner and the unbundled Tauri executable"]
async fn desktop_webview_smoke() {
    assert_eq!(env::var("RUNNER_ENVIRONMENT").as_deref(), Ok("github-hosted"));
    assert_eq!(env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
    let mut pipe = ServerOptions::new().reject_remote_clients(true).first_pipe_instance(true)
        .create(r"\\.\pipe\NoLag.Control.v1").unwrap();
    let mut child = tokio::process::Command::new("node")
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .arg("tools/package/native-smoke.mjs").kill_on_drop(true).spawn().unwrap();
    let mut sample_time: Option<std::time::Instant> = None;
    let mut changed = false;
    use nolag_service::wireguard_trial::Status;
    let mut trial = Status::Idle;
    let serve = async {
        loop {
            tokio::select! {
                status = child.wait() => {
                    assert!(status.unwrap().success());
                    assert!(sample_time.is_some() && changed);
                    assert_eq!(trial, Status::Cancelled);
                    return;
                }
                result = pipe.connect() => result.unwrap(),
            }
            let mut frame = String::new();
            BufReader::new((&mut pipe).take(16384)).read_line(&mut frame).await.unwrap();
            let request: IpcRequest = serde_json::from_str(&frame).unwrap();
            assert_eq!(request.protocol_version, 1);
            let mut status = ServiceStatus::default();
            // The desktop smoke test must model a successfully paired test device.
            // Production still reads this flag from the protected Windows service registry.
            status.coordinator_paired = true;
            let mut error = None;
            match request.command {
                IpcCommand::GetStatus => {
                    println!("Fixture: status");
                    if sample_time.is_none() {
                        error = Some(IpcError {
                            code: "fixture".into(), message: "QA fixture: service error".into(),
                        });
                    }
                    if sample_time.is_some_and(|at| at.elapsed() > Duration::from_secs(2)) { changed = true; }
                }
                IpcCommand::StartPrivateTrial {} => {
                    assert_eq!(trial, Status::Idle);
                    trial = Status::Preparing;
                }
                IpcCommand::StopPrivateTrial {} => {
                    assert_eq!(trial, Status::Preparing);
                    trial = Status::Cancelled;
                }
                IpcCommand::Probe { game_id, .. } => {
                    assert_eq!(game_id, "league-of-legends");
                    println!("Fixture: League probe");
                    sample_time = Some(std::time::Instant::now());
                    status.relay_sample = Some(RelaySample {
                        loopback: true, sent: 5, received: 4, median_rtt_us: 1234, jitter_p95_us: Some(100),
                    });
                }
                _ => panic!("unexpected command during desktop smoke"),
            }
            status.wireguard_trial = trial;
            status.probe_identity = Some((if changed { "fixture-b" } else { "fixture-a" }).into());
            let response = IpcResponse {
                protocol_version: 1, request_id: Some(request.request_id),
                ok: error.is_none(), status, error,
            };
            let mut bytes = serde_json::to_vec(&response).unwrap();
            bytes.push(b'\n');
            pipe.write_all(&bytes).await.unwrap();
            // Let the client consume the response before disconnecting.
            let _ = pipe.read(&mut [0]).await;
            pipe.disconnect().unwrap();
        }
    };
    tokio::time::timeout(Duration::from_secs(90), serve).await.unwrap();
}
