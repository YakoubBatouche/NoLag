//! Versioned, bounded JSON IPC contract shared by NoLag's unelevated desktop
//! and the SYSTEM service. This module has no Windows dependencies so it can be
//! tested on every CI platform.

use crate::packet_flow_registry::ObservedGameDestination;
use serde::{Deserialize, Serialize};

pub const IPC_PROTOCOL_VERSION: u32 = 1;
pub const MAX_IPC_LINE_BYTES: usize = 16 * 1024;
pub const SERVICE_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct IpcRequest {
    pub protocol_version: u32,
    pub request_id: String,
    pub command: IpcCommand,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields, rename_all = "snake_case")]
pub enum IpcCommand {
    Ping,
    GetStatus,
    StartPrivateTrial {},
    StartLeagueTrial {},
    StopPrivateTrial {},
    PairDevice {
        #[serde(rename = "coordinatorUrl")]
        coordinator_url: String,
        #[serde(rename = "pairingCode")]
        pairing_code: String,
    },
    Connect {
        #[serde(rename = "gameId")]
        game_id: String,
        #[serde(rename = "regionId")]
        region_id: String,
        #[serde(rename = "routingMode")]
        routing_mode: String,
    },
    Disconnect,
    CompareLocal {
        #[serde(rename = "gameId")]
        game_id: String,
        #[serde(rename = "regionId")]
        region_id: String,
    },
    Probe {
        #[serde(rename = "regionId")]
        region_id: String,
        #[serde(rename = "gameId")]
        game_id: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RelaySample {
    pub loopback: bool,
    pub sent: u32,
    pub received: u32,
    pub median_rtt_us: u64,
    pub jitter_p95_us: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PrivateEcho {
    pub relay_id: String,
    pub sampled_at: u64,
    pub rtt_us: [u64; 10],
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ServiceStatus {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_echo: Option<PrivateEcho>,
    #[serde(default)]
    pub league_trial: bool,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub trial_destination: Option<String>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub tunnel_bytes: Option<[u64;2]>,
    #[serde(default)]
    pub wireguard_trial: crate::wireguard_trial::Status,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_sample: Option<RelaySample>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_identity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pair_identity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_samples: Option<[Option<RelaySample>; 2]>,
    pub service_version: String,
    pub service_state: String,
    pub capture_backend: String,
    pub capture_available: bool,
    pub traffic_redirected: bool,
    pub flow_observer_active: bool,
    pub flow_observer_message: String,
    #[serde(default)]
    pub coordinator_paired: bool,
    #[serde(default)]
    pub observed_game_destinations: Vec<ObservedGameDestination>,
    pub active_game_id: Option<String>,
    pub active_region_id: Option<String>,
    pub message: String,
}

impl Default for ServiceStatus {
    fn default() -> Self {
        Self {
            private_echo: None,
            league_trial: false,
            trial_destination: None,
            tunnel_bytes: None,
            wireguard_trial: crate::wireguard_trial::native_status(),
            relay_sample: None,
            probe_identity: None,
            pair_identity: None,
            local_samples: None,
            service_version: SERVICE_VERSION.to_owned(),
            service_state: "ready".to_owned(),
            capture_backend: "unavailable".to_owned(),
            capture_available: false,
            traffic_redirected: false,
            flow_observer_active: false,
            flow_observer_message: "The FLOW observer is not running. Packet routing is disabled.".to_owned(),
            coordinator_paired: false,
            observed_game_destinations: Vec::new(),
            active_game_id: None,
            active_region_id: None,
            message: "The service is running, but no packet-capture driver is installed. No game traffic is being redirected.".to_owned(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct IpcError {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct IpcResponse {
    pub protocol_version: u32,
    pub request_id: Option<String>,
    pub ok: bool,
    pub status: ServiceStatus,
    pub error: Option<IpcError>,
}

impl IpcResponse {
    fn success(request_id: Option<String>, status: ServiceStatus) -> Self {
        Self {
            protocol_version: IPC_PROTOCOL_VERSION,
            request_id,
            ok: true,
            status,
            error: None,
        }
    }

    fn failure(
        request_id: Option<String>,
        status: ServiceStatus,
        code: &str,
        message: &str,
    ) -> Self {
        Self {
            protocol_version: IPC_PROTOCOL_VERSION,
            request_id,
            ok: false,
            status,
            error: Some(IpcError {
                code: code.to_owned(),
                message: message.to_owned(),
            }),
        }
    }
}

fn valid_request_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn valid_slug(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !value.starts_with('-')
        && !value.ends_with('-')
        && !value.contains("--")
}

pub fn handle_request(line: &[u8]) -> IpcResponse {
    let status = ServiceStatus::default();
    if line.len() > MAX_IPC_LINE_BYTES {
        return IpcResponse::failure(None, status, "request_too_large", "The request exceeded the 16 KiB IPC limit.");
    }
    let request: IpcRequest = match serde_json::from_slice(line) {
        Ok(request) => request,
        Err(_) => {
            return IpcResponse::failure(
                None,
                status,
                "invalid_request",
                "The service could not parse the request. Check the JSON format and field names.",
            );
        }
    };
    let request_id = Some(request.request_id.clone());

    if request.protocol_version != IPC_PROTOCOL_VERSION {
        return IpcResponse::failure(
            request_id,
            status,
            "unsupported_protocol_version",
            "The desktop and service IPC versions do not match. Update NoLag so both components use the same release.",
        );
    }
    if !valid_request_id(&request.request_id) {
        return IpcResponse::failure(
            None,
            status,
            "invalid_request_id",
            "The request ID must contain 1–64 letters, digits, hyphens or underscores.",
        );
    }

    match request.command {
        IpcCommand::Ping | IpcCommand::GetStatus => IpcResponse::success(request_id, status),
        IpcCommand::StartPrivateTrial {} | IpcCommand::StartLeagueTrial {} | IpcCommand::StopPrivateTrial {} =>
            IpcResponse::failure(request_id, status, "trial_unavailable", "No verified private trial is available."),
        IpcCommand::PairDevice { .. } =>
            IpcResponse::failure(request_id, status, "pairing_unavailable", "Device pairing is only available in the installed Windows service."),
        IpcCommand::Disconnect => {
            let mut status = status;
            status.message = "No capture session is active. Windows networking is unchanged.".to_owned();
            IpcResponse::success(request_id, status)
        }
        IpcCommand::Connect { game_id, region_id, routing_mode } => {
            let supported_game = ["league-of-legends", "valorant", "counter-strike-2"].contains(&game_id.as_str());
            if !supported_game || !valid_slug(&region_id) {
                return IpcResponse::failure(
                    request_id,
                    status,
                    "invalid_game_selection",
                    "Choose a supported game and a valid region ID before connecting.",
                );
            }
            if !["smart", "single_best", "always_multipath", "manual"].contains(&routing_mode.as_str()) {
                return IpcResponse::failure(
                    request_id,
                    status,
                    "invalid_routing_mode",
                    "The selected routing mode is not supported by this service version.",
                );
            }
            IpcResponse::failure(
                request_id,
                status,
                "capture_backend_unavailable",
                "NoLag cannot connect yet because the signed Windows packet-capture backend is not installed. No Windows routes or filters were changed.",
            )
        }
        IpcCommand::CompareLocal { game_id, region_id } |
        IpcCommand::Probe { game_id, region_id } => {
            if !valid_slug(&game_id) || !valid_slug(&region_id) {
                return IpcResponse::failure(
                    request_id,
                    status,
                    "invalid_game_selection",
                    "The game or region ID is not valid.",
                );
            }
            IpcResponse::failure(
                request_id,
                status,
                "probe_backend_unavailable",
                "The service has no configured relay session yet. Use the standalone route-probe utility for diagnostic PC-to-VPS measurements.",
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(command: &str) -> Vec<u8> {
        format!(
            r#"{{"protocolVersion":1,"requestId":"test-001","command":{command}}}"#
        ).into_bytes()
    }

    #[test]
    fn ping_and_status_return_capture_state_without_claiming_redirect() {
        for command in [r#"{"type":"ping"}"#, r#"{"type":"get_status"}"#] {
            let response = handle_request(&request(command));
            assert!(response.ok);
            assert_eq!(response.request_id.as_deref(), Some("test-001"));
            assert!(!response.status.capture_available);
            assert!(!response.status.traffic_redirected);
            assert_eq!(response.status.capture_backend, "unavailable");
        }
    }

    #[test]
    fn connect_fails_closed_until_a_capture_backend_is_available() {
        let response = handle_request(&request(
            r#"{"type":"connect","gameId":"valorant","regionId":"frankfurt","routingMode":"smart"}"#,
        ));
        assert!(!response.ok);
        assert_eq!(response.error.unwrap().code, "capture_backend_unavailable");
        assert!(!response.status.traffic_redirected);
    }

    #[test]
    fn disconnect_is_safe_and_idempotent() {
        let response = handle_request(&request(r#"{"type":"disconnect"}"#));
        assert!(response.ok);
        assert!(!response.status.traffic_redirected);
    }

    #[test]
    fn private_commands_are_parameterless_and_unavailable_without_owner() {
        for kind in ["start_private_trial", "stop_private_trial"] {
            let clean = format!(r#"{{"type":"{kind}"}}"#);
            assert_eq!(handle_request(&request(&clean)).error.unwrap().code, "trial_unavailable");
            let extra = format!(r#"{{"type":"{kind}","endpoint":"forbidden"}}"#);
            assert_eq!(handle_request(&request(&extra)).error.unwrap().code, "invalid_request");
        }
    }

    #[test]
    fn rejects_unknown_fields_and_invalid_modes() {
        let unknown = handle_request(br#"{"protocolVersion":1,"requestId":"x","extra":1,"command":{"type":"ping"}}"#);
        assert!(!unknown.ok);
        assert_eq!(unknown.error.unwrap().code, "invalid_request");

        let invalid = handle_request(&request(
            r#"{"type":"connect","gameId":"VALORANT","regionId":"frankfurt","routingMode":"warp"}"#,
        ));
        assert!(!invalid.ok);
        assert_eq!(invalid.error.unwrap().code, "invalid_game_selection");
    }

    #[test]
    fn rejects_unsupported_versions_and_oversized_messages() {
        let unsupported = handle_request(
            br#"{"protocolVersion":77,"requestId":"x","command":{"type":"ping"}}"#,
        );
        assert_eq!(unsupported.error.unwrap().code, "unsupported_protocol_version");

        let oversized = handle_request(&vec![b' '; MAX_IPC_LINE_BYTES + 1]);
        assert_eq!(oversized.error.unwrap().code, "request_too_large");
    }

    #[test]
    fn connect_request_uses_camel_case_variant_fields() {
        let request = IpcRequest {
            protocol_version: IPC_PROTOCOL_VERSION,
            request_id: "test-002".to_owned(),
            command: IpcCommand::Connect {
                game_id: "valorant".to_owned(),
                region_id: "frankfurt".to_owned(),
                routing_mode: "smart".to_owned(),
            },
        };
        let encoded = serde_json::to_vec(&request).unwrap();
        let text = String::from_utf8(encoded.clone()).unwrap();
        assert!(text.contains(r#""gameId":"valorant""#));
        assert!(text.contains(r#""regionId":"frankfurt""#));
        assert!(text.contains(r#""routingMode":"smart""#));
        let decoded: IpcRequest = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded.request_id, "test-002");
        assert!(matches!(decoded.command, IpcCommand::Connect { game_id, .. } if game_id == "valorant"));
    }

    #[test]
    fn legacy_service_status_without_observed_destinations_deserializes_safely() {
        let legacy = r#"{
            "serviceVersion":"0.1.0",
            "serviceState":"ready",
            "captureBackend":"unavailable",
            "captureAvailable":false,
            "trafficRedirected":false,
            "flowObserverActive":false,
            "flowObserverMessage":"observer unavailable",
            "activeGameId":null,
            "activeRegionId":null,
            "message":"ready"
        }"#;
        let status: ServiceStatus = serde_json::from_str(legacy).unwrap();
        assert!(status.observed_game_destinations.is_empty());
        assert!(status.relay_sample.is_none());
    }

    #[test]
    fn probe_accepts_only_game_and_region_slugs() {
        let valid = request(r#"{"type":"probe","gameId":"league-of-legends","regionId":"frankfurt"}"#);
        assert_eq!(handle_request(&valid).error.unwrap().code, "probe_backend_unavailable");
        let invalid = request(r#"{"type":"probe","gameId":"league-of-legends","regionId":"bad region"}"#);
        assert_eq!(handle_request(&invalid).error.unwrap().code, "invalid_game_selection");
        let extra = request(r#"{"type":"probe","gameId":"league-of-legends","regionId":"frankfurt","address":"127.0.0.1"}"#);
        assert_eq!(handle_request(&extra).error.unwrap().code, "invalid_request");
    }

    #[test]
    fn relay_sample_wire_format() {
        let mut response = handle_request(&request(r#"{"type":"get_status"}"#));
        response.status.relay_sample = Some(RelaySample {
            loopback: true, sent: 5, received: 4, median_rtt_us: 420, jitter_p95_us: Some(70),
        });
        let json = serde_json::to_value(&response).unwrap();
        assert_eq!(json["status"]["relaySample"], serde_json::json!({
            "loopback": true, "sent": 5, "received": 4, "medianRttUs": 420, "jitterP95Us": 70
        }));
    }

    #[test]
    fn response_round_trips_as_json() {
        let response = handle_request(&request(r#"{"type":"ping"}"#));
        let encoded = serde_json::to_vec(&response).unwrap();
        let decoded: IpcResponse = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded, response);
    }
}
