pub mod profile;
pub mod replay;
pub mod routing;
pub mod wire;

pub use profile::{GameProfile, PortRange, ProfileError};
pub use replay::ReplayWindow;
pub use routing::{PathKind, RouteMode, RouteQuality, RouteSample};
pub use wire::{PacketKind, TunnelHeader, WireError, HEADER_LEN, PROTOCOL_VERSION};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_score_is_lower_for_better_measurement() {
        let clean = RouteSample::new(35.0, 2.0, 0.1, 0.0);
        let degraded = RouteSample::new(70.0, 15.0, 3.0, 0.0);
        assert!(clean.score() < degraded.score());
    }

    #[test]
    fn profile_rejects_empty_process_names() {
        let raw = r#"{
          "schemaVersion": 1,
          "id": "test-game",
          "displayName": "Test Game",
          "processNames": [],
          "protocols": ["udp"],
          "udpPortRanges": [],
          "regions": [],
          "allowedRanges": ["PROFILE_DISCOVERY_REQUIRED"],
          "discovery": { "seedEndpoints": [], "probeTypes": ["udp"], "observeLiveFlows": true },
          "defaults": { "routingMode": "smart" }
        }"#;
        assert!(GameProfile::from_json(raw).is_err());
    }
}
