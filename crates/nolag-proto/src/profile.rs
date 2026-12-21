use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GameProfile {
    pub schema_version: u32,
    pub id: String,
    pub display_name: String,
    pub artwork_path: Option<String>,
    pub process_names: Vec<String>,
    pub protocols: Vec<TransportProtocol>,
    pub udp_port_ranges: Vec<PortRange>,
    pub regions: Vec<GameRegion>,
    pub allowed_ranges: Vec<String>,
    pub discovery: DiscoverySettings,
    pub defaults: ProfileDefaults,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportProtocol {
    Udp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GameRegion {
    pub id: String,
    pub label: String,
    pub in_game_server_name: String,
    pub seed_endpoints: Vec<SeedEndpoint>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SeedEndpoint {
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoverySettings {
    pub seed_endpoints: Vec<SeedEndpoint>,
    pub probe_types: Vec<ProbeType>,
    pub observe_live_flows: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProbeType {
    Icmp,
    Udp,
    TcpConnect,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileDefaults {
    pub routing_mode: String,
    pub region_id: Option<String>,
}

#[derive(Debug, Error)]
pub enum ProfileError {
    #[error("invalid JSON profile: {0}")]
    Json(#[from] serde_json::Error),
    #[error("profile schema version {0} is not supported")]
    UnsupportedSchema(u32),
    #[error("profile ID must be a non-empty lowercase slug")]
    InvalidId,
    #[error("profile must define at least one process name")]
    MissingProcessNames,
    #[error("profile must define UDP as a supported protocol")]
    MissingUdp,
    #[error("invalid UDP port range {start}-{end}")]
    InvalidPortRange { start: u16, end: u16 },
    #[error("region ID and label must not be empty")]
    InvalidRegion,
    #[error("allowedRanges must contain at least one destination range")]
    MissingAllowedRanges,
    #[error("routing mode is not supported: {0}")]
    InvalidRoutingMode(String),
}

impl GameProfile {
    pub fn from_json(input: &str) -> Result<Self, ProfileError> {
        let profile: Self = serde_json::from_str(input)?;
        profile.validate()?;
        Ok(profile)
    }

    pub fn validate(&self) -> Result<(), ProfileError> {
        if self.schema_version != 1 {
            return Err(ProfileError::UnsupportedSchema(self.schema_version));
        }
        if self.id.is_empty() || !self.id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-') {
            return Err(ProfileError::InvalidId);
        }
        if self.process_names.is_empty() {
            return Err(ProfileError::MissingProcessNames);
        }
        if !self.protocols.iter().any(|p| matches!(p, TransportProtocol::Udp)) {
            return Err(ProfileError::MissingUdp);
        }
        for range in &self.udp_port_ranges {
            if range.start == 0 || range.end == 0 || range.start > range.end {
                return Err(ProfileError::InvalidPortRange { start: range.start, end: range.end });
            }
        }
        if self.regions.iter().any(|r| r.id.is_empty() || r.label.is_empty()) {
            return Err(ProfileError::InvalidRegion);
        }
        if self.allowed_ranges.is_empty() {
            return Err(ProfileError::MissingAllowedRanges);
        }
        if !["smart", "single_best", "always_multipath", "manual"].contains(&self.defaults.routing_mode.as_str()) {
            return Err(ProfileError::InvalidRoutingMode(self.defaults.routing_mode.clone()));
        }
        Ok(())
    }
}
