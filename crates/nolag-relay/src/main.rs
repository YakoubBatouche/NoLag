use anyhow::Context;
use clap::Parser;
use ed25519_dalek::SigningKey;
use nolag_relay::{RelayAdminConfig, RelayConfig, RelayPolicy};
use nolag_relay::server::{coordinator_public_unicast, RelayCoordinatorConfig};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::info;
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "nolag-relay", about = "Authenticated UDP relay node for NoLag")]
struct Args {
    #[arg(long, env = "NOLAG_RELAY_BIND", default_value = "0.0.0.0:4434")]
    bind: SocketAddr,

    #[arg(long, env = "NOLAG_RELAY_HEALTH_BIND", default_value = "127.0.0.1:8088")]
    health_bind: SocketAddr,

    #[arg(long, env = "NOLAG_RELAY_POLICY")]
    policy: PathBuf,

    /// Optional bootstrap JSON map of session IDs to 32-byte PSK hex. Prefer dynamic signed provisioning.
    #[arg(long, env = "NOLAG_RELAY_SESSION_SECRETS_JSON")]
    session_secrets_json: Option<String>,

    /// Optional loopback-only session admin API bind, e.g. 127.0.0.1:8090.
    #[arg(long, env = "NOLAG_RELAY_ADMIN_BIND")]
    admin_bind: Option<SocketAddr>,

    /// High-entropy bearer token for the loopback-only admin API (minimum 32 bytes).
    #[arg(long, env = "NOLAG_RELAY_ADMIN_TOKEN")]
    admin_token: Option<String>,

    /// Pinned Ed25519 coordinator public key in 64-character hex.
    #[arg(long, env = "NOLAG_COORDINATOR_PUBLIC_KEY")]
    coordinator_public_key: Option<String>,

    /// Loopback HTTP listener; expose through HTTPS only.
    #[arg(long, env = "NOLAG_COORDINATOR_BIND")]
    coordinator_bind: Option<SocketAddr>,

    #[arg(long, env = "NOLAG_COORDINATOR_RELAY_ADDRESS")]
    coordinator_relay_address: Option<SocketAddr>,

    /// Canonical lowercase region slug advertised to the Windows client.
    #[arg(long, env = "NOLAG_COORDINATOR_REGION_ID")]
    coordinator_region_id: Option<String>,

    #[arg(long, env = "NOLAG_COORDINATOR_PAIRING_CODE")]
    coordinator_pairing_code: Option<String>,

    /// Unix expiry for the one-time pairing code; must be within the next 24 hours.
    #[arg(long, env = "NOLAG_COORDINATOR_PAIRING_EXPIRES_UNIX")]
    coordinator_pairing_expires_unix: Option<u64>,

    #[arg(long, env = "NOLAG_COORDINATOR_SIGNING_KEY_FILE")]
    coordinator_signing_key_file: Option<PathBuf>,

    #[arg(long, env = "NOLAG_COORDINATOR_STATE_FILE")]
    coordinator_state_file: Option<PathBuf>,

    #[arg(long, env = "NOLAG_RELAY_MAX_FLOWS", default_value_t = 4096)]
    max_flows_per_session: usize,

    #[arg(long, env = "NOLAG_RELAY_FLOW_IDLE_SECS", default_value_t = 120)]
    flow_idle_timeout_secs: u64,

    #[arg(long, env = "NOLAG_RELAY_SESSION_IDLE_SECS", default_value_t = 600)]
    session_idle_timeout_secs: u64,
}

fn parse_session_secrets(raw: &str) -> anyhow::Result<HashMap<u64, [u8; 32]>> {
    if raw.trim().is_empty() {
        return Ok(HashMap::new());
    }
    let encoded: HashMap<String, String> = serde_json::from_str(raw)?;
    // Keep decoded startup keys in zeroizing buffers until ownership moves to the
    // handshake registry; any early parse/validation error clears the partial map.
    let mut decoded = HashMap::<u64, Zeroizing<[u8; 32]>>::with_capacity(encoded.len());
    for (id, secret_hex) in encoded {
        let session_id: u64 = id.parse()?;
        let secret_hex = Zeroizing::new(secret_hex);
        let bytes = Zeroizing::new(hex::decode(secret_hex.as_str())?);
        anyhow::ensure!(bytes.len() == 32, "session {session_id} secret must be exactly 32 bytes");
        let mut key = [0_u8; 32];
        key.copy_from_slice(&bytes);
        decoded.insert(session_id, Zeroizing::new(key));
    }
    Ok(decoded.into_iter().map(|(session_id, key)| (session_id, *key)).collect())
}

fn build_admin_config(args: &mut Args) -> anyhow::Result<Option<RelayAdminConfig>> {
    match (
        args.admin_bind,
        args.admin_token.is_some(),
        args.coordinator_public_key.as_ref(),
    ) {
        (None, false, None) => Ok(None),
        (Some(bind), true, Some(public_key_hex)) => {
            anyhow::ensure!(bind.ip().is_loopback(), "NOLAG_RELAY_ADMIN_BIND must be loopback-only");
            let token = Zeroizing::new(args.admin_token.take().expect("presence checked above"));
            anyhow::ensure!(token.len() >= 32, "NOLAG_RELAY_ADMIN_TOKEN must contain at least 32 bytes");
            let bytes = hex::decode(public_key_hex)?;
            anyhow::ensure!(bytes.len() == 32, "NOLAG_COORDINATOR_PUBLIC_KEY must be exactly 32 bytes (64 hex chars)");
            let mut public_key = [0_u8; 32];
            public_key.copy_from_slice(&bytes);
            Ok(Some(RelayAdminConfig::new(bind, token, public_key)))
        }
        _ => anyhow::bail!("admin API requires all three settings: NOLAG_RELAY_ADMIN_BIND, NOLAG_RELAY_ADMIN_TOKEN, and NOLAG_COORDINATOR_PUBLIC_KEY"),
    }
}

fn build_coordinator_config(
    args: &mut Args,
    admin: &Option<RelayAdminConfig>,
) -> anyhow::Result<Option<RelayCoordinatorConfig>> {
    let supplied = [
        args.coordinator_bind.is_some(),
        args.coordinator_relay_address.is_some(),
        args.coordinator_region_id.is_some(),
        args.coordinator_pairing_code.is_some(),
        args.coordinator_pairing_expires_unix.is_some(),
        args.coordinator_signing_key_file.is_some(),
        args.coordinator_state_file.is_some(),
    ];
    if supplied.iter().all(|present| !present) {
        return Ok(None);
    }
    anyhow::ensure!(supplied.iter().all(|present| *present),
        "coordinator requires NOLAG_COORDINATOR_BIND, NOLAG_COORDINATOR_RELAY_ADDRESS, NOLAG_COORDINATOR_REGION_ID, NOLAG_COORDINATOR_PAIRING_CODE, NOLAG_COORDINATOR_PAIRING_EXPIRES_UNIX, NOLAG_COORDINATOR_SIGNING_KEY_FILE, and NOLAG_COORDINATOR_STATE_FILE");
    let bind = args.coordinator_bind.expect("presence validated");
    anyhow::ensure!(bind.ip().is_loopback(),
        "NOLAG_COORDINATOR_BIND must be loopback-only; use the HTTPS reverse proxy for public access");
    let admin = admin.as_ref().ok_or_else(|| anyhow::anyhow!(
        "coordinator requires NOLAG_RELAY_ADMIN_BIND, NOLAG_RELAY_ADMIN_TOKEN and NOLAG_COORDINATOR_PUBLIC_KEY"
    ))?;
    let relay_address = args.coordinator_relay_address.expect("presence validated");
    anyhow::ensure!(relay_address.port() != 0 && coordinator_public_unicast(relay_address.ip()),
        "NOLAG_COORDINATOR_RELAY_ADDRESS must be a public unicast relay IP:port");
    let region_id = args.coordinator_region_id.take().expect("presence validated");
    anyhow::ensure!(valid_region_id(&region_id),
        "NOLAG_COORDINATOR_REGION_ID must be a lowercase 1-64 character slug using letters, digits and single hyphens");
    let pairing_code = zeroize::Zeroizing::new(
        args.coordinator_pairing_code.take().expect("presence validated")
    );
    anyhow::ensure!(pairing_code.len() >= 32 && pairing_code.len() <= 128,
        "NOLAG_COORDINATOR_PAIRING_CODE must contain 32-128 random characters");
    let pairing_expires_unix = args.coordinator_pairing_expires_unix
        .take().expect("presence validated");
    let now_unix = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    validate_pairing_expiry(now_unix, pairing_expires_unix)?;
    let key_path = args.coordinator_signing_key_file.as_ref().expect("presence validated");
    anyhow::ensure!(key_path.is_absolute(), "coordinator signing key path must be absolute");
    let encoded = zeroize::Zeroizing::new(
        std::fs::read_to_string(key_path).with_context(|| format!("could not read coordinator signing key {}", key_path.display()))?
    );
    let encoded = encoded.trim();
    anyhow::ensure!(encoded.len() == 64 && encoded.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "coordinator signing key file must contain exactly 64 hexadecimal characters");
    let bytes = zeroize::Zeroizing::new(hex::decode(encoded)?);
    let seed: [u8; 32] = bytes.as_slice().try_into()
        .map_err(|_| anyhow::anyhow!("coordinator signing key must be 32 bytes"))?;
    let signing_key = Arc::new(SigningKey::from_bytes(&seed));
    anyhow::ensure!(signing_key.verifying_key().to_bytes() == admin.coordinator_public_key,
        "coordinator signing key does not match NOLAG_COORDINATOR_PUBLIC_KEY");
    let state_file = args.coordinator_state_file.take().expect("presence validated");
    anyhow::ensure!(state_file.is_absolute(), "coordinator state file path must be absolute");
    Ok(Some(RelayCoordinatorConfig {
        bind,
        relay_address,
        region_id,
        pairing_code,
        pairing_expires_unix,
        signing_key,
        state_file,
    }))
}

fn valid_region_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes.iter().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
        && !value.starts_with('-')
        && !value.ends_with('-')
        && !value.contains("--")
}

fn validate_pairing_expiry(now_unix: u64, expires_unix: u64) -> anyhow::Result<()> {
    // Expired pairing codes must not prevent an already-paired coordinator from
    // restarting. The enroll endpoint rejects expiry at request time.
    anyhow::ensure!(expires_unix <= now_unix.saturating_add(nolag_relay::server::MAX_COORDINATOR_PAIRING_WINDOW_SECS),
        "coordinator pairing code expiry cannot be more than 24 hours away");
    Ok(())
}

fn validate_health_bind(bind: SocketAddr) -> anyhow::Result<()> {
    anyhow::ensure!(
        bind.ip().is_loopback(),
        "NOLAG_RELAY_HEALTH_BIND must be loopback-only"
    );
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();

    let mut args = Args::parse();
    validate_health_bind(args.health_bind)?;
    let admin = build_admin_config(&mut args)?;
    let coordinator = build_coordinator_config(&mut args, &admin)?;
    // Move the bootstrap secret map into a zeroizing buffer before decoding it.
    let raw_secrets = Zeroizing::new(args.session_secrets_json.take().unwrap_or_default());
    anyhow::ensure!(args.max_flows_per_session > 0, "max flows must be greater than zero");
    anyhow::ensure!(args.flow_idle_timeout_secs > 0, "flow idle timeout must be greater than zero");
    anyhow::ensure!(args.session_idle_timeout_secs > 0, "session idle timeout must be greater than zero");

    let policy = RelayPolicy::from_file(&args.policy)?;
    let secrets = parse_session_secrets(raw_secrets.as_str())?;
    info!(
        bind = %args.bind,
        health_bind = %args.health_bind,
        provisioned_sessions = secrets.len(),
        "starting NoLag relay; secret values are not logged"
    );

    let config = RelayConfig {
        health_bind: args.health_bind,
        max_flows_per_session: args.max_flows_per_session,
        flow_idle_timeout: Duration::from_secs(args.flow_idle_timeout_secs),
        session_idle_timeout: Duration::from_secs(args.session_idle_timeout_secs),
        admin,
        coordinator,
    };
    let server = nolag_relay::server::RelayServer::bind(args.bind, policy, secrets, config).await?;
    server.run().await
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_bootstrap_secret_map_is_allowed_for_dynamic_admin_provisioning() {
        assert!(parse_session_secrets("").unwrap().is_empty());
        assert!(parse_session_secrets("{}").unwrap().is_empty());
    }

    #[test]
    fn bootstrap_secret_values_are_decoded_and_length_checked() {
        let raw = r#"{"42":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#;
        let decoded = parse_session_secrets(raw).unwrap();
        assert_eq!(decoded.get(&42), Some(&[0xaa; 32]));
        assert!(parse_session_secrets(r#"{"42":"abcd"}"#).is_err());
    }

    #[test]
    fn coordinator_region_id_is_a_canonical_slug() {
        assert!(valid_region_id("frankfurt"));
        assert!(valid_region_id("oci-eu-frankfurt-1"));
        assert!(valid_region_id("paris2"));
        assert!(!valid_region_id(""));
        assert!(!valid_region_id("Frankfurt"));
        assert!(!valid_region_id("-frankfurt"));
        assert!(!valid_region_id("frankfurt-"));
        assert!(!valid_region_id("frankfurt--1"));
        assert!(!valid_region_id("frankfurt eu"));
    }

    #[test]
    fn expired_pairing_code_does_not_prevent_service_restart() {
        assert!(validate_pairing_expiry(1_000, 999).is_ok());
        assert!(validate_pairing_expiry(1_000, 1_000).is_ok());
        assert!(validate_pairing_expiry(1_000, 1_000 + 86_400).is_ok());
        assert!(validate_pairing_expiry(1_000, 1_000 + 86_401).is_err());
    }

    #[test]
    fn health_listener_must_remain_loopback_only() {
        assert!(validate_health_bind("127.0.0.1:8088".parse().unwrap()).is_ok());
        assert!(validate_health_bind("[::1]:8088".parse().unwrap()).is_ok());
        assert!(validate_health_bind("0.0.0.0:8088".parse().unwrap()).is_err());
        assert!(validate_health_bind("[::]:8088".parse().unwrap()).is_err());
    }
}
