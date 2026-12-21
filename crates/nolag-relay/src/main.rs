use clap::Parser;
use nolag_relay::{RelayAdminConfig, RelayConfig, RelayPolicy};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;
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
    fn health_listener_must_remain_loopback_only() {
        assert!(validate_health_bind("127.0.0.1:8088".parse().unwrap()).is_ok());
        assert!(validate_health_bind("[::1]:8088".parse().unwrap()).is_ok());
        assert!(validate_health_bind("0.0.0.0:8088".parse().unwrap()).is_err());
        assert!(validate_health_bind("[::]:8088".parse().unwrap()).is_err());
    }
}
