use clap::Parser;
use nolag_relay::{RelayConfig, RelayPolicy};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(name = "nolag-relay", about = "Authenticated UDP relay node for NoLag")]
struct Args {
    #[arg(long, env = "NOLAG_RELAY_BIND", default_value = "0.0.0.0:4434")]
    bind: SocketAddr,

    #[arg(long, env = "NOLAG_RELAY_HEALTH_BIND", default_value = "127.0.0.1:8088")]
    health_bind: SocketAddr,

    #[arg(long, env = "NOLAG_RELAY_POLICY")]
    policy: PathBuf,

    /// JSON map of session ID to 32-byte PSK hex. Supply through environment only.
    #[arg(long, env = "NOLAG_RELAY_SESSION_SECRETS_JSON")]
    session_secrets_json: String,

    #[arg(long, env = "NOLAG_RELAY_MAX_FLOWS", default_value_t = 4096)]
    max_flows_per_session: usize,

    #[arg(long, env = "NOLAG_RELAY_FLOW_IDLE_SECS", default_value_t = 120)]
    flow_idle_timeout_secs: u64,

    #[arg(long, env = "NOLAG_RELAY_SESSION_IDLE_SECS", default_value_t = 600)]
    session_idle_timeout_secs: u64,
}

fn parse_session_secrets(raw: &str) -> anyhow::Result<HashMap<u64, [u8; 32]>> {
    let encoded: HashMap<String, String> = serde_json::from_str(raw)?;
    anyhow::ensure!(!encoded.is_empty(), "at least one session secret must be provisioned");
    let mut decoded = HashMap::with_capacity(encoded.len());
    for (id, secret_hex) in encoded {
        let session_id: u64 = id.parse()?;
        let bytes = hex::decode(secret_hex)?;
        anyhow::ensure!(bytes.len() == 32, "session {session_id} secret must be exactly 32 bytes");
        let mut key = [0_u8; 32];
        key.copy_from_slice(&bytes);
        decoded.insert(session_id, key);
    }
    Ok(decoded)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();

    let args = Args::parse();
    anyhow::ensure!(args.max_flows_per_session > 0, "max flows must be greater than zero");
    anyhow::ensure!(args.flow_idle_timeout_secs > 0, "flow idle timeout must be greater than zero");
    anyhow::ensure!(args.session_idle_timeout_secs > 0, "session idle timeout must be greater than zero");

    let policy = RelayPolicy::from_file(&args.policy)?;
    let secrets = parse_session_secrets(&args.session_secrets_json)?;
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
    };
    let server = nolag_relay::server::RelayServer::bind(args.bind, policy, secrets, config).await?;
    server.run().await
}
