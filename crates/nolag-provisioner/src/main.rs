use anyhow::{bail, ensure, Context, Result};
use clap::{Parser, Subcommand};
use ed25519_dalek::SigningKey;
use nolag_crypto::provision::{
    SessionProvisionClaims, SignedSessionProvision, MAX_PROVISION_LIFETIME_SECS,
    SESSION_PROVISION_VERSION, SESSION_PROVISION_VERSION_V2, MAX_SESSION_UDP_DESTINATIONS,
};
use rand::{rngs::OsRng, RngCore};
use reqwest::Url;
use serde::Deserialize;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

#[derive(Parser)]
#[command(name = "nolag-provisioner", about = "Local operator utility for NoLag signed relay sessions")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a coordinator Ed25519 signing keypair. Keep the private key off client machines.
    Keygen {
        #[arg(long)]
        private_key: PathBuf,
        #[arg(long)]
        public_key: PathBuf,
    },
    /// Issue a short-lived one-path session through a loopback-only relay admin API.
    IssueSession {
        #[arg(long)]
        signing_key: PathBuf,
        #[arg(long)]
        admin_url: String,
        #[arg(long)]
        relay_address: SocketAddr,
        #[arg(long)]
        game_id: String,
        #[arg(long)]
        region_id: String,
        #[arg(long, default_value_t = 3600)]
        lifetime_secs: u64,
        /// Exact public League UDP destination. Repeat for each observed endpoint.
        #[arg(long = "udp-destination", value_name = "IP:PORT")]
        udp_destinations: Vec<SocketAddr>,
        /// The output JSON contains the session PSK. Store it securely.
        #[arg(long)]
        output: PathBuf,
    },
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProvisionResponse {
    session_id: u64,
    updated: bool,
}

fn write_new_file(path: &PathBuf, bytes: &[u8], secret: bool) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = secret;

    let mut file = options.open(path)
        .with_context(|| format!("could not create {} (existing files are never overwritten)", path.display()))?;
    if let Err(error) = file.write_all(bytes).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(path);
        return Err(error).with_context(|| format!("could not write {}", path.display()));
    }
    Ok(())
}

fn keygen(private_path: PathBuf, public_path: PathBuf) -> Result<()> {
    ensure!(private_path != public_path, "private and public key paths must differ");
    ensure!(!private_path.exists() && !public_path.exists(), "key files already exist; refusing to overwrite");

    let mut seed = Zeroizing::new([0_u8; 32]);
    OsRng.fill_bytes(&mut *seed);
    let signing_key = SigningKey::from_bytes(&seed);
    let private_hex = hex::encode(&*seed);
    let public_hex = hex::encode(signing_key.verifying_key().to_bytes());

    write_new_file(&private_path, private_hex.as_bytes(), true)?;
    if let Err(error) = write_new_file(&public_path, public_hex.as_bytes(), false) {
        let _ = fs::remove_file(&private_path);
        return Err(error);
    }

    println!("Created coordinator signing keypair.");
    println!("Private key: {}", private_path.display());
    println!("Public key:  {}", public_path.display());
    println!("Public key (64 hex chars): {public_hex}");
    println!("Keep the private key on the operator machine only; never copy it to a game PC or commit it.");
    Ok(())
}

fn read_signing_key(path: &PathBuf) -> Result<SigningKey> {
    let encoded = Zeroizing::new(
        fs::read_to_string(path).with_context(|| format!("could not read {}", path.display()))?
    );
    let encoded = encoded.trim();
    ensure!(encoded.len() == 64 && encoded.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "signing key file must contain exactly 64 hexadecimal characters");
    let decoded = Zeroizing::new(hex::decode(encoded).context("signing key is not valid hex")?);
    let seed: [u8; 32] = decoded.as_slice().try_into()
        .map_err(|_| anyhow::anyhow!("signing key must contain exactly 32 bytes"))?;
    Ok(SigningKey::from_bytes(&seed))
}

fn validate_admin_url(raw: &str) -> Result<Url> {
    let url = Url::parse(raw).context("invalid relay admin URL")?;
    ensure!(url.scheme() == "http", "relay admin must use HTTP on loopback only");
    ensure!(url.username().is_empty() && url.password().is_none(), "admin URL must not contain credentials");
    ensure!(url.query().is_none() && url.fragment().is_none(), "admin URL must not contain query or fragment");
    ensure!(url.path() == "/" || url.path().is_empty(), "admin URL must be a base URL without a path");
    let host = url.host_str().unwrap_or_default();
    let normalized_host = host.trim_start_matches('[').trim_end_matches(']');
    // Do not resolve hostnames for a bearer-token endpoint. A hosts/DNS
    // override for "localhost" could otherwise send the token off-machine.
    let loopback = normalized_host
        .parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false);
    ensure!(loopback, "relay admin URL must use a loopback IP literal (127.0.0.1 or [::1])");
    Ok(url)
}

fn valid_slug(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && !value.starts_with('-')
        && !value.ends_with('-')
        && !value.contains("--")
}

fn issue_session(
    signing_key_path: PathBuf,
    admin_url_raw: String,
    relay_address: SocketAddr,
    game_id: String,
    region_id: String,
    lifetime_secs: u64,
    udp_destinations: Vec<SocketAddr>,
    output: PathBuf,
) -> Result<()> {
    ensure!(matches!(game_id.as_str(), "league-of-legends" | "valorant" | "counter-strike-2"),
        "unsupported game ID; use league-of-legends, valorant, or counter-strike-2");
    ensure!(valid_slug(&region_id), "region ID must be a lowercase slug such as frankfurt");
    ensure!(udp_destinations.len() <= MAX_SESSION_UDP_DESTINATIONS,
        "at most 16 exact UDP destinations may be provisioned");
    ensure!(udp_destinations.is_empty() || game_id == "league-of-legends",
        "exact destination grants are currently supported only for League of Legends");
    ensure!((60..=MAX_PROVISION_LIFETIME_SECS).contains(&lifetime_secs),
        "lifetime must be between 60 seconds and 24 hours");
    ensure!(relay_address.port() != 0 && !relay_address.ip().is_unspecified() && !relay_address.ip().is_multicast(),
        "relay address must have a concrete IP and non-zero port");
    ensure!(!output.exists(), "output file already exists; refusing to overwrite");

    let admin_url = validate_admin_url(&admin_url_raw)?;
    let token = Zeroizing::new(std::env::var("NOLAG_RELAY_ADMIN_TOKEN")
        .context("set NOLAG_RELAY_ADMIN_TOKEN in the environment; do not put it on the command line")?);
    ensure!(token.len() >= 32 && !token.contains('\r') && !token.contains('\n'),
        "NOLAG_RELAY_ADMIN_TOKEN must have at least 32 characters and no line breaks");

    let signing_key = read_signing_key(&signing_key_path)?;
    let now_unix = SystemTime::now().duration_since(UNIX_EPOCH)
        .context("system clock is earlier than the Unix epoch")?.as_secs();
    let mut rng = OsRng;
    let mut session_id = rng.next_u64();
    if session_id == 0 { session_id = 1; }
    let mut psk = Zeroizing::new([0_u8; 32]);
    rng.fill_bytes(&mut *psk);

    let claims = SessionProvisionClaims {
        version: if udp_destinations.is_empty() {
            SESSION_PROVISION_VERSION
        } else {
            SESSION_PROVISION_VERSION_V2
        },
        game_id,
        region_id,
        relay_addr: relay_address,
        session_id,
        issued_at_unix: now_unix,
        expires_at_unix: now_unix.saturating_add(lifetime_secs),
        max_paths: 1,
        allowed_udp_destinations: udp_destinations,
    };
    let signed = SignedSessionProvision::sign(claims, *psk, &signing_key, now_unix)
        .context("could not sign session provision")?;
    psk.zeroize();
    let provision_json = serde_json::to_vec(&signed).context("could not serialize signed provision")?;
    ensure!(provision_json.len() <= 16 * 1024, "signed provision exceeds the service size limit");

    let endpoint = admin_url.join("admin/provision-session")?;
    let client = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
        .context("could not initialize relay admin client")?;
    let response = client.post(endpoint)
        .bearer_auth(token.as_str())
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(provision_json.clone())
        .send()
        .context("could not reach the loopback relay admin API")?;
    let status = response.status();
    let response_body = response.text().unwrap_or_default();
    ensure!(status.is_success(), "relay rejected the provision ({status}): {}",
        response_body.chars().take(300).collect::<String>());

    let confirmation: ProvisionResponse = serde_json::from_str(&response_body)
        .context("relay returned an unexpected provisioning response")?;
    ensure!(confirmation.updated && confirmation.session_id == session_id,
        "relay did not confirm the expected session ID");

    if let Err(error) = write_new_file(&output, &provision_json, true) {
        bail!("relay accepted session {session_id}, but the provision file could not be created: {error}. Revoke this session on the relay immediately.");
    }

    let public_hex = hex::encode(signing_key.verifying_key().to_bytes());
    println!("Relay accepted session {session_id}.");
    println!("Provision file (contains the PSK): {}", output.display());
    println!("Coordinator public key (configure on relay and Windows PC): {public_hex}");
    println!("Game: {} | Region: {} | Lifetime: {} seconds | Paths: 1",
        signed.claims.game_id, signed.claims.region_id, lifetime_secs);
    if !signed.claims.allowed_udp_destinations.is_empty() {
        println!("Exact signed UDP destinations: {}", signed.claims.allowed_udp_destinations.len());
    }
    println!("Transfer the provision securely, import into the protected Windows registry, then securely delete the file.");
    Ok(())
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Keygen { private_key, public_key } => keygen(private_key, public_key),
        Command::IssueSession {
            signing_key, admin_url, relay_address, game_id, region_id, lifetime_secs, udp_destinations, output,
        } => issue_session(signing_key, admin_url, relay_address, game_id, region_id, lifetime_secs, udp_destinations, output),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_url_accepts_only_loopback_http() {
        assert!(validate_admin_url("http://127.0.0.1:8090").is_ok());
        assert!(validate_admin_url("http://localhost:8090").is_err());
        assert!(validate_admin_url("http://[::1]:8090").is_ok());
        assert!(validate_admin_url("https://127.0.0.1:8090").is_err());
        assert!(validate_admin_url("http://192.0.2.10:8090").is_err());
        assert!(validate_admin_url("http://localhost:8090/admin").is_err());
        assert!(validate_admin_url("http://user@localhost:8090").is_err());
    }

    #[test]
    fn region_slug_rejects_invalid_names() {
        assert!(valid_slug("frankfurt"));
        assert!(valid_slug("eu-west-1"));
        assert!(!valid_slug("Frankfurt"));
        assert!(!valid_slug("eu--west"));
        assert!(!valid_slug("../admin"));
    }
}
