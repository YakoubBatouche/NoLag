//! Driver-free diagnostic. Pass the trusted public pin and expected endpoint
//! separately from a single signed League provision on private stdin.
use anyhow::{ensure, Context, Result};
use nolag_core::TunnelSession;
use nolag_crypto::SignedSessionProvision;
use std::{io::Read, net::SocketAddr, time::{Duration, SystemTime, UNIX_EPOCH}};
use zeroize::Zeroizing;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let mut pin = [0; 32];
    hex::decode_to_slice(args.next().context("missing verifier")?, &mut pin)?;
    let target: SocketAddr = args.next().context("missing endpoint")?.parse()?;
    ensure!(args.next().is_none() && target.port() == 4434 && target.is_ipv4(), "expected IPv4 relay on UDP 4434");
    let mut raw = Zeroizing::new(Vec::new());
    std::io::stdin().take(8193).read_to_end(&mut raw)?;
    ensure!(raw.len() <= 8192, "input too large");
    let signed: SignedSessionProvision = serde_json::from_slice(&raw)
        .map_err(|_| anyhow::anyhow!("invalid provision"))?;
    drop(raw);
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    signed.verify_with_public_key_bytes(&pin, now)?;
    let claims = &signed.claims;
    ensure!(claims.game_id == "league-of-legends" && claims.relay_addr == target, "wrong game or endpoint");
    ensure!(claims.expires_at_unix > now + 26, "provision expires during test");
    let timeout = Duration::from_secs(2);
    let stats = tokio::time::timeout(Duration::from_secs(25), async {
        // connect authenticates the handshake and requires one valid probe.
        let mut session = TunnelSession::connect(
            "0.0.0.0:0".parse()?, target, claims.session_id, signed.psk(), 1, timeout,
        ).await.context("handshake or first probe failed, no usable sample")?;
        for _ in 2..10 {
            session.probe_path(1, timeout).await?;
        }
        let stats = session.probe_path(1, timeout).await?;
        ensure!(stats.sent == 10, "incomplete sample window");
        Ok::<_, anyhow::Error>(stats)
    }).await??;
    println!("PC-to-relay {} {}", claims.region_id, serde_json::to_string(&stats)?);
    Ok(())
}
