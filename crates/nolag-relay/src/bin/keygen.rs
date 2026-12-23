use clap::Parser;
use ed25519_dalek::SigningKey;
use rand::{rngs::OsRng, RngCore};
use std::{fs::{self, OpenOptions}, io::{self, Write}, path::PathBuf};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "nolag-relay-keygen", about = "Create a NoLag coordinator Ed25519 keypair on the relay host")]
struct Args {
    #[arg(long)]
    private_key: PathBuf,
    #[arg(long)]
    public_key: PathBuf,
}

fn write_new(path: &PathBuf, bytes: &[u8], secret: bool) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if secret { 0o600 } else { 0o644 });
    }
    let mut file = options.open(path)?;
    if let Err(error) = file.write_all(bytes).and_then(|_| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(error);
    }
    Ok(())
}

fn run() -> anyhow::Result<()> {
    let args = Args::parse();
    anyhow::ensure!(args.private_key != args.public_key, "private and public paths must differ");
    anyhow::ensure!(!args.private_key.exists() && !args.public_key.exists(),
        "key files already exist; refusing to overwrite them");
    if let Some(parent) = args.private_key.parent() { fs::create_dir_all(parent)?; }
    if let Some(parent) = args.public_key.parent() { fs::create_dir_all(parent)?; }

    let mut seed = Zeroizing::new([0_u8; 32]);
    OsRng.fill_bytes(&mut *seed);
    let signing_key = SigningKey::from_bytes(&seed);
    let private_hex = Zeroizing::new(hex::encode(&*seed));
    let public_hex = hex::encode(signing_key.verifying_key().to_bytes());

    write_new(&args.private_key, private_hex.as_bytes(), true)
        .map_err(|error| anyhow::anyhow!("could not create private key {}: {error}", args.private_key.display()))?;
    if let Err(error) = write_new(&args.public_key, public_hex.as_bytes(), false) {
        let _ = fs::remove_file(&args.private_key);
        return Err(anyhow::anyhow!("could not create public key {}: {error}", args.public_key.display()));
    }
    println!("Coordinator keypair created.");
    println!("Private key file: {}", args.private_key.display());
    println!("Public key file:  {}", args.public_key.display());
    println!("Coordinator public key: {public_hex}");
    println!("Keep the private key on this server only. Never put it in the app, chat or source control.");
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("nolag-relay-keygen: {error:#}");
        std::process::exit(1);
    }
}
