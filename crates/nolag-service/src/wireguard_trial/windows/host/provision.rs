//! One-use issuer and restart journal for an installer-created SYSTEM-only
//! directory. No filesystem location, approval or secret arrives over IPC.
use super::{Binding, Receipt, PROFILE, control::{Controller, Installed}, monitor::LiveMonitor};
use super::super::super::{preview, Approval};
use std::{
    fs::{self, File, OpenOptions}, io::{self, Read, Write},
    net::Ipv4Addr, os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::Path, sync::{Arc, atomic::AtomicBool},
};
use zeroize::Zeroizing;
use serde::{Serialize, Deserialize};

const JOURNAL: &str = "trial.json";
const CLAIM: &str = "claimed";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    receipt: Vec<u8>,
    network: Vec<String>,
    tool: [u8; 32],
    port: u16,
    local: Ipv4Addr,
    request: Vec<u8>,
    expires_at: u64,
}

fn protected_parent(root: &Path) -> io::Result<()> {
    for path in root.ancestors() {
        let m = path.symlink_metadata()?;
        if !m.is_dir() || m.file_attributes() & 0x400 != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    Ok(())
}

fn exclusive(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut out = OpenOptions::new().create_new(true).write(true).share_mode(0).open(path)?;
    if let Err(e) = out.write_all(bytes).and_then(|_| out.sync_all()) {
        drop(out);
        let _ = fs::remove_file(path);
        return Err(e);
    }
    Ok(())
}

fn read_record(path: &Path) -> Option<Journal> {
    let f = File::options().read(true).share_mode(1).custom_flags(0x0020_0000).open(path).ok()?;
    let meta = f.metadata().ok()?;
    if !meta.is_file() || meta.file_attributes() & 0x400 != 0 || meta.len() > 65536 { return None; }
    serde_json::from_reader(f.take(65537)).ok()
}

fn stage(root: &Path, encrypted: &[u8], record: &Journal) -> io::Result<()> {
    protected_parent(root)?;
    let bytes = serde_json::to_vec(record)?;
    if bytes.len() > 65536 || encrypted.is_empty() || root.join(CLAIM).try_exists()? {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let profile = root.join(Path::new(PROFILE).file_name().unwrap());
    exclusive(&profile, encrypted)?;
    if let Err(e) = exclusive(&root.join(JOURNAL), &bytes) {
        fs::remove_file(profile)?;
        return Err(e);
    }
    Ok(())
}

/// Service-side only. The installer must protect the root and its parents,
/// verify both publishers and the independent operator pin before calling.
/// Never use the UI identity to create the DPAPI envelope.
pub struct Issuance<'a> {
    pub pin: &'a Approval,
    pub request: &'a [u8],
    pub local: Ipv4Addr,
    pub port: u16,
    pub executable: [u8; 32],
    pub tool: [u8; 32],
}

impl Issuance<'_> {
    pub fn stage_once(&self, secret: &Zeroizing<[u8; 32]>, now: u64) -> io::Result<()> {
        let invalid = io::ErrorKind::InvalidInput;
        let plan = preview(self.request, self.pin, now).ok_or(invalid)?;
        let binding = Binding::approved(&plan, self.local, now).ok_or(invalid)?;
        let monitor = LiveMonitor::capture(binding.clone(), self.port, self.tool,
            Arc::new(AtomicBool::new(false))).ok_or(invalid)?;
        let (receipt, encrypted) = binding.issue(secret, self.executable)?;
        let journal = Journal {
            receipt: receipt.record().to_vec(), network: monitor.baseline().to_vec(),
            tool: self.tool, local: self.local, port: self.port,
            request: self.request.to_vec(), expires_at: self.pin.expires_at,
        };
        stage(Path::new(PROFILE).parent().unwrap(), &encrypted, &journal)
    }
}

/// A restart after reservation is recovery-only, including expired profiles.
/// The independent pin must remain available for cleanup until uninstall.
pub fn reserve(pin: Approval, now: u64) -> Option<Controller> {
    let root = Path::new(PROFILE).parent()?;
    protected_parent(root).ok()?;
    let record = read_record(&root.join(JOURNAL))?;
    if record.expires_at != pin.expires_at { return None; }
    let plan = preview(&record.request, &pin, 0)?;
    let binding = Binding::approved(&plan, record.local, 0)?;
    let receipt = Receipt::restore(binding.clone(), record.receipt.as_slice().try_into().ok()?)?;
    let monitor = LiveMonitor::resume(binding, record.port, record.tool, record.network)?;
    let start = match exclusive(&root.join(CLAIM), b"reserved\n") {
        Ok(()) => now < pin.expires_at,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => false,
        Err(_) => return None,
    };
    Installed::recover(pin, record.request, receipt, monitor, start)
}

#[test]
fn journal_never_overwrites_or_replays() {
    let root = std::env::temp_dir().join(format!("nolag-journal-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let journal = Journal { receipt: vec![], network: vec![], tool: [0;32], port: 0,
        local: Ipv4Addr::LOCALHOST, request: vec![], expires_at: 42 };
    let profile = root.join(Path::new(PROFILE).file_name().unwrap());
    let record = root.join(JOURNAL);
    exclusive(&record, b"occupied").unwrap();
    assert!(stage(&root, b"fixture", &journal).is_err());
    assert!(!profile.exists());
    assert_eq!(fs::read(&record).unwrap(), b"occupied");
    fs::remove_file(&record).unwrap();
    stage(&root, b"fixture", &journal).unwrap();
    assert!(stage(&root, b"replacement", &journal).is_err());
    assert_eq!(fs::read(&profile).unwrap(), b"fixture");
    assert_eq!(read_record(&record).unwrap().expires_at, 42);
    let claim = root.join(CLAIM);
    exclusive(&claim, b"reserved").unwrap();
    assert!(exclusive(&claim, b"again").is_err());
    for p in [claim, record, profile] { fs::remove_file(p).unwrap(); }
    fs::remove_dir(root).unwrap();
}
// Set only by the private builder. Runtime environment, UI and registry
// cannot choose a different endpoint or executable.
fn parse_pin(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.is_ascii() { return None; }
    let mut out = [0; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        let i = index * 2;
        *byte = u8::from_str_radix(&s[i..i + 2], 16).ok()?;
    }
    (out != [0; 32]).then_some(out)
}

fn approved_digest() -> Option<[u8; 32]> {
    parse_pin(option_env!("NOLAG_PRIVATE_MANIFEST_SHA256")?)
}

/// Validate the exact installer input without installing, making keys,
/// launching a peer or touching a service.
pub fn check_manifest(input: impl Read) -> bool {
    let Some(expected) = approved_digest() else { return false };
    let mut bytes = Vec::new();
    if input.take(4097).read_to_end(&mut bytes).is_err() { return false; }
    let Some(m) = Manifest::decode(&bytes, expected) else { return false };
    let Ok(clock) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) else { return false };
    let remaining = m.expires_at.saturating_sub(clock.as_secs());
    (60..=3600).contains(&remaining)
        && super::pinned(Path::new(super::EXE), m.executable, 64 << 20).is_some()
        && super::pinned(Path::new(super::monitor::WG), m.tool, 32 << 20).is_some()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    relay_id: String,
    endpoint: std::net::SocketAddrV4,
    peer_public_key: [u8; 32],
    destination: Ipv4Addr,
    local: Ipv4Addr,
    port: u16,
    expires_at: u64,
    executable: [u8; 32],
    tool: [u8; 32],
}

impl Manifest {
    fn decode(bytes: &[u8], expected: [u8; 32]) -> Option<Self> {
        use sha2::{Digest, Sha256};
        if bytes.len() > 4096 || <[u8; 32]>::from(Sha256::digest(bytes)) != expected { return None; }
        let value: Self = serde_json::from_slice(bytes).ok()?;
        let pin = value.pin();
        let req = value.request()?;
        Binding::approved(&preview(&req, &pin, 0)?, value.local, 0)?;
        (value.port >= 1024 && value.tool != [0;32] && value.executable != [0;32]).then_some(value)
    }

    fn pin(&self) -> Approval {
        Approval { relay_id: self.relay_id.clone(), endpoint: self.endpoint,
            peer_public_key: self.peer_public_key, destination: self.destination,
            expires_at: self.expires_at }
    }

    fn request(&self) -> Option<Vec<u8>> {
        serde_json::to_vec(&serde_json::json!({
            "relay_id": self.relay_id,
            "endpoint": self.endpoint,
            "peer_public_key": self.peer_public_key,
            "destination": format!("{}/32", self.destination),
        })).ok()
    }
}

pub(crate) fn verify_tools(p:&crate::league_profile::Profile)->bool {
    approved_digest().is_none() &&
    super::pinned(Path::new(super::EXE),p.executable,64<<20).is_some() &&
    super::pinned(Path::new(super::monitor::WG),p.tool,32<<20).is_some()
}

pub fn league_build() -> bool { option_env!("NOLAG_LEAGUE_PROFILE_SHA256").is_some() }
pub fn approved_build() -> bool { approved_digest().is_some() || league_build() }

fn provision_or_recover() -> Option<Controller> {
    let digest = approved_digest()?;
    let root = Path::new(PROFILE).parent()?;
    protected_parent(root).ok()?;
    let manifest_path = root.join("approved.json");
    let file = super::pinned(&manifest_path, digest, 4096)?;
    let mut bytes = Vec::new();
    // The pinned reader is at EOF. Rewind without reopening the file.
    use std::io::Seek;
    let mut input = &file;
    input.rewind().ok()?;
    input.take(4097).read_to_end(&mut bytes).ok()?;
    let m = Manifest::decode(&bytes, digest)?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
    if !root.join(JOURNAL).try_exists().ok()? {
        if now >= m.expires_at || m.expires_at - now > 3600 { return None; }
        let _exe = super::pinned(Path::new(super::EXE), m.executable, 64 << 20)?;
        let _wg = super::pinned(Path::new(super::monitor::WG), m.tool, 32 << 20)?;
        let secret = generate_secret().ok()?;
        let public = public_key(&secret)?;
        let request = m.request()?;
        let pin = m.pin();
        Issuance { pin: &pin, request: &request, local: m.local, port: m.port,
            executable: m.executable, tool: m.tool }.stage_once(&secret, now).ok()?;
        exclusive(&root.join("client.pub"), &public).ok()?;
    }
    reserve(m.pin(), now)
}

pub fn bootstrap() -> Controller {
    if league_build() {
        if approved_digest().is_some() { return Controller::blocked(); }
        return league_controller().unwrap_or_else(Controller::blocked);
    }
    if !approved_build() { return Controller::default(); }
    provision_or_recover().unwrap_or_else(Controller::blocked)
}

fn generate_secret() -> io::Result<Zeroizing<[u8;32]>> {
    use windows_sys::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};
    let mut key = Zeroizing::new([0u8;32]);
    // SAFETY: the buffer is writable for the specified 32 bytes.
    if unsafe { BCryptGenRandom(std::ptr::null_mut(), key.as_mut_ptr(), 32,
        BCRYPT_USE_SYSTEM_PREFERRED_RNG) } != 0 { return Err(io::ErrorKind::Other.into()); }
    key[0] &= 248;
    key[31] = (key[31] & 127) | 64;
    Ok(key)
}

fn public_key(secret: &Zeroizing<[u8;32]>) -> Option<Vec<u8>> {
    use std::{os::windows::process::CommandExt, process::{Command, Stdio}, time::{Duration, Instant}};
    let mut child = Command::new(super::monitor::WG).arg("pubkey")
        .current_dir(r"C:\Windows\System32").creation_flags(0x08000000)
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
    {
        let mut input = child.stdin.take()?;
        input.write_all(super::super::encode(secret).as_bytes()).ok()?;
        input.write_all(b"\n").ok()?;
    }
    let start = Instant::now();
    while child.try_wait().ok()?.is_none() {
        if start.elapsed() > Duration::from_secs(3) {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let out = child.wait_with_output().ok()?;
    let key = std::str::from_utf8(&out.stdout).ok()?.trim().as_bytes();
    (out.status.success() && key.len() == 44 && key[43] == b'='
        && key[..43].iter().all(|b| b.is_ascii_alphanumeric() || b"+/".contains(b)))
        .then(|| key.to_vec())
}

#[test]
fn no_unsigned_manifest_or_override() {
    use sha2::{Digest, Sha256};
    let mut input = serde_json::json!({
        "relay_id":"test","endpoint":"11.12.13.14:4434","peer_public_key": vec![1u8;32],
        "destination":"10.0.0.2","local":"10.0.0.3","port":55000,"expires_at":100,
        "executable":vec![2u8;32],"tool":vec![3u8;32]
    });
    let bytes = serde_json::to_vec(&input).unwrap();
    let digest = Sha256::digest(&bytes).into();
    assert!(Manifest::decode(&bytes, digest).is_some());
    assert!(Manifest::decode(&bytes, [0;32]).is_none());
    input["dns"] = serde_json::json!("forbidden");
    let altered = serde_json::to_vec(&input).unwrap();
    assert!(Manifest::decode(&altered, digest).is_none());
    assert!(Manifest::decode(&altered, Sha256::digest(&altered).into()).is_none());
    assert_eq!(parse_pin(&"03".repeat(32)), Some([3;32]));
    assert!(parse_pin(&"00".repeat(32)).is_none());
    assert!(parse_pin(&"xx".repeat(32)).is_none());
    assert!(parse_pin("ff").is_none());
    if !approved_build() { assert!(!bootstrap().request(true)); }
}

// No privileged path or manifest comes from a desktop command.
fn league_controller() -> Option<Controller> {
    use std::io::Seek;
    use crate::league_profile::{approved,recovery};
    let root=Path::new(PROFILE).parent()?;
    protected_parent(root).ok()?;
    let digest=parse_pin(option_env!("NOLAG_LEAGUE_PROFILE_SHA256")?)?;
    let mut f=super::pinned(&root.join("approved.json"),digest,2048)?;
    f.rewind().ok()?;
    let mut bytes=Vec::new();
    f.take(2049).read_to_end(&mut bytes).ok()?;
    let p=recovery(&bytes)?;
    let binding=p.binding();
    let _wg=super::pinned(Path::new(super::monitor::WG),p.tool,32<<20)?;
    let _exe=super::pinned(Path::new(super::EXE),p.executable,64<<20)?;
    let fresh=!root.join(JOURNAL).try_exists().ok()?;
    let mut client=String::new();
    if fresh {
        approved(&bytes)?;
        if p.manual.is_some() && !root.join("recovery.ready").is_file(){return None;}
        let monitor=LiveMonitor::capture(binding.clone(),p.target.port(),p.tool,Arc::default())?;
        let secret=generate_secret().ok()?;
        let public=public_key(&secret)?;
        client=String::from_utf8(public.clone()).ok()?;
        let (receipt,encrypted)=binding.issue(&secret,p.executable).ok()?;
        let record=Journal{receipt:receipt.record().to_vec(),network:monitor.baseline().to_vec(),
            tool:p.tool,port:p.target.port(),local:binding.local,request:bytes.clone(),expires_at:p.expires_at};
        stage(root,&encrypted,&record).ok()?;
        exclusive(&root.join("client.pub"),&public).ok()?;
        exclusive(&root.join(CLAIM),b"league-only").ok()?;
    }
    let r=read_record(&root.join(JOURNAL))?;
    if r.request!=bytes || r.tool!=p.tool || r.port!=p.target.port() || r.local!=binding.local ||
        r.expires_at!=p.expires_at {return None;}
    let receipt=Receipt::restore(binding.clone(),r.receipt.as_slice().try_into().ok()?)?;
    let monitor=LiveMonitor::resume(binding,r.port,r.tool,r.network)?;
    super::control::league(bytes,client,receipt,monitor,fresh)
}
