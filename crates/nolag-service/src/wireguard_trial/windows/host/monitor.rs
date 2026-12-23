//! Read-only Windows network inspection for the service-owned private trial.
use super::{pinned, Binding, Evidence, Isolation, Monitor, TUNNEL_NAME};
use super::super::{encode, measure_owned};
use serde::Deserialize;
use std::{
    fs::File, io::Read, net::{Ipv4Addr, Ipv6Addr, UdpSocket},
    os::windows::process::CommandExt, path::Path, process::{Command, Stdio},
    sync::{atomic::AtomicBool, Arc}, thread, time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const POWERSHELL: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
pub(super) const WG: &str = r"C:\Program Files\WireGuard\wg.exe";

fn output(command: &mut Command) -> Option<Vec<u8>> {
    let mut child = command.creation_flags(0x08000000).current_dir(r"C:\Windows\System32")
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
    let stdout = child.stdout.take()?;
    let reader = thread::spawn(move || {
        let mut data = Vec::new();
        stdout.take(65537).read_to_end(&mut data).ok()?;
        (data.len() <= 65536).then_some(data)
    });
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return reader.join().ok()?,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

#[derive(Deserialize)]
struct Snapshot {
    baseline: Vec<String>,
    active: Option<Active>,
}

#[derive(Deserialize)]
struct Active {
    index: u32,
    dns_index: u32,
    dns_v4: Vec<Ipv4Addr>,
    dns_v6: Vec<Ipv6Addr>,
    configured: bool,
    routes: Vec<String>,
    selected_host_only: bool,
}

fn read_network(b: &Binding) -> Option<Snapshot> {
    let mut command = Command::new(POWERSHELL);
    command.env("PSModulePath", r"C:\Windows\System32\WindowsPowerShell\v1.0\Modules")
        .env("NOLAG_PUBLIC", b.endpoint.ip().to_string())
        .env("NOLAG_TARGET", b.destination.to_string())
        .env("NOLAG_LOCAL", b.local.to_string())
        .args(["-NoProfile", "-NonInteractive", "-Command", include_str!("snapshot.ps1")]);
    serde_json::from_slice(&output(&mut command)?).ok()
}

fn values(field: &str, binding: &Binding) -> Option<Vec<String>> {
    let bytes = output(Command::new(WG).args(["show", TUNNEL_NAME, field]))?;
    let text = std::str::from_utf8(&bytes).ok()?;
    let mut lines = text.lines();
    let mut parts = lines.next()?.split_ascii_whitespace();
    if lines.next().is_some() || parts.next()? != encode(&binding.peer).as_str() { return None; }
    Some(parts.map(str::to_owned).collect())
}

fn counters(binding: &Binding) -> Option<(u64, u64)> {
    let v = values("transfer", binding)?;
    let [rx, tx] = v.as_slice() else { return None };
    Some((rx.parse().ok()?, tx.parse().ok()?))
}

fn peer(binding: &Binding) -> bool {
    values("endpoints", binding) == Some(vec![binding.endpoint.to_string()])
        && values("allowed-ips", binding) == Some(vec![format!("{}/32", binding.destination)])
}

pub struct LiveMonitor {
    pub(super) timings: Arc<std::sync::OnceLock<(u64, [u64; 10])>>,
    binding: Binding,
    baseline: Vec<String>,
    port: u16,
    cancel: Arc<AtomicBool>,
    _tool: File,
}

impl LiveMonitor {
    pub(super) fn baseline(&self) -> &[String] { &self.baseline }
    pub(super) fn resume(binding: Binding, port: u16, tool: [u8;32], baseline: Vec<String>) -> Option<Self> {
        if baseline.is_empty() || port < 1024 { return None; }
        let file = pinned(Path::new(WG), tool, 32 << 20)?;
        Some(Self { binding, baseline, port, cancel: Arc::new(AtomicBool::new(false)), timings: Arc::default(), _tool: file })
    }
    pub(super) fn matches(&self, binding: &Binding) -> bool { self.binding == *binding }
    pub(super) fn cancel_flag(&self) -> Arc<AtomicBool> { self.cancel.clone() }
    /// Only while the service is stopped. Persist the protected baseline
    /// before starting so recovery never treats a live tunnel as normal.
    pub fn capture(binding: Binding, port: u16, tool: [u8; 32], cancel: Arc<AtomicBool>) -> Option<Self> {
        if port < 1024 { return None; }
        let file = pinned(Path::new(WG), tool, 32 << 20)?;
        let snapshot = read_network(&binding)?;
        if snapshot.active.is_some() || snapshot.baseline.is_empty() { return None; }
        Some(Self { binding, baseline: snapshot.baseline, port, cancel, timings: Arc::default(), _tool: file })
    }
}

impl Monitor for LiveMonitor {
    fn restored(&self) -> bool {
        read_network(&self.binding).is_some_and(|s| s.active.is_none() && s.baseline == self.baseline)
    }

    fn isolation(&self) -> Option<Isolation> {
        let s = read_network(&self.binding)?;
        let a = s.active?;
        let routes_v6 = a.routes.iter().map(|route| {
            let (ip, len) = route.split_once('/')?;
            Some((ip.parse().ok()?, len.parse().ok()?))
        }).collect::<Option<Vec<_>>>()?;
        Some(Isolation {
            index: a.index, dns_index: a.dns_index, dns_v4: a.dns_v4, dns_v6: a.dns_v6,
            configured: a.configured, routes_v6,
            baseline_unchanged: s.baseline == self.baseline, selected_host_only: a.selected_host_only,
        })
    }

    fn challenge(&self, binding: &Binding) -> Option<Evidence> {
        if !binding.destination.is_private() || binding != &self.binding || !peer(binding) { return None; }
        let before = counters(binding)?;
        let socket = UdpSocket::bind((binding.local, 0)).ok()?;
        socket.connect((binding.destination, self.port)).ok()?;
        let samples = measure_owned(binding, &socket, self.port, &self.cancel).ok()?;
        let after = counters(binding)?;
        if !peer(binding) { return None; }
        let hs = values("latest-handshakes", binding)?;
        let [stamp] = hs.as_slice() else { return None };
        let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
        // Retain only a complete authenticated window. The controller also requires
        // successful verification and restored networking before exposing it.
        if samples.iter().all(Option::is_some) {
            let values = samples.map(|s| s.unwrap().as_micros() as u64);
            let _ = self.timings.set((now, values));
        }
        Some(Evidence {
            peer: binding.peer, endpoint: binding.endpoint, local: binding.local,
            allowed: vec![(binding.destination, 32)], dns_and_routes_isolated: true,
            fresh_handshake: now.checked_sub(stamp.parse().ok()?)? <= 120,
            nonce_matched: samples.iter().all(Option::is_some), before, after,
        })
    }
}

pub fn stopped_network_read() -> bool {
    let binding = Binding {
        endpoint: "192.0.2.1:4434".parse().unwrap(), peer: [1; 32],
        local: "10.77.1.3".parse().unwrap(), destination: "10.77.1.2".parse().unwrap(),
    };
    let Some(first) = read_network(&binding) else { return false };
    first.active.is_none() && !first.baseline.is_empty()
        && read_network(&binding).is_some_and(|s| s.baseline == first.baseline && s.active.is_none())
}

impl LiveMonitor {
    pub(super) fn game_counters(&self,start:u64,client:&str)->Option<(u64,u64)> {
        let key=output(Command::new(WG).args(["show",TUNNEL_NAME,"public-key"]))?;
        if std::str::from_utf8(&key).ok()?.trim()!=client
            || !peer(&self.binding) {return None;}
        let v=values("latest-handshakes",&self.binding)?;
        let [stamp]=v.as_slice() else{return None;};
        let now=SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
        let hs=stamp.parse::<u64>().ok()?;
        if hs<start || hs>now || now-hs>180 {return None;}
        counters(&self.binding)
    }
}

pub(super) fn league_socket(pid:u32,port:u16,manual:Option<&str>)->bool {
    let script=r#"
$ErrorActionPreference='Stop'
if($env:NOLAG_SIGNED_FILE){
$p=@{ExecutablePath=$env:NOLAG_SIGNED_FILE}
}else{
$p=Get-CimInstance -ClassName Win32_Process -Filter ("ProcessId="+[uint32]$env:NOLAG_GAME_PID) -Property Name,ExecutablePath,CreationDate
if($p.Name -ne 'League of Legends.exe' -or !$p.ExecutablePath){exit 1}
}
$s=Get-AuthenticodeSignature -LiteralPath $p.ExecutablePath
if($s.Status -ne 'Valid' -or $s.SignerCertificate.GetNameInfo('SimpleName',$false) -ne 'Riot Games, Inc.'){exit 1}
$u=@(Get-NetUDPEndpoint -LocalPort ([uint16]$env:NOLAG_GAME_PORT))
if($u.Count -ne 1 -or $u[0].OwningProcess -ne [uint32]$env:NOLAG_GAME_PID -or $u[0].LocalAddress -ne '0.0.0.0'){exit 1}
'confirmed'
"#;
    let mut command=Command::new(POWERSHELL);
    command.env("PSModulePath",r"C:\Windows\System32\WindowsPowerShell\v1.0\Modules")
        .env("NOLAG_SIGNED_FILE",manual.unwrap_or(""))
        .env("NOLAG_GAME_PID",pid.to_string()).env("NOLAG_GAME_PORT",port.to_string())
        .args(["-NoProfile","-NonInteractive","-Command",script]);
    output(&mut command).is_some_and(|v| v==b"confirmed\r\n" || v==b"confirmed\n")
}
