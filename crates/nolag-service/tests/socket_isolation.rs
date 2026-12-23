//! Cooperative socket lab only. Different loopback source addresses mark
//! two paths. No WFP engine, WireGuard, route, firewall or DNS mutation.
#![cfg(windows)]

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::os::windows::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const DIRECT: Ipv4Addr = Ipv4Addr::LOCALHOST;
const SELECTED: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);

fn socket(ip: Ipv4Addr) -> UdpSocket {
    let s = UdpSocket::bind((ip, 0)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s
}

struct Worker(Child);
impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn recv(s: &UdpSocket, expected: &[u8]) -> SocketAddr {
    let mut buf = [0; 80];
    let (n, addr) = s.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], expected);
    addr
}

fn direct(s: &UdpSocket, dst: &UdpSocket) {
    s.send(b"other").unwrap();
    let from = recv(dst, b"other");
    assert_eq!(from, s.local_addr().unwrap());
    assert_eq!(from.ip(), DIRECT);
    dst.send_to(b"direct", from).unwrap();
    assert_eq!(recv(s, b"direct"), dst.local_addr().unwrap());
}

#[test]
fn cooperative_socket_crash_and_existing_connections() {
    let dst = socket(DIRECT);
    let other_port = socket(DIRECT);
    let existing = socket(DIRECT);
    existing.connect(dst.local_addr().unwrap()).unwrap();
    direct(&existing, &dst);

    // A separate executable binds only its own socket, then connects
    // exclusively to the fixed synthetic destination and port.
    let script = r#"
$ErrorActionPreference='Stop'
$local=[Net.IPEndPoint]::new([Net.IPAddress]::Parse('127.0.0.2'),0)
$u=[Net.Sockets.UdpClient]::new($local)
try {
 $u.Client.ReceiveTimeout=5000
 $u.Connect([Net.IPAddress]::Loopback,[int]$env:NOLAG_TEST_PORT)
 $data=[Text.Encoding]::ASCII.GetBytes('selected')
 $null=$u.Send($data,$data.Length)
 $from=[Net.IPEndPoint]::new([Net.IPAddress]::Any,0)
 if([Text.Encoding]::ASCII.GetString($u.Receive([ref]$from)) -ne 'ack'){exit 3}
 $null=$u.Send($data,$data.Length)
 $null=$u.Receive([ref]$from)
} finally {$u.Dispose()}
"#;
    let mut worker = Worker(Command::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
        .creation_flags(0x08000000)
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .env("NOLAG_TEST_PORT", dst.local_addr().unwrap().port().to_string())
        .stdin(Stdio::null()).stdout(Stdio::null()).spawn().unwrap());
    let chosen = recv(&dst, b"selected");
    assert_eq!(chosen.ip(), SELECTED);
    let new = socket(DIRECT);
    new.connect(dst.local_addr().unwrap()).unwrap();
    let other = socket(DIRECT);
    other.connect(other_port.local_addr().unwrap()).unwrap();
    for s in [&existing, &new] { direct(s, &dst); }
    direct(&other, &other_port);
    dst.send_to(b"ack", chosen).unwrap();
    assert_eq!(recv(&dst, b"selected"), chosen);
    worker.0.kill().unwrap();
    assert!(!worker.0.wait().unwrap().success());
    let reclaimed = UdpSocket::bind(chosen).unwrap();
    assert_eq!(reclaimed.local_addr().unwrap(), chosen);
    for s in [&existing, &new] { direct(s, &dst); }
    direct(&other, &other_port);
}
