//! Disposable hosted Windows runner only. Never linked into NoLag.
//! Block-only WFP rules on a dedicated loopback IP and two owned ports.
//! No permits, game, external test packets, DNS or default-route changes.
#![cfg(windows)]
use std::{env, net::{Ipv4Addr, UdpSocket}, os::windows::ffi::OsStrExt,
    process::{Command, Stdio}, ptr::{null, null_mut}, time::{Duration,SystemTime,UNIX_EPOCH}};
use windows_sys::{core::GUID, Win32::{Foundation::HANDLE,NetworkManagement::WindowsFilteringPlatform::*}};

static SERIAL:std::sync::Mutex<()>=std::sync::Mutex::new(());
const IP: Ipv4Addr = Ipv4Addr::new(127,77,55,33);

fn hosted() -> bool {
    [("GITHUB_ACTIONS","true"), ("RUNNER_ENVIRONMENT","github-hosted"),
     ("GITHUB_REPOSITORY","YakoubBatouche/NoLag"), ("GITHUB_EVENT_NAME","pull_request"),
     ("GITHUB_JOB","windows-service"), ("GITHUB_HEAD_REF","feature/route-measurements")]
        .iter().all(|(k,v)|env::var(k).as_deref()==Ok(*v))
}

include!("../src/wireguard_trial/windows/host/filters.rs");

fn udp(ip:Ipv4Addr)->UdpSocket {
    let s=UdpSocket::bind((ip,0)).unwrap();
    s.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
    s
}

fn port(s:&UdpSocket)->u16{s.local_addr().unwrap().port()}

fn received(dst:&UdpSocket,token:u8)->bool {
    let mut buf=[0;8];
    match dst.recv_from(&mut buf) {
        Ok((1,from)) if from.ip().is_loopback() && buf[0]==token =>true,
        Err(e) if matches!(e.kind(),std::io::ErrorKind::WouldBlock|std::io::ErrorKind::TimedOut)=>false,
        other=>panic!("unexpected receive {other:?}"),
    }
}

fn send(src:&UdpSocket,dst:&UdpSocket,token:u8,connected:bool)->bool {
    let r=if connected {src.send(&[token])} else {src.send_to(&[token],dst.local_addr().unwrap())};
    if let Err(e)=r {assert_eq!(e.raw_os_error(),Some(10013),"unexpected UDP error {e}");}
    received(dst,token)
}

const PS:&str=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
fn shell()->Command{
    assert!(hosted());
    let mut c=Command::new(PS);
    c.args(["-NoProfile","-NonInteractive","-Command"]);
    c
}

fn route(op:&str)->bool{
    // No default route. Never replace a pre-existing entry. Removal requires
    // the exact test metric, interface, next hop and prefix installed here.
    shell().env("LAB_OP",op).arg(r#"
$ErrorActionPreference='Stop'
$idx=(Get-NetIPAddress -IPAddress '127.0.0.1' -AddressFamily IPv4).InterfaceIndex
if(@($idx).Count -ne 1){exit 8}
$prefix='127.77.55.33/32'
function Find-Lab {Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore | Where-Object DestinationPrefix -eq $prefix}
$old=@(Find-Lab)
if($env:LAB_OP -eq 'add'){
 if($old.Count){exit 9}
 New-NetRoute -DestinationPrefix $prefix -InterfaceIndex $idx -NextHop '0.0.0.0' -PolicyStore ActiveStore -RouteMetric 417 -ValidLifetime ([timespan]::FromMinutes(2)) -PreferredLifetime ([timespan]::FromMinutes(2)) | Out-Null
}elseif($env:LAB_OP -eq 'remove'){
 if($old.Count -ne 1 -or $old[0].InterfaceIndex -ne $idx -or $old[0].NextHop -ne '0.0.0.0' -or $old[0].RouteMetric -ne 417){exit 10}
 $old[0] | Remove-NetRoute -Confirm:$false
}
if($env:LAB_OP -eq 'present'){
 if($old.Count -ne 1 -or $old[0].InterfaceIndex -ne $idx -or $old[0].RouteMetric -ne 417){exit 11}
}elseif($env:LAB_OP -ne 'add' -and @(Find-Lab).Count){exit 12}
"#).status().is_ok_and(|s|s.success())
}

struct Peer(std::process::Child);
impl Drop for Peer{
    fn drop(&mut self){let _=self.0.kill();let _=self.0.wait();}
}

impl Peer {
    fn new(src:u16,dst:u16)->Self{
        // Different application, same UDP port and destination. Bind a second
        // loopback address so the local port is not shared using SO_REUSEADDR.
        Self(shell().env("LAB_SRC",src.to_string()).env("LAB_DST",dst.to_string())
            .arg(r#"
$ErrorActionPreference='Stop'
$local=[Net.IPEndPoint]::new([Net.IPAddress]::Parse('127.0.0.2'),[int]$env:LAB_SRC)
$u=[Net.Sockets.UdpClient]::new($local)
$u.Connect([Net.IPAddress]::Parse('127.77.55.33'),[int]$env:LAB_DST)
while($null -ne ($line=[Console]::ReadLine())){
 try{$null=$u.Send([byte[]]@([byte]$line),1);[Console]::WriteLine('sent')}
 catch{if($_.Exception.GetBaseException().NativeErrorCode -ne 10013){throw};[Console]::WriteLine('blocked')}
}
"#).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap())
    }
    fn send(&mut self,dst:&UdpSocket,token:u8)->bool{
        use std::io::{BufRead,BufReader,Write};
        writeln!(self.0.stdin.as_mut().unwrap(),"{token}").unwrap();
        let mut reply=String::new();
        BufReader::new(self.0.stdout.as_mut().unwrap()).read_line(&mut reply).unwrap();
        assert!(matches!(reply.trim(),"sent"|"blocked"),"unexpected worker response");
        received(dst,token)
    }
}

fn keys_for(nonce:u128)->[GUID;4]{
    [0u128,1,2,3].map(|i|GUID::from_u128((0x749cba09137d44adu128<<64) | ((nonce<<2)+i)))
}

#[test]
#[ignore = "invoked only by the disposable Windows supervisor"]
fn guard_writer(){
    if !hosted(){return}
    let port=|name|env::var(name).unwrap().parse::<u16>().unwrap();
    let keys=keys_for(env::var("LAB_NONCE").unwrap().parse().unwrap());
    let engine=Engine::open();
    let ip=if env::var("LAB_WG").as_deref()==Ok("1"){WG_IP}else{IP};
    install(ip,&engine,&keys,port("LAB_PORT"),&env::current_exe().unwrap(),port("LAB_LOCAL"));
    // Keep the original BFE handle open until the supervisor kills this child.
    std::thread::sleep(Duration::from_secs(70));
    drop(engine);
}

fn writer(nonce:u128,dst:u16,wrong:u16,src:u16,wg:bool)->Peer{
    assert!(hosted());
    let mut child=Peer(Command::new(env::current_exe().unwrap())
        .args(["--ignored","--exact","guard_writer","--nocapture"])
        .env("LAB_WG",if wg {"1"}else{"0"}).env("LAB_PORT",dst.to_string()).env("LAB_ALT",wrong.to_string())
        .env("LAB_LOCAL",src.to_string()).env("LAB_NONCE",nonce.to_string())
        .stdin(Stdio::null()).spawn().unwrap());
    let e=Engine::open();
    for _ in 0..100 {
        if e.present(&keys_for(nonce)[0]) {return child}
        assert!(child.0.try_wait().unwrap().is_none(),"policy writer failed");
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("policy commit timed out")
}

#[test]
fn hosted_wfp_loopback(){
    let _serial=SERIAL.lock().unwrap_or_else(|e|e.into_inner());
    if !hosted(){eprintln!("SKIP: disposable Windows PR runner required");return}
    let dst=udp(IP);
    let wrong=udp(IP);
    let unrelated=udp(Ipv4Addr::LOCALHOST);
    let intended=udp(Ipv4Addr::LOCALHOST);
    let existing=udp(Ipv4Addr::LOCALHOST);
    existing.connect(dst.local_addr().unwrap()).unwrap();
    let mut peer=Peer::new(port(&intended),port(&dst));
    assert!(send(&existing,&dst,1,true));
    assert!(send(&intended,&wrong,2,false));
    assert!(peer.send(&dst,3));
    assert!(route("absent"),"preexisting route");
    let nonce=SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let keys=keys_for(nonce);
    let mut owner=writer(nonce,port(&dst),port(&wrong),port(&intended),false);
    let mut added=false;
    let result=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{
        verify(&keys);
        let allowed=send(&intended,&dst,4,false);
        let old=send(&existing,&dst,5,true);
        let foreign=peer.send(&dst,6);
        let bad_port=send(&intended,&wrong,7,false);
        let new=send(&udp(Ipv4Addr::LOCALHOST),&dst,8,false);
        let outside=send(&udp(Ipv4Addr::LOCALHOST),&unrelated,9,false);
        eprintln!("WFP delivery intended={allowed} existing_wrong={old} foreign={foreign} wrong_dst={bad_port} fresh_wrong={new} outside={outside}");
        assert!(allowed && outside && !old && !foreign && !bad_port && !new,"isolation failed before route");
        added=route("add");
        assert!(added && route("present"),"test /32 unavailable");
        assert!(!peer.send(&dst,10));
        owner.0.kill().unwrap();
        assert!(!owner.0.wait().unwrap().success());
        peer.0.kill().unwrap();
        assert!(!peer.0.wait().unwrap().success());
        verify(&keys);
        assert!(route("present"));
        assert!(send(&intended,&dst,11,false));
        assert!(!send(&existing,&dst,12,true));
        assert!(!send(&intended,&wrong,13,false));
    }));
    drop(owner);
    drop(peer);
    if added {assert!(route("remove"),"guard retained on route cleanup failure");}
    assert!(route("absent"),"guard retained on uncertain route");
    verify(&keys);
    remove(&keys);
    eprintln!("WFP guard verified absent after route removal");
    assert!(send(&existing,&dst,14,true),"direct recovery");
    assert!(send(&intended,&wrong,15,false));
    if let Err(e)=result {std::panic::resume_unwind(e)}
}

const WG_IP: Ipv4Addr = Ipv4Addr::new(10,253,241,2);

fn script(mode:&str)->Command {
    assert!(hosted());
    let file=std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/wg-hosted.ps1");
    let mut cmd=Command::new(PS);
    cmd.args(["-NoProfile","-NonInteractive","-File"]).arg(file).arg(mode);
    cmd
}

fn step(mode:&str) {
    assert!(script(mode).status().unwrap().success(),"WireGuard lab step {mode} failed");
}

fn read_line(p:&mut Peer)->String {
    use std::io::{BufRead,BufReader};
    let mut reply=String::new();
    BufReader::new(p.0.stdout.as_mut().unwrap()).read_line(&mut reply).unwrap();
    reply.trim().to_owned()
}

fn packet(p:&mut Peer)->String {
    use std::io::Write;
    writeln!(p.0.stdin.as_mut().unwrap(),"read").unwrap();
    read_line(p)
}

fn blocked_send(socket:&UdpSocket,dst:u16,marker:u8) {
    if let Err(err)=socket.send_to(&[marker],(WG_IP,dst)) {
        assert_eq!(err.raw_os_error(),Some(10013),"unexpected datagram error {err}");
    }
}

// Independent Rust recovery owner. The app, policy process and tunnel
// supervisor are separate processes. A machine reboot remains out of scope.
#[test]
fn hosted_private_wireguard(){
    if !hosted(){eprintln!("SKIP: disposable Windows PR runner required");return}
    let _serial=SERIAL.lock().unwrap_or_else(|e|e.into_inner());
    step("prepare");
    let root=std::path::PathBuf::from(env::var_os("RUNNER_TEMP").unwrap()).join("NoLagIsolatedLab");
    let mut peer=Peer(Command::new(root.join("peer.exe")).arg(root.join("NoLagCiPeer.conf"))
        .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap());
    assert_eq!(read_line(&mut peer),"READY");
    let intended=udp(Ipv4Addr::UNSPECIFIED);
    let src=port(&intended);
    let existing=udp(Ipv4Addr::UNSPECIFIED);
    let dst=53421;
    let wrong=53422;
    let nonce=SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let keys=keys_for(nonce);
    let mut owner=writer(nonce,dst,wrong,src,true);
    let result=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{
        verify(&keys);
        let mut supervisor=Peer(script("supervise").stdout(Stdio::piped()).spawn().unwrap());
        assert_eq!(read_line(&mut supervisor),"ACTIVE");
        intended.send_to(&[31],(WG_IP,dst)).unwrap();
        let expected=format!("{src} {dst} 31");
        let mut ok=false;
        for _ in 0..6 {
            let got=packet(&mut peer);
            if got==expected {ok=true;break;}
            assert_eq!(got,"EMPTY","unexpected payload before first decrypted marker");
        }
        assert!(ok,"private handshake or first packet failed");
        // Reauthorize an already active flow by atomically handing the
        // test-only port condition to another socket held by this fixture.
        let old=intended;
        let intended=udp(Ipv4Addr::UNSPECIFIED);
        let src=port(&intended);
        let e=Engine::open();
        let mut local=condition(FWPM_CONDITION_IP_LOCAL_PORT,FWP_UINT16);
        local.conditionValue.Anonymous.uint16=src;
        local.matchType=FWP_MATCH_NOT_EQUAL;
        e.transaction(|| {
            unsafe {check("retire owned port condition",FwpmFilterDeleteByKey0(e.0,&keys[1]))}
            apply(WG_IP,&e,keys[1],dst,Some(local));
        });
        verify(&keys);
        blocked_send(&old,dst,39);
        blocked_send(&existing,dst,32);
        blocked_send(&intended,wrong,33);
        blocked_send(&udp(Ipv4Addr::UNSPECIFIED),dst,34);
        assert_eq!(packet(&mut peer),"EMPTY","wrong UDP tuple reached peer");
        owner.0.kill().unwrap();
        assert!(!owner.0.wait().unwrap().success());
        supervisor.0.kill().unwrap();
        assert!(!supervisor.0.wait().unwrap().success());
        verify(&keys);
        step("verify");
        blocked_send(&existing,dst,35);
        blocked_send(&intended,wrong,36);
        intended.send_to(&[37],(WG_IP,dst)).unwrap();
        assert_eq!(packet(&mut peer),format!("{src} {dst} 37"));
        drop(intended);
        // Reuse the exact permitted port in a different application.
        let status=shell().env("LAB_LOCAL",src.to_string()).arg(r#"
$ErrorActionPreference='Stop'
$s=[Net.Sockets.UdpClient]::new([int]$env:LAB_LOCAL)
try{
 $null=$s.Send([byte[]]@(38),1,[Net.IPEndPoint]::new([Net.IPAddress]::Parse('10.253.241.2'),53421))
}catch{if($_.Exception.GetBaseException().NativeErrorCode -ne 10013){throw}}
finally{$s.Dispose()}
"#).status().unwrap();
        assert!(status.success());
        assert_eq!(packet(&mut peer),"EMPTY","foreign executable reached receiver");
    }));
    drop(owner);
    drop(peer);
    verify(&keys);
    step("recover");
    verify(&keys);
    remove(&keys);
    step("finish");
    if let Err(e)=result {std::panic::resume_unwind(e)}
}
