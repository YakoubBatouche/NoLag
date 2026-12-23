# Invoked only inside the existing disposable CI lab after adapter recovery.
$ErrorActionPreference='Stop'
if($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_ACTIONS -ne 'true' -or
   $env:GITHUB_REPOSITORY -cne 'YakoubBatouche/NoLag' -or $env:GITHUB_JOB -ne 'windows-service' -or
   $env:GITHUB_HEAD_REF -ne 'feature/route-measurements' -or $env:GITHUB_EVENT_NAME -ne 'pull_request'){throw 'CI only'}
$lab=Join-Path $env:RUNNER_TEMP 'NoLagIsolatedLab'
$stage=Join-Path $lab 'scm'
$repo=Split-Path $PSScriptRoot -Parent
$root='C:\Program Files\NoLag Private Trial'
$private="$root\Private"
$service='NoLagNetworkService'
$tunnel='WireGuardTunnel$NoLagPrivateTrial'
$ip='10.253.241.2'
$exe="$PSHOME\powershell.exe"
$wg='C:\Program Files\WireGuard'
$utf=[Text.UTF8Encoding]::new($false)
if((Test-Path $root) -or (Test-Path $stage) -or (Get-Service $service,$tunnel -ErrorAction SilentlyContinue)){throw 'collision'}
if((Get-Process -Id $PID).Path -ine $exe){throw 'Windows PowerShell fixture required'}
$signature=Get-AuthenticodeSignature -LiteralPath $exe
if($signature.Status -ne 'Valid' -or $signature.SignerCertificate.GetNameInfo('SimpleName',$false) -ne 'Microsoft Windows'){throw 'untrusted fixture'}
New-Item -ItemType Directory -Path $stage|Out-Null
Copy-Item "$repo\Cargo.toml","$repo\Cargo.lock","$PSScriptRoot\package\Install-NoLagPrivateTrial.ps1" $stage
Copy-Item -LiteralPath "$repo\crates" -Destination $stage -Recurse
$src="$stage\crates\nolag-service\src"
$hostDir="$src\wireguard_trial\windows\host"
function Substitute($path,$from,$to){
 $text=[IO.File]::ReadAllText($path)
 if(!$text.Contains($from)){throw "fixture source mismatch $from"}
 [IO.File]::WriteAllText($path,$text.Replace($from,$to),$utf)
}
# The disposable target cannot accept a public address, another app or another tuple.
Substitute "$src\league_profile.rs" '!public(p.target) || !public(p.relay)' 'p.target.to_string()!="10.253.241.2:53421" || p.relay.to_string()!="127.0.0.1:4434" || p.client_port!=53420 || p.manual.is_none()'
Substitute "$src\league_profile.rs" '!m.path.ends_with(r"\Game\League of Legends.exe")' ' !m.path.eq_ignore_ascii_case(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")'
Substitute "$hostDir\monitor.rs" 'Riot Games, Inc.' 'Microsoft Windows'
Substitute "$hostDir\game.rs" 'get_or_insert(progress).elapsed() >= Duration::from_secs(600)' 'get_or_insert(progress).elapsed() >= Duration::from_secs(12)'
$env:CARGO_PROFILE_DEV_DEBUG='0'
$env:CARGO_TARGET_DIR="$stage\target"
# Keep the release validator intact. Emit only the failed stage in this disposable copy.
Substitute "$src\league_profile.rs" 'let Some(pin)=option_env!("NOLAG_LEAGUE_PROFILE_SHA256") else{return false};' 'let Some(pin)=option_env!("NOLAG_LEAGUE_PROFILE_SHA256") else{eprintln!("SCM missing compile pin");return false};'
Substitute "$src\league_profile.rs" 'validated(&bytes,pin,time.as_secs()).is_some_and(|p|' 'if format!("{:x}",Sha256::digest(&bytes))!=pin {eprintln!("SCM byte pin mismatch len={} bom={}",bytes.len(),bytes.starts_with(&[239,187,191]));} else if let Err(err)=serde_json::from_slice::<Profile>(&bytes){eprintln!("SCM schema line={} col={}",err.line(),err.column());} else if validated(&bytes,pin,time.as_secs()).is_none(){eprintln!("SCM scope or freshness rejected");} else {eprintln!("SCM profile matched; checking lifetime and tools");} validated(&bytes,pin,time.as_secs()).is_some_and(|p|'
# Windows PowerShell initializes Process.StandardInput with Console.InputEncoding.
# AutoFlush writes its preamble during Start, before the first binary copy.
# Set it only in this disposable launcher, and restore it even on failure.
function Build-Service {
 & cargo build --offline --locked -q -p nolag-service --bin nolag-service
 if($LASTEXITCODE){throw 'disposable compile failed'}
}
function Hash-Bytes($file){
 $sha=[Security.Cryptography.SHA256]::Create()
 try{return [int[]]$sha.ComputeHash([IO.File]::ReadAllBytes($file))}finally{$sha.Dispose()}
}
function Call-Trial($action){
 $pipe=[IO.Pipes.NamedPipeClientStream]::new('.','NoLag.Control.v1',[IO.Pipes.PipeDirection]::InOut,[IO.Pipes.PipeOptions]::Asynchronous)
 try{
  $pipe.Connect(2000)
  $data=$utf.GetBytes((@{protocolVersion=1;requestId='scm-test';command=@{type=$action}}|ConvertTo-Json -Compress)+"`n")
  $pipe.Write($data,0,$data.Length)
  $read=[IO.StreamReader]::new($pipe).ReadLineAsync()
  if(!$read.Wait(5000)){throw 'IPC timeout'}
  $reply=$read.Result|ConvertFrom-Json
  if(!$reply.ok){throw "Rejected $action"}
  return $reply.status.wireguardTrial
 }finally{$pipe.Dispose()}
}
function Route-Present {return [bool](Get-NetRoute -DestinationPrefix "$ip/32" -ErrorAction SilentlyContinue|Where-Object InterfaceAlias -eq NoLagPrivateTrial)}
function Check-Recovery {
 if((Get-Service $tunnel).Status -ne 'Stopped' -or (Route-Present) -or (Test-Path "$private\guard.pending") -or
    (Baseline) -cne [IO.File]::ReadAllText("$lab\before")){throw 'SCM recovery incomplete'}
}
function Install-Step($mode){
 $previous=[Console]::InputEncoding
 try{
  [Console]::InputEncoding=[Text.UTF8Encoding]::new($false)
  if([Console]::InputEncoding.GetPreamble().Length){throw 'SCM input encoding has a preamble'}
  & "$stage\Install-NoLagPrivateTrial.ps1" -Mode $mode -ExpectedPackage $pin -LeaguePractice
 }finally{[Console]::InputEncoding=$previous}
}
Push-Location $stage
try {
 Build-Service
 Copy-Item $exe "$stage\nolag-desktop.exe"
 foreach($case in 'service','worker','peer','expiry'){
  Write-Host "SCM fixture $case"
  $udp=[Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Any,53420))
  $other=[Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Any,0))
  $info=[Diagnostics.ProcessStartInfo]::new("$lab\peer.exe",'installed')
  $info.UseShellExecute=$false
  $info.RedirectStandardInput=$true
  $info.RedirectStandardOutput=$true
  # The peer also reads an exact Base64 line over redirected stdin.
  $previous=[Console]::InputEncoding
  try{
   [Console]::InputEncoding=[Text.UTF8Encoding]::new($false)
   $peer=[Diagnostics.Process]::Start($info)
  }finally{[Console]::InputEncoding=$previous}
  $installed=$false
  try {
   $key=[Convert]::FromBase64String($peer.StandardOutput.ReadLine())
   $now=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
   $profile=@{game='league-of-legends';region='stockholm';relay='127.0.0.1:4434';server_key=[int[]]$key
    executable=[int[]]@(Hash-Bytes "$wg\wireguard.exe");tool=[int[]]@(Hash-Bytes "$wg\wg.exe");pid=[int]$PID;target='10.253.241.2:53421'
    client_port=53420;observed_at=$now;expires_at=$now+850
    manual=@{path=$exe;digest=[int[]]@(Hash-Bytes $exe);accept_shared_ip_block=$true}}
   [IO.File]::WriteAllText("$stage\approved.json",($profile|ConvertTo-Json -Depth 5 -Compress),$utf)
   $json=[IO.File]::ReadAllText("$stage\approved.json")|ConvertFrom-Json
   foreach($arr in @($json.executable,$json.tool,$json.server_key,$json.manual.digest)){
    if($arr.Count -ne 32 -or @($arr|Where-Object {$_ -isnot [long] -and $_ -isnot [int]}).Count){throw 'SCM invalid byte array'}
   }
   $env:NOLAG_LEAGUE_PROFILE_SHA256=(Get-FileHash "$stage\approved.json").Hash.ToLowerInvariant()
   Build-Service
   Copy-Item "$stage\target\debug\nolag-service.exe" $stage -Force
   $digests=foreach($leaf in 'nolag-service.exe','nolag-desktop.exe','approved.json'){(Get-FileHash "$stage\$leaf").Hash}
   $pin=[BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($utf.GetBytes(($digests -join '')))).Replace('-','')
   Install-Step Install
   $installed=$true
   $limit=[DateTime]::UtcNow.AddSeconds(30)
   while(!(Test-Path "$private\client.pub") -and [DateTime]::UtcNow -lt $limit){Start-Sleep -Milliseconds 250}
   $peer.StandardInput.WriteLine([IO.File]::ReadAllText("$private\client.pub").Trim())
   if($peer.StandardOutput.ReadLine() -ne 'PAIRED'){throw 'peer unavailable'}
   if((Call-Trial get_status) -ne 'idle'){throw 'not ready'}
   $null=Call-Trial start_league_trial
   $limit=[DateTime]::UtcNow.AddSeconds(40)
   while(!(Route-Present) -and [DateTime]::UtcNow -lt $limit){Start-Sleep -Milliseconds 300}
   if(!(Route-Present) -or !(Test-Path "$private\guard.pending")){throw 'missing guarded route'}
   $record=Get-CimInstance Win32_Service -Filter "Name='$service'"
   $old=$record.ProcessId
   $dst=[Net.IPEndPoint]::new([Net.IPAddress]::Parse($ip),53421)
   # IP_UNICAST_IF pins both senders even if cleanup races Send.
   $idx=[int](Get-NetAdapter -Name NoLagPrivateTrial).ifIndex
   if($idx -le 0){throw 'no dedicated interface'}
   foreach($sender in $udp,$other){
    $sender.Client.SetSocketOption([Net.Sockets.SocketOptionLevel]::IP,[Net.Sockets.SocketOptionName]31,[Net.IPAddress]::HostToNetworkOrder($idx))
   }
   $udp.Client.ReceiveTimeout=550
   $verified=$false
   for($i=0;$i -lt 40;$i++){
    if(!(Route-Present)){break}
    if(!(Test-Path "$private\guard.pending")){throw 'premature release'}
    if(!$verified){
     try{$null=$other.Send([byte[]]@(99),1,$dst)}catch [Net.Sockets.SocketException]{if($_.Exception.ErrorCode -ne 10013){throw}}
    }
    try{$null=$udp.Send([byte[]]@(71),1,$dst)}catch{if($verified -and !(Route-Present)){break};throw}
    $from=[Net.IPEndPoint]::new([Net.IPAddress]::Any,0)
    try{$data=$udp.Receive([ref]$from)}catch [Net.Sockets.SocketException]{if($_.Exception.ErrorCode -eq 10060){continue};throw}
    if($data.Length -ne 1 -or $data[0] -ne 71 -or !$from.Equals($dst)){throw 'wrong reply'}
    $state=Call-Trial get_status
    if($state -eq 'verified'){
     $verified=$true
     if($case -ne 'expiry'){break}
    }
    Start-Sleep -Milliseconds 400
   }
   if(!$verified -or $peer.HasExited){throw 'missing verified exchange or unrelated traffic'}
   if($case -eq 'service'){
    $proc=Get-Process -Id $old
    if($proc.Path -ine "$root\nolag-service.exe"){throw 'unexpected SCM identity'}
    $proc.Kill()
   }elseif($case -eq 'worker'){
    $w=Get-CimInstance Win32_Service -Filter "Name='$tunnel'"
    $proc=Get-Process -Id $w.ProcessId
    if($proc.Path -ine "$wg\wireguard.exe" -or $w.PathName -notlike '*NoLagPrivateTrial.conf.dpapi*'){throw 'unexpected worker'}
    $proc.Kill()
   }elseif($case -eq 'peer'){$peer.Kill()}
   $until=[DateTime]::UtcNow.AddSeconds(55)
   while((Test-Path "$private\guard.pending") -and [DateTime]::UtcNow -lt $until){Start-Sleep -Milliseconds 250}
   Check-Recovery
   if($case -eq 'service' -and (Get-CimInstance Win32_Service -Filter "Name='$service'").ProcessId -eq $old){throw 'no SCM restart'}
   $state=Call-Trial get_status
   $expected=@{service='cancelled';worker='failed';peer='failed';expiry='completed'}
   if($state -ne $expected[$case]){throw "unexpected terminal state $state"}
   Write-Host "SCM PASS $case $state"
  }finally{
   $udp.Dispose();$other.Dispose()
   if(!$peer.HasExited){$peer.Kill()}
   $peer.Dispose()
   if($installed){Install-Step Remove}
   if((Test-Path $root) -or (Get-Service $service,$tunnel -ErrorAction SilentlyContinue)){throw 'uninstall incomplete'}
  }
 }
}finally{Pop-Location}
