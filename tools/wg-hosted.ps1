# Disposable GitHub-hosted PR runner only. No desktop installer entry point.
param([ValidateSet('prepare','supervise','verify','recover','finish')][string]$Mode)
$ErrorActionPreference='Stop'
if($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_ACTIONS -ne 'true' -or
   $env:GITHUB_REPOSITORY -cne 'YakoubBatouche/NoLag' -or $env:GITHUB_JOB -ne 'windows-service' -or
   $env:GITHUB_HEAD_REF -ne 'feature/route-measurements' -or $env:GITHUB_EVENT_NAME -ne 'pull_request'){throw 'CI only'}
$env:PSModulePath=Join-Path $PSHOME 'Modules'
$base=Join-Path $env:RUNNER_TEMP 'NoLagIsolatedLab'
$exe="$env:ProgramFiles\WireGuard\wireguard.exe"
$msi="$base\wireguard.msi"
$conf="$base\NoLagCiPeer.conf"
$svc='WireGuardTunnel$NoLagCiPeer'
$target='10.253.241.2/32'
function Assert-Digest($path){
 $sha=[Security.Cryptography.SHA256]::Create()
 try{
  $stream=[IO.File]::OpenRead($path)
  try{$digest=[BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','')}finally{$stream.Dispose()}
 }finally{$sha.Dispose()}
 if($digest -cne '7BFED60AD61B785C914B38B61555A975488E1D3EC472DBFB2FCDF498FCA75242'){throw 'MSI digest'}
}
function Assert-Publisher($path){
 $sig=Get-AuthenticodeSignature -LiteralPath $path
 if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.GetNameInfo('SimpleName',$false) -ne 'WireGuard LLC'){throw 'WireGuard publisher'}
}
function Baseline {
 $v=@(
  Get-NetRoute | Where-Object DestinationPrefix -in '::/0','0.0.0.0/0' | ForEach-Object {"$($_.DestinationPrefix) $($_.InterfaceIndex) $($_.NextHop) $($_.RouteMetric) $($_.InterfaceMetric)"}
  Get-DnsClientServerAddress | Where-Object InterfaceAlias -ne 'NoLagCiPeer' | ForEach-Object {"$($_.InterfaceIndex) $($_.AddressFamily) $($_.ServerAddresses -join ',')"}
 )
 if(!$v.Count){throw 'No baseline'}
 ($v|Sort-Object) -join '|'
}
function Clear-Lab {
 !(Get-Service -Name $svc -ErrorAction SilentlyContinue) -and
 !(Get-NetAdapter -IncludeHidden|Where-Object Name -eq 'NoLagCiPeer') -and
 !(Get-NetRoute |Where-Object {$_.DestinationPrefix -eq $target -or $_.InterfaceAlias -eq 'NoLagCiPeer'})
}
function Check-Current {
 $a=Get-NetAdapter -Name NoLagCiPeer -ErrorAction Stop
 $r=@(Get-NetRoute -InterfaceIndex $a.ifIndex -AddressFamily IPv4)
 if($a.Status -ne 'Up' -or $r.DestinationPrefix -notcontains $target -or
    ($r|Where-Object DestinationPrefix -notin $target,'10.253.241.3/32','224.0.0.0/4','255.255.255.255/32')){throw 'unexpected route set'}
 $best=@(Find-NetRoute -RemoteIPAddress 10.253.241.2|Where-Object DestinationPrefix)
 if($best.Count -ne 1 -or $best[0].DestinationPrefix -ne $target -or $best[0].InterfaceIndex -ne $a.ifIndex){throw 'wrong selected path'}
 if((Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex).ServerAddresses | Where-Object {$_ -and $_ -notin 'fec0:0:0:ffff::1','fec0:0:0:ffff::2','fec0:0:0:ffff::3'}){throw 'unexpected tunnel DNS'}
 if((Baseline) -cne [IO.File]::ReadAllText("$base\before")){throw 'baseline change'}
}
if($Mode -eq 'prepare'){
 if((Test-Path $base) -or (Test-Path $exe) -or !(Clear-Lab)){throw 'collision'}
 foreach($ip in '10.253.241.2','10.253.241.3'){
  $r=@(Find-NetRoute -RemoteIPAddress $ip|Where-Object DestinationPrefix)
  if($r.Count -ne 1 -or $r[0].DestinationPrefix -ne '0.0.0.0/0'){throw 'private destination collision'}
 }
 New-Item -ItemType Directory -Path $base|Out-Null
 $me=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
 & icacls.exe $base /inheritance:r /grant:r ("*"+$me+':(OI)(CI)F') '*S-1-5-18:(OI)(CI)F' | Out-Null
 if($LASTEXITCODE){throw 'private lab directory'}
 [IO.File]::WriteAllText("$base\before",(Baseline))
 $env:GOWORK='off'
 $env:GOSUMDB='sum.golang.org'
 $env:GOPROXY='https://proxy.golang.org'
 Push-Location "$PSScriptRoot\wgpeer"
 try{go build -mod=mod -o "$base\peer.exe" .;if($LASTEXITCODE){throw 'peer build'}}finally{Pop-Location}
 Invoke-WebRequest -UseBasicParsing 'https://download.wireguard.com/windows-client/wireguard-amd64-1.1.1.msi' -OutFile $msi
 Assert-Digest $msi
 Assert-Publisher $msi
 $proc=Start-Process msiexec.exe -ArgumentList @('/i',('"'+$msi+'"'),'/qn','/norestart','DO_NOT_LAUNCH=1') -PassThru -Wait -WindowStyle Hidden
 if($proc.ExitCode){throw 'MSI unavailable'}
 Assert-Publisher $exe
 exit 0
}
if($Mode -eq 'supervise'){
 if(!(Clear-Lab)){throw 'pre-existing state'}
 Assert-Publisher $exe
 & $exe /installtunnelservice $conf
 if($LASTEXITCODE){throw 'tunnel startup failed'}
 for($i=0;$i -lt 20;$i++){
  if(Get-NetRoute -DestinationPrefix $target -ErrorAction SilentlyContinue){break}
  Start-Sleep -Milliseconds 500
 }
 Check-Current
 [Console]::WriteLine('ACTIVE')
 Start-Sleep -Seconds 75
 exit 0
}
if($Mode -eq 'verify'){Check-Current;exit 0}
if($Mode -eq 'recover'){
 if(Get-Service -Name $svc -ErrorAction SilentlyContinue){
  $s=Get-CimInstance Win32_Service -Filter "Name='$svc'"
  if(!$s.PathName.Contains($conf) -or !$s.PathName.Contains($exe)){throw 'foreign service'}
  Assert-Publisher $exe
  & $exe /uninstalltunnelservice NoLagCiPeer
  if($LASTEXITCODE){throw 'removal failed'}
 }
 for($i=0;$i -lt 15 -and !(Clear-Lab);$i++){Start-Sleep -Milliseconds 400}
 if(!(Clear-Lab) -or (Baseline) -cne [IO.File]::ReadAllText("$base\before")){throw 'network recovery incomplete'}
 if(Test-Path -LiteralPath $conf){Remove-Item -LiteralPath $conf -Force}
 exit 0
}
if($Mode -eq 'finish'){
 if(!(Clear-Lab)){throw 'residual tunnel'}
 try{& "$PSScriptRoot\wg-installed.ps1"}finally{
 Assert-Publisher $msi
 $p=Start-Process msiexec.exe -ArgumentList @('/x',('"'+$msi+'"'),'/qn','/norestart') -PassThru -Wait -WindowStyle Hidden
 if($p.ExitCode -or (Baseline) -cne [IO.File]::ReadAllText("$base\before")){throw 'cleanup incomplete'}
}
}
