# Offline, local fixture. No service manager, installer execution or tunnel.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$installer=Join-Path $PSScriptRoot 'Install-NoLagPrivateTrial.ps1'
$source=Get-Content -LiteralPath $installer -Raw
[void][scriptblock]::Create($source)
if($env:NOLAG_PRIVATE_MANIFEST_SHA256){throw 'Use a clean test environment.'}
$wg='C:\Program Files\WireGuard\wireguard.exe'
$tool='C:\Program Files\WireGuard\wg.exe'
function HashBytes($p) {
    $sha=[Security.Cryptography.SHA256]::Create()
    try{[int[]]$sha.ComputeHash([IO.File]::ReadAllBytes($p))}finally{$sha.Dispose()}
}
function Verify([byte[]]$data,[bool]$expect){
    $start=[Diagnostics.ProcessStartInfo]::new((Resolve-Path 'target\debug\nolag-service.exe').Path,'--check-private-manifest')
    $start.UseShellExecute=$false
    $start.CreateNoWindow=$true
    $start.RedirectStandardInput=$true
    $start.RedirectStandardError=$true
    $p=[Diagnostics.Process]::Start($start)
    try{
        $p.StandardInput.BaseStream.Write($data,0,$data.Length)
        $p.StandardInput.Close()
        if(!$p.WaitForExit(10000)){$p.Kill();throw 'Preflight timeout.'}
        if(($p.ExitCode -eq 0) -ne $expect){throw 'Unexpected preflight verdict.'}
    }finally{$p.Dispose()}
}
function Build-Service {
    & cargo build --offline --locked -p nolag-service --bin nolag-service
    if($LASTEXITCODE){throw 'Build failed.'}
}
$fixture=[ordered]@{relay_id='fixture';endpoint='11.12.13.14:4434';peer_public_key=@(1..32);destination='10.0.0.2';local='10.0.0.3';port=55555;expires_at=([DateTimeOffset]::UtcNow.ToUnixTimeSeconds()+900);executable=@(HashBytes $wg);tool=@(HashBytes $tool)}
$bytes=[Text.Encoding]::UTF8.GetBytes(($fixture | ConvertTo-Json -Compress))
$sha=[Security.Cryptography.SHA256]::Create()
try{$pin=[BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','')}finally{$sha.Dispose()}
try {
    $env:NOLAG_PRIVATE_MANIFEST_SHA256=$pin
    Build-Service
    Verify $bytes $true
    Verify ($bytes + 32) $false
    Verify ([byte[]]::new(4097)) $false
    Write-Output 'PASS exact manifest accepted, extra byte and oversized input rejected'
}finally{
    Remove-Item Env:NOLAG_PRIVATE_MANIFEST_SHA256
    Build-Service
}
$env:NOLAG_PRIVATE_MANIFEST_SHA256=$pin
try{Verify $bytes $false}finally{Remove-Item Env:NOLAG_PRIVATE_MANIFEST_SHA256}
Write-Output 'PASS runtime pin override rejected'
