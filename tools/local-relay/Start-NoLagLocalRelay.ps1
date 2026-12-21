#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$RepositoryRoot = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
)

$ErrorActionPreference = 'Stop'
$RepositoryRoot = (Resolve-Path $RepositoryRoot).Path
$DataDirectory = Join-Path $env:LOCALAPPDATA 'NoLag\LocalRelay'
$RelayExe = Join-Path $RepositoryRoot 'target\release\nolag-relay.exe'
$PolicyPath = Join-Path $DataDirectory 'relay-policy.json'
$TokenPath = Join-Path $DataDirectory 'admin-token.hex'
$PublicKeyPath = Join-Path $DataDirectory 'coordinator-public.hex'
$PidPath = Join-Path $DataDirectory 'relay.pid'
$StdoutPath = Join-Path $DataDirectory 'relay.stdout.log'
$StderrPath = Join-Path $DataDirectory 'relay.stderr.log'

foreach ($required in @($RelayExe, $PolicyPath, $TokenPath, $PublicKeyPath)) {
    if (-not (Test-Path $required)) {
        throw "Missing $required. Run Initialize-NoLagLocalRelay.ps1 first."
    }
}

$policy = Get-Content -Raw -Path $PolicyPath | ConvertFrom-Json
if (@($policy.allowedDestinations).Count -lt 1 -or @($policy.allowedUdpPorts).Count -lt 1) {
    throw 'The local relay policy is empty. Run Export-NoLagLocalGamePolicy.ps1 after the game has opened UDP connections.'
}

$adminToken = (Get-Content -Raw -Path $TokenPath).Trim()
$publicKey = (Get-Content -Raw -Path $PublicKeyPath).Trim()
if ($adminToken -notmatch '^[0-9a-fA-F]{64}$' -or $publicKey -notmatch '^[0-9a-fA-F]{64}$') {
    throw 'The local admin token or coordinator public key is invalid. Re-run initialization only after backing up existing key files.'
}

try {
    Invoke-RestMethod -Uri 'http://127.0.0.1:8088/healthz' -TimeoutSec 2 | Out-Null
    Write-Host 'A relay is already responding on 127.0.0.1:8088.'
    return
}
catch {
    # No listener is currently healthy; continue with local startup.
}

if (Test-Path $PidPath) {
    $oldPid = 0
    if ([int]::TryParse((Get-Content -Raw $PidPath).Trim(), [ref]$oldPid)) {
        $oldProcess = Get-Process -Id $oldPid -ErrorAction SilentlyContinue
        if ($oldProcess) {
            try {
                if ([System.IO.Path]::GetFullPath($oldProcess.Path) -eq [System.IO.Path]::GetFullPath($RelayExe)) {
                    throw "The previous NoLag relay process (PID $oldPid) is still running but not healthy. Inspect $StderrPath before restarting."
                }
            }
            catch {
                if ($_.Exception.Message -like 'The previous NoLag relay process*') { throw }
            }
        }
    }
    Remove-Item $PidPath -Force -ErrorAction SilentlyContinue
}

$env:NOLAG_RELAY_ADMIN_BIND = '127.0.0.1:8090'
$env:NOLAG_RELAY_ADMIN_TOKEN = $adminToken
$env:NOLAG_COORDINATOR_PUBLIC_KEY = $publicKey
$env:RUST_LOG = 'info'

$arguments = '--bind 127.0.0.1:4434 --health-bind 127.0.0.1:8088 --policy "' + $PolicyPath + '"'
$process = Start-Process -FilePath $RelayExe -ArgumentList $arguments -WorkingDirectory $DataDirectory -RedirectStandardOutput $StdoutPath -RedirectStandardError $StderrPath -WindowStyle Hidden -PassThru

$healthy = $false
for ($attempt = 0; $attempt -lt 20; $attempt++) {
    Start-Sleep -Milliseconds 500
    if ($process.HasExited) {
        break
    }
    try {
        Invoke-RestMethod -Uri 'http://127.0.0.1:8088/healthz' -TimeoutSec 1 | Out-Null
        $healthy = $true
        break
    }
    catch {
        # Give the local listener another half second to start.
    }
}

if (-not $healthy) {
    if (-not $process.HasExited) {
        Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
    }
    $logTail = if (Test-Path $StderrPath) { (Get-Content $StderrPath -Tail 30) -join [Environment]::NewLine } else { '(no stderr log)' }
    throw ("Local relay did not become healthy. See {0}{1}{2}" -f $StderrPath, [Environment]::NewLine, $logTail)
}

Set-Content -Path $PidPath -Value $process.Id -NoNewline
Write-Host 'Local NoLag relay is healthy.'
Write-Host 'UDP tunnel: 127.0.0.1:4434'
Write-Host 'Health/admin are loopback-only: 127.0.0.1:8088 / 127.0.0.1:8090'
Write-Host "Logs: $StdoutPath and $StderrPath"
