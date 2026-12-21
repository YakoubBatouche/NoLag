#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('valorant', 'league-of-legends', 'counter-strike-2')]
    [string]$GameId,
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[a-z0-9]+(?:-[a-z0-9]+)*$')]
    [string]$RegionId,
    [ValidateRange(60, 86400)]
    [int]$LifetimeSeconds = 3600,
    [string]$RepositoryRoot = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
)

$ErrorActionPreference = 'Stop'
$RepositoryRoot = (Resolve-Path $RepositoryRoot).Path
$DataDirectory = Join-Path $env:LOCALAPPDATA 'NoLag\LocalRelay'
$ProvisionerExe = Join-Path $RepositoryRoot 'target\release\nolag-provisioner.exe'
$PrivateKeyPath = Join-Path $DataDirectory 'coordinator-private.hex'
$PublicKeyPath = Join-Path $DataDirectory 'coordinator-public.hex'
$TokenPath = Join-Path $DataDirectory 'admin-token.hex'
$ProvisionPath = Join-Path $DataDirectory 'session-provision.json'
$ImportScript = Join-Path $RepositoryRoot 'tools\provision\Import-NoLagProvision.ps1'

foreach ($required in @($ProvisionerExe, $PrivateKeyPath, $PublicKeyPath, $TokenPath, $ImportScript)) {
    if (-not (Test-Path $required)) {
        throw "Missing $required. Run Initialize-NoLagLocalRelay.ps1 first."
    }
}
if (Test-Path $ProvisionPath) {
    throw "A provision file already exists at $ProvisionPath. Import or securely remove it before issuing another session."
}
try {
    Invoke-RestMethod -Uri 'http://127.0.0.1:8088/healthz' -TimeoutSec 2 | Out-Null
}
catch {
    throw 'The local relay is not healthy. Export the game policy and run Start-NoLagLocalRelay.ps1 first.'
}

$env:NOLAG_RELAY_ADMIN_TOKEN = (Get-Content -Raw -Path $TokenPath).Trim()
& $ProvisionerExe issue-session --signing-key $PrivateKeyPath --admin-url 'http://127.0.0.1:8090' --relay-address '127.0.0.1:4434' --game-id $GameId --region-id $RegionId --lifetime-secs $LifetimeSeconds --output $ProvisionPath
if ($LASTEXITCODE -ne 0) {
    throw "Signed local session provisioning failed with exit code $LASTEXITCODE."
}

$publicKey = (Get-Content -Raw -Path $PublicKeyPath).Trim()
$importCommand = '& "' + $ImportScript + '" -ProvisionPath "' + $ProvisionPath + '" -CoordinatorPublicKey "' + $publicKey + '"'
$importCommand = 'try { ' + $importCommand + '; if ($?) { exit 0 } else { exit 1 } } catch { Write-Error $_; exit 1 }'
$encodedCommand = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($importCommand))
$elevated = Start-Process -FilePath 'powershell.exe' -Verb RunAs -Wait -PassThru -ArgumentList "-NoProfile -ExecutionPolicy Bypass -EncodedCommand $encodedCommand"

if ($elevated.ExitCode -ne 0) {
    throw "Provision import was not completed (exit code $($elevated.ExitCode)). The secret file remains at $ProvisionPath for retry."
}

Remove-Item $ProvisionPath -Force
Write-Host "Signed local session imported for $GameId / $RegionId."
Write-Host 'The session expires automatically. Re-run this command to issue a fresh one when needed.'
