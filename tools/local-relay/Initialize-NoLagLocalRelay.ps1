#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$RepositoryRoot = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
)

$ErrorActionPreference = 'Stop'
$RepositoryRoot = (Resolve-Path $RepositoryRoot).Path
$DataDirectory = Join-Path $env:LOCALAPPDATA 'NoLag\LocalRelay'
$RelayExe = Join-Path $RepositoryRoot 'target\release\nolag-relay.exe'
$ProvisionerExe = Join-Path $RepositoryRoot 'target\release\nolag-provisioner.exe'

if (-not (Test-Path $RelayExe) -or -not (Test-Path $ProvisionerExe)) {
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        throw 'Local relay binaries are missing. Download and extract the nolag-local-relay-tools-windows-x64 GitHub Actions artifact into target\release, or install Rust stable from https://rustup.rs/.'
    }

    Write-Host 'Building the local relay and signed-session provisioner...'
    Push-Location $RepositoryRoot
    try {
        & cargo build --release -p nolag-relay -p nolag-provisioner
        if ($LASTEXITCODE -ne 0) {
            throw "Cargo build failed with exit code $LASTEXITCODE."
        }
    }
    finally {
        Pop-Location
    }
}
else {
    Write-Host 'Using the prebuilt local relay and provisioner binaries.'
}

New-Item -ItemType Directory -Path $DataDirectory -Force | Out-Null
$privateKey = Join-Path $DataDirectory 'coordinator-private.hex'
$publicKey = Join-Path $DataDirectory 'coordinator-public.hex'
$adminTokenPath = Join-Path $DataDirectory 'admin-token.hex'
$policyPath = Join-Path $DataDirectory 'relay-policy.json'

$privateExists = Test-Path $privateKey
$publicExists = Test-Path $publicKey
if ($privateExists -xor $publicExists) {
    throw "Only one coordinator key file exists in $DataDirectory. Restore the matching key file; refusing to overwrite either key."
}
if (-not $privateExists) {
    Write-Host 'Generating a local Ed25519 coordinator keypair...'
    & $ProvisionerExe keygen --private-key $privateKey --public-key $publicKey
    if ($LASTEXITCODE -ne 0) {
        throw "Coordinator key generation failed with exit code $LASTEXITCODE."
    }
}

if (-not (Test-Path $adminTokenPath)) {
    $random = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($random)
    }
    finally {
        $rng.Dispose()
    }
    $token = ([System.BitConverter]::ToString($random).Replace('-', '')).ToLowerInvariant()
    [System.IO.File]::WriteAllText($adminTokenPath, $token, (New-Object System.Text.UTF8Encoding($false)))
}

if (-not (Test-Path $policyPath)) {
    $emptyPolicy = '{"allowedDestinations":[],"allowedUdpPorts":[]}' + [Environment]::NewLine
    [System.IO.File]::WriteAllText($policyPath, $emptyPolicy, (New-Object System.Text.UTF8Encoding($false)))
}

$currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$icacls = Join-Path $env:SystemRoot 'System32\icacls.exe'
$rules = @(
    ('*{0}:(OI)(CI)F' -f $currentSid),
    '*S-1-5-18:(OI)(CI)F',
    '*S-1-5-32-544:(OI)(CI)F'
)
& $icacls $DataDirectory '/inheritance:r' '/grant:r' $rules '/T' '/C' | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "Could not restrict ACLs on $DataDirectory."
}

Write-Host ''
Write-Host 'Local relay tools are ready.'
Write-Host "Private local config: $DataDirectory"
Write-Host 'Next: launch the selected game, let the NoLag Windows service observe its UDP flows, then run Export-NoLagLocalGamePolicy.ps1.'
Write-Host 'The relay is not started yet. Its policy must contain only observed game destinations.'
if (-not (Test-Path $RelayExe) -or -not (Test-Path $ProvisionerExe)) {
    throw 'The release binaries were not found after the successful build.'
}
