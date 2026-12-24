#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Container })]
    [string]$WinDivertStagingDirectory,
    [string]$OutputDirectory = '',
    [switch]$SkipDependencyInstall
)
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Run this script on Windows x64 with the MSVC toolchain.' }

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$staging = (Resolve-Path -LiteralPath $WinDivertStagingDirectory).Path
$drivers = Join-Path $staging 'drivers'
$thirdParty = Join-Path $staging 'third_party'
$manifestPath = Join-Path $staging 'windivert-manifest.json'
$required = @(
    (Join-Path $drivers 'WinDivert.dll'),
    (Join-Path $drivers 'WinDivert64.sys'),
    (Join-Path $thirdParty 'WinDivert-LICENSE.txt'),
    (Join-Path $thirdParty 'WinDivert-2.2.2-Source.zip'),
    $manifestPath
)
foreach ($path in $required) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Verified WinDivert staging file is missing: $path. Run Prepare-WinDivert.ps1 first."
    }
}

$expectedDllSha256 = 'c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2'
$expectedSysSha256 = '8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2'
$expectedSignerThumbprint = '043589F75FCE2795E7F2CC3E526D46784D5DDAB3'
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json -ErrorAction Stop
$dllHash = (Get-FileHash -LiteralPath (Join-Path $drivers 'WinDivert.dll') -Algorithm SHA256).Hash.ToLowerInvariant()
$sysHash = (Get-FileHash -LiteralPath (Join-Path $drivers 'WinDivert64.sys') -Algorithm SHA256).Hash.ToLowerInvariant()
if ($manifest.product -ne 'WinDivert' -or $manifest.version -ne '2.2.2-A' -or $manifest.architecture -ne 'x64' -or
    $manifest.dllSha256 -ne $expectedDllSha256 -or $manifest.driverSha256 -ne $expectedSysSha256 -or
    $dllHash -ne $expectedDllSha256 -or $sysHash -ne $expectedSysSha256) {
    throw 'Staged WinDivert manifest/files do not match the pinned 2.2.2-A x64 release.'
}
$driverSignature = Get-AuthenticodeSignature -FilePath (Join-Path $drivers 'WinDivert64.sys')
if ($driverSignature.Status -ne [System.Management.Automation.SignatureStatus]::Valid -or
    $null -eq $driverSignature.SignerCertificate -or
    $driverSignature.SignerCertificate.Thumbprint -ne $expectedSignerThumbprint) {
    throw 'The staged WinDivert kernel driver did not pass pinned Authenticode verification.'
}

$tauriRoot = Join-Path $repoRoot 'apps\desktop\src-tauri'
$hookDir = Join-Path $tauriRoot 'windows'
$resources = Join-Path $hookDir 'package-resources'
if (Test-Path -LiteralPath $resources) { Remove-Item -LiteralPath $resources -Recurse -Force }
New-Item -ItemType Directory -Path (Join-Path $resources 'drivers') -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $resources 'third_party') -Force | Out-Null

$target = 'x86_64-pc-windows-msvc'
& rustup target add $target
if ($LASTEXITCODE -ne 0) { throw 'rustup could not install the Windows MSVC target.' }
Push-Location $repoRoot
try {
    & cargo build --release -p nolag-service --target $target
    if ($LASTEXITCODE -ne 0) { throw 'The NoLag Windows service did not compile.' }
}
finally { Pop-Location }

$pnpm = Get-Command pnpm -ErrorAction SilentlyContinue
if ($null -eq $pnpm) { throw 'pnpm 9+ is required. Install/enable pnpm before running the package builder.' }
if ($SkipDependencyInstall) {
    $rootPnpmStore = Join-Path $repoRoot 'node_modules\.pnpm'
    $desktopModules = Join-Path $repoRoot 'apps\desktop\node_modules'
    if (-not (Test-Path -LiteralPath $rootPnpmStore -PathType Container) -or
        -not (Test-Path -LiteralPath $desktopModules -PathType Container)) {
        throw 'SkipDependencyInstall was requested, but the pnpm workspace dependencies are not present.'
    }
    Write-Host 'Using the pnpm workspace dependencies installed by the calling workflow.'
} else {
    Push-Location $repoRoot
    try {
        & pnpm install --no-frozen-lockfile
        if ($LASTEXITCODE -ne 0) { throw 'pnpm dependency installation failed.' }
    }
    finally { Pop-Location }
}

$serviceExe = Join-Path $repoRoot "target\$target\release\nolag-service.exe"
if (-not (Test-Path -LiteralPath $serviceExe -PathType Leaf)) { throw "Windows service binary not found: $serviceExe" }
Copy-Item -LiteralPath $serviceExe -Destination (Join-Path $resources 'nolag-service.exe')
Copy-Item -LiteralPath (Join-Path $drivers 'WinDivert.dll') -Destination (Join-Path $resources 'drivers\WinDivert.dll')
Copy-Item -LiteralPath (Join-Path $drivers 'WinDivert64.sys') -Destination (Join-Path $resources 'drivers\WinDivert64.sys')
Copy-Item -LiteralPath (Join-Path $thirdParty 'WinDivert-LICENSE.txt') -Destination (Join-Path $resources 'third_party\WinDivert-LICENSE.txt')
Copy-Item -LiteralPath (Join-Path $thirdParty 'WinDivert-2.2.2-Source.zip') -Destination (Join-Path $resources 'third_party\WinDivert-2.2.2-Source.zip')
Copy-Item -LiteralPath $manifestPath -Destination (Join-Path $resources 'windivert-manifest.json')

$tauriCliOutput = & cargo tauri --version 2>&1
$tauriCliExitCode = $LASTEXITCODE
$tauriCliVersion = ($tauriCliOutput -join ' ').Trim()
if ($tauriCliExitCode -ne 0 -or $tauriCliVersion -notmatch '(?<!\d)2\.13\.1(?!\d)') {
    Write-Host 'Installing the pinned Tauri CLI 2.13.1...'
    & cargo install tauri-cli --version 2.13.1 --locked --force
    if ($LASTEXITCODE -ne 0) { throw 'Could not install Tauri CLI 2.13.1.' }

    $tauriCliOutput = & cargo tauri --version 2>&1
    $tauriCliExitCode = $LASTEXITCODE
    $tauriCliVersion = ($tauriCliOutput -join ' ').Trim()
    if ($tauriCliExitCode -ne 0 -or $tauriCliVersion -notmatch '(?<!\d)2\.13\.1(?!\d)') {
        throw "The installed Tauri CLI is not the pinned 2.13.1 release: $tauriCliVersion"
    }
}
Write-Host "Using pinned Tauri CLI: $tauriCliVersion"
if ([string]::IsNullOrWhiteSpace($OutputDirectory)) { $OutputDirectory = Join-Path $repoRoot 'dist\windows' }
if (-not [System.IO.Path]::IsPathRooted($OutputDirectory)) { $OutputDirectory = Join-Path $repoRoot $OutputDirectory }
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null

Push-Location $tauriRoot
try {
    & cargo tauri build --target $target --bundles nsis
    if ($LASTEXITCODE -ne 0) { throw 'Tauri NSIS packaging failed.' }
}
finally { Pop-Location }

$bundleDirectory = Join-Path $tauriRoot "target\$target\release\bundle\nsis"
$installers = @(Get-ChildItem -LiteralPath $bundleDirectory -Filter '*.exe' -File -ErrorAction SilentlyContinue)
if ($installers.Count -ne 1) { throw "Expected one NSIS installer in $bundleDirectory; found $($installers.Count)." }
$destination = Join-Path $OutputDirectory $installers[0].Name
Copy-Item -LiteralPath $installers[0].FullName -Destination $destination -Force
$installerSignature = Get-AuthenticodeSignature -FilePath $destination
Write-Host "NoLag Windows installer created: $destination"
if ($installerSignature.Status -eq [System.Management.Automation.SignatureStatus]::Valid) {
    Write-Host "Installer signer: $($installerSignature.SignerCertificate.Subject)"
} else {
    Write-Warning "Installer is not code-signed ($($installerSignature.Status)). This is an internal test build only."
}
Write-Warning 'A relay, signed session, verified game allowlist, and physical Windows/anti-cheat acceptance are still required.'
