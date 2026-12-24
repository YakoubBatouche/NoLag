#requires -Version 5.1
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'The NoLag WiX MSI smoke test must run on a Windows x64 runner.' }

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$target = 'x86_64-pc-windows-msvc'
$tauriRoot = Join-Path $repoRoot 'apps\desktop\src-tauri'
$resourceRoot = Join-Path $tauriRoot 'windows\package-resources'
$bundleDirectory = Join-Path $tauriRoot "target\$target\release\bundle\msi"
$resourcesCreated = $false

$config = Get-Content -LiteralPath (Join-Path $tauriRoot 'tauri.conf.json') -Raw | ConvertFrom-Json -ErrorAction Stop
if (@($config.bundle.targets) -notcontains 'msi' -or @($config.bundle.targets) -contains 'nsis') {
    throw 'The smoke test requires the native WiX MSI target and must not compile NSIS.'
}
if (Test-Path -LiteralPath $resourceRoot) {
    throw "Refusing to overwrite existing package resources: $resourceRoot."
}

try {
    & rustup target add $target
    if ($LASTEXITCODE -ne 0) { throw "Could not install Rust target $target." }

    Push-Location $repoRoot
    try {
        & cargo build --release -p nolag-service --target $target
        if ($LASTEXITCODE -ne 0) { throw 'The NoLag Windows service release binary did not compile.' }

        # This is a compile-only test. The dummy driver files are invalid on
        # purpose and this MSI is never executed, installed or uploaded.
        & cargo build --release -p nolag-desktop --manifest-path apps/desktop/src-tauri/Cargo.toml --features tauri/custom-protocol
        if ($LASTEXITCODE -ne 0) { throw 'The NoLag Windows desktop did not compile.' }
    }
    finally { Pop-Location }

    $serviceExe = Join-Path $repoRoot "target\$target\release\nolag-service.exe"
    if (-not (Test-Path -LiteralPath $serviceExe -PathType Leaf)) {
        throw "Windows service release binary was not created: $serviceExe"
    }

    New-Item -ItemType Directory -Path (Join-Path $resourceRoot 'drivers') -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $resourceRoot 'third_party') -Force | Out-Null
    $resourcesCreated = $true

    Copy-Item -LiteralPath $serviceExe -Destination (Join-Path $resourceRoot 'nolag-service.exe')
    [System.IO.File]::WriteAllBytes((Join-Path $resourceRoot 'drivers\WinDivert.dll'), [byte[]](0x4E, 0x4F, 0x4C, 0x41, 0x47))
    [System.IO.File]::WriteAllBytes((Join-Path $resourceRoot 'drivers\WinDivert64.sys'), [byte[]](0x54, 0x45, 0x53, 0x54))
    [System.IO.File]::WriteAllText(
        (Join-Path $resourceRoot 'third_party\WinDivert-LICENSE.txt'),
        'TEST-ONLY PLACEHOLDER. NOT THE WINDIVERT LICENSE.'
    )
    $manifest = [ordered]@{
        product = 'WinDivert'
        version = '2.2.2-A'
        architecture = 'x64'
        dllSha256 = 'c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2'
        driverSha256 = '8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2'
        signatureStatus = 'TEST-ONLY PLACEHOLDER'
        driverSignerThumbprint = 'TEST-ONLY PLACEHOLDER'
    }
    [System.IO.File]::WriteAllText(
        (Join-Path $resourceRoot 'windivert-manifest.json'),
        ($manifest | ConvertTo-Json -Depth 4),
        (New-Object System.Text.UTF8Encoding($false))
    )

    $desktopRoot = Join-Path $repoRoot 'apps\desktop'
    Push-Location $desktopRoot
    try {
        $cliOutput = & pnpm exec tauri --version 2>&1
        $cliExitCode = $LASTEXITCODE
        $cliVersion = ($cliOutput -join ' ').Trim()
        if ($cliExitCode -ne 0 -or $cliVersion -notmatch '(?<!\d)2\.13\.1(?!\d)') {
            throw "The pinned @tauri-apps/cli 2.13.1 executable is unavailable or mismatched: $cliVersion"
        }
        Write-Host "Building compile-only WiX MSI with prebuilt CLI $cliVersion."
        & pnpm exec tauri build --target $target --bundles msi
        if ($LASTEXITCODE -ne 0) { throw 'Tauri WiX MSI bundling failed.' }
    }
    finally { Pop-Location }

    $installers = @(Get-ChildItem -LiteralPath $bundleDirectory -Filter '*.msi' -File -ErrorAction SilentlyContinue)
    if ($installers.Count -ne 1 -or $installers[0].Length -le 0) {
        throw "Expected one non-empty test MSI in $bundleDirectory; found $($installers.Count)."
    }
    Write-Host "WiX MSI compile succeeded: $($installers[0].Name) ($($installers[0].Length) bytes)."
    Write-Host 'This compile-only MSI contains invalid test driver placeholders and must never be executed or distributed.'
}
finally {
    if ($resourcesCreated -and (Test-Path -LiteralPath $resourceRoot)) {
        Remove-Item -LiteralPath $resourceRoot -Recurse -Force
    }
}
