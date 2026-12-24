#requires -Version 5.1
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'This NSIS smoke test must run on a Windows x64 runner.' }

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$target = 'x86_64-pc-windows-msvc'
$tauriRoot = Join-Path $repoRoot 'apps\desktop\src-tauri'
$resourceRoot = Join-Path $tauriRoot 'windows\package-resources'
$upgradeScript = Join-Path $tauriRoot 'windows\Prepare-NoLagUpgrade.ps1'
$removeScript = Join-Path $tauriRoot 'windows\Remove-NoLagService.ps1'
$hookScript = Join-Path $tauriRoot 'windows\installer-hooks.nsh'

foreach ($scriptPath in @($upgradeScript, $removeScript)) {
    if (-not (Test-Path -LiteralPath $scriptPath -PathType Leaf)) {
        throw "A required NoLag installer recovery script is missing: $scriptPath"
    }
    $parseTokens = $null
    $parseErrors = $null
    [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$parseTokens, [ref]$parseErrors) | Out-Null
    if ($parseErrors.Count -gt 0) {
        throw ("PowerShell syntax validation failed for $scriptPath : " + (($parseErrors | ForEach-Object Message) -join '; '))
    }
}
$upgradeText = Get-Content -LiteralPath $upgradeScript -Raw
foreach ($requiredUpgradeText in @(
    "start=' 'disabled'",
    'Restart Windows once',
    'nolag-service.exe'
)) {
    if (-not $upgradeText.Contains($requiredUpgradeText)) {
        throw "The NoLag upgrade recovery script is missing required behavior: $requiredUpgradeText"
    }
}
$removeText = Get-Content -LiteralPath $removeScript -Raw
foreach ($requiredRemoveText in @(
    "start=' 'disabled'",
    '1072',
    'marked for deletion',
    'Stop-OwnedWinDivertDriver',
    'SYSTEM\CurrentControlSet\Services\WinDivert',
    'GetFullPath((Join-Path $installRoot ''drivers\WinDivert64.sys''))',
    '$scExe stop ''WinDivert''',
    '$scExe delete ''WinDivert''',
    'is not this install''s driver',
    'NoLag files have been left in place'
)){
    if (-not $removeText.Contains($requiredRemoveText)) {
        throw "The NoLag uninstaller recovery script is missing required behavior: $requiredRemoveText"
    }
}
$hookText = Get-Content -LiteralPath $hookScript -Raw
foreach ($requiredHookText in @(
    'NSIS_HOOK_PREINSTALL',
    'Prepare-NoLagUpgrade.ps1',
    'SetOutPath "$INSTDIR"',
    'keep-WinDivert.dll',
    'keep-WinDivert64.sys',
    'NSIS_HOOK_PREUNINSTALL',
    'Remove-NoLagService.ps1',
    'Delete /REBOOTOK "$INSTDIR\drivers\WinDivert64.sys"',
    'RMDir /REBOOTOK "$INSTDIR\drivers"',
    'NoLag could not safely prepare'
)) {
    if (-not $hookText.Contains($requiredHookText)) {
        throw "The NSIS install/uninstall hook is missing required safety behavior: $requiredHookText"
    }
}
$preinstallMacro = [regex]::Match($hookText, '(?s)!macro NSIS_HOOK_PREINSTALL(.*?)!macroend').Value
if ($preinstallMacro -notmatch 'nolag_upgrade_ready:[\s\S]*?SetOutPath "\$INSTDIR"') {
    throw 'The successful NSIS PREINSTALL path must restore SetOutPath "$INSTDIR" before Tauri extracts the desktop binary.'
}
Write-Host 'Installer upgrade and uninstall recovery safeguards passed static validation.'

$preflightTestRoot = Join-Path $env:RUNNER_TEMP ("nolag-upgrade-preflight-" + [guid]::NewGuid().ToString('N'))
$preflightMarkers = Join-Path $env:RUNNER_TEMP ("nolag-upgrade-markers-" + [guid]::NewGuid().ToString('N'))
try {
    New-Item -ItemType Directory -Path $preflightTestRoot -Force | Out-Null
    New-Item -ItemType Directory -Path $preflightMarkers -Force | Out-Null
    & $upgradeScript -InstallRoot $preflightTestRoot -MarkerDirectory $preflightMarkers
    if (@(Get-ChildItem -LiteralPath $preflightMarkers -File).Count -ne 0) {
        throw 'The empty-install preflight unexpectedly requested that a driver file be kept.'
    }
    Write-Host 'Installer upgrade preflight runtime smoke test passed on an empty test install directory.'
}
finally {
    Remove-Item -LiteralPath $preflightTestRoot -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $preflightMarkers -Recurse -Force -ErrorAction SilentlyContinue
}
$bundleDirectory = Join-Path $tauriRoot "target\$target\release\bundle\nsis"
$resourcesCreated = $false

if (Test-Path -LiteralPath $resourceRoot) {
    throw "Refusing to overwrite existing package resources: $resourceRoot. This test uses non-release placeholder drivers."
}

# The hosted runner can validate the actual desktop before creating any
# placeholder resources. Never run the UI test against a user's service.
if ($env:GITHUB_ACTIONS -eq 'true' -and $env:RUNNER_ENVIRONMENT -eq 'github-hosted') {
    Push-Location $repoRoot
    try {
        Write-Host 'Building the unbundled native desktop with embedded frontend assets.'
        & cargo build --manifest-path apps/desktop/src-tauri/Cargo.toml --features tauri/custom-protocol
        if ($LASTEXITCODE -ne 0) { throw 'Unbundled desktop build failed.' }
        & cargo test -p nolag-service --test native_desktop -- --ignored --nocapture
        if ($LASTEXITCODE -ne 0) { throw 'Driver-free native desktop smoke failed.' }
        $privateSmoke = Join-Path $env:RUNNER_TEMP ("nolag-private-check-" + [guid]::NewGuid())
        & "$PSScriptRoot\Build-NoLagPrivateTrial.ps1" -HostedAssemblyOnly -OutputDirectory $privateSmoke
    }
    finally { Pop-Location }
}

try {
    & rustup target add $target
    if ($LASTEXITCODE -ne 0) { throw "Could not install Rust target $target." }

    Push-Location $repoRoot
    try {
        & cargo build --release -p nolag-service --target $target
        if ($LASTEXITCODE -ne 0) { throw 'The NoLag Windows service release binary did not compile.' }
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
    # These deliberately invalid placeholder files exist only to compile the NSIS
    # File directives. The installer is never executed or uploaded as a release.
    [System.IO.File]::WriteAllBytes((Join-Path $resourceRoot 'drivers\WinDivert.dll'), [byte[]](0x4E, 0x4F, 0x4C, 0x41, 0x47))
    [System.IO.File]::WriteAllBytes((Join-Path $resourceRoot 'drivers\WinDivert64.sys'), [byte[]](0x54, 0x45, 0x53, 0x54))
    [System.IO.File]::WriteAllText((Join-Path $resourceRoot 'third_party\WinDivert-LICENSE.txt'), 'TEST-ONLY PLACEHOLDER. NOT THE WINDivert LICENSE.')
    [System.IO.File]::WriteAllBytes((Join-Path $resourceRoot 'third_party\WinDivert-2.2.2-Source.zip'), [byte[]](0x50, 0x4B, 0x05, 0x06))
    $manifest = [ordered]@{
        product = 'WinDivert'
        version = '2.2.2-A'
        architecture = 'x64'
        dllSha256 = 'c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2'
        driverSha256 = '8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2'
        signatureStatus = 'TEST-ONLY PLACEHOLDER'
    }
    [System.IO.File]::WriteAllText(
        (Join-Path $resourceRoot 'windivert-manifest.json'),
        ($manifest | ConvertTo-Json -Depth 4),
        (New-Object System.Text.UTF8Encoding($false))
    )

    $cliOutput = & cargo tauri --version 2>&1
    $cliExitCode = $LASTEXITCODE
    $cliVersion = ($cliOutput -join ' ').Trim()
    if ($cliExitCode -ne 0 -or $cliVersion -notmatch '(?<!\d)2\.13\.1(?!\d)') {
        Write-Host 'Installing pinned Tauri CLI 2.13.1 for the NSIS smoke test...'
        & cargo install tauri-cli --version 2.13.1 --locked --force
        if ($LASTEXITCODE -ne 0) { throw 'Could not install pinned Tauri CLI 2.13.1.' }

        $cliOutput = & cargo tauri --version 2>&1
        $cliExitCode = $LASTEXITCODE
        $cliVersion = ($cliOutput -join ' ').Trim()
        if ($cliExitCode -ne 0 -or $cliVersion -notmatch '(?<!\d)2\.13\.1(?!\d)') {
            throw "Unexpected Tauri CLI after installation: $cliVersion"
        }
    }
    Write-Host "Building test-only NSIS package with $cliVersion."

    Push-Location $tauriRoot
    try {
        & cargo tauri build --target $target --bundles nsis
        if ($LASTEXITCODE -ne 0) { throw 'Tauri NSIS bundling failed.' }
    }
    finally { Pop-Location }

    $installers = @(Get-ChildItem -LiteralPath $bundleDirectory -Filter '*.exe' -File -ErrorAction SilentlyContinue)
    if ($installers.Count -ne 1 -or $installers[0].Length -le 0) {
        throw "Expected one non-empty test NSIS installer in $bundleDirectory; found $($installers.Count)."
    }
    Write-Host "NSIS hook compile succeeded: $($installers[0].Name) ($($installers[0].Length) bytes)."
    Write-Host 'This package contains invalid test-only driver placeholders and must never be executed or distributed.'
}
finally {
    if ($resourcesCreated -and (Test-Path -LiteralPath $resourceRoot)) {
        Remove-Item -LiteralPath $resourceRoot -Recurse -Force
    }
}
