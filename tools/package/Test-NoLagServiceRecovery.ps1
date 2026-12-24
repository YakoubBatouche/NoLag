#requires -Version 5.1
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'NoLag service recovery validation must run on Windows.' }

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$tauriRoot = Join-Path $repoRoot 'apps\desktop\src-tauri'
$upgradeScript = Join-Path $tauriRoot 'windows\Prepare-NoLagUpgrade.ps1'
$removeScript = Join-Path $tauriRoot 'windows\Remove-NoLagService.ps1'
$hookScript = Join-Path $tauriRoot 'windows\installer-hooks.nsh'

foreach ($scriptPath in @($upgradeScript, $removeScript)) {
    if (-not (Test-Path -LiteralPath $scriptPath -PathType Leaf)) {
        throw "Required NoLag recovery script is missing: $scriptPath"
    }
    $tokens = $null
    $errors = $null
    [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$errors) | Out-Null
    if ($errors.Count -gt 0) {
        throw ("PowerShell syntax failed for $scriptPath : " + (($errors | ForEach-Object Message) -join '; '))
    }
}

$upgradeText = Get-Content -LiteralPath $upgradeScript -Raw
foreach ($required in @("start=' 'disabled'", 'restart Windows once', 'nolag-service.exe')) {
    if (-not $upgradeText.Contains($required)) {
        throw "Upgrade recovery safeguard missing: $required"
    }
}

$removeText = Get-Content -LiteralPath $removeScript -Raw
foreach ($required in @("start=' 'disabled'", '1072', 'marked for deletion')) {
    if (-not $removeText.Contains($required)) {
        throw "Uninstall recovery safeguard missing: $required"
    }
}

$configPath = Join-Path $tauriRoot 'tauri.conf.json'
$templatePath = Join-Path $tauriRoot 'windows\installer-template.nsi'
$config = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json -ErrorAction Stop
if ($config.bundle.windows.nsis.template -ne './windows/installer-template.nsi') {
    throw 'Tauri NSIS must use the NoLag stale-registration repair template.'
}
if (-not (Test-Path -LiteralPath $templatePath -PathType Leaf)) {
    throw 'The NoLag custom NSIS installer template is missing.'
}
$templateText = Get-Content -LiteralPath $templatePath -Raw
foreach ($variable in @('ExistingUninstallKeyValue', 'ExistingUninstallString')) {
    $declaration = '(?m)^\s*Var\s+' + [regex]::Escape($variable) + '\s*$'
    if ([regex]::IsMatch($templateText, $declaration)) {
        throw ('The custom NSIS template must not redeclare $' + $variable + '; Tauri pages\reinstall.nsh declares it already.')
    }
    if (-not $templateText.Contains('$' + $variable)) {
        throw ('The stale-registration repair no longer uses Tauri variable $' + $variable + '.')
    }
}
$restoreIndex = $templateText.IndexOf('Call RestorePreviousInstallLocation')
$repairIndex = $templateText.IndexOf('Removing stale NoLag uninstall registration')
if ($restoreIndex -lt 0 -or $repairIndex -lt 0 -or $restoreIndex -gt $repairIndex -or
    -not $templateText.Contains('DeleteRegKey SHCTX "${UNINSTKEY}"')) {
    throw 'The custom NSIS template does not clean stale NoLag registration before the maintenance page.'
}

$hookText = Get-Content -LiteralPath $hookScript -Raw
foreach ($required in @('NSIS_HOOK_PREINSTALL', 'Prepare-NoLagUpgrade.ps1', 'NSIS_HOOK_PREUNINSTALL', 'Remove-NoLagService.ps1')) {
    if (-not $hookText.Contains($required)) {
        throw "NSIS hook is missing recovery entry point: $required"
    }
}

$testRoot = Join-Path $env:RUNNER_TEMP ('nolag-recovery-test-' + [guid]::NewGuid().ToString('N'))
$markers = Join-Path $env:RUNNER_TEMP ('nolag-recovery-markers-' + [guid]::NewGuid().ToString('N'))
try {
    New-Item -ItemType Directory -Path $testRoot -Force | Out-Null
    New-Item -ItemType Directory -Path $markers -Force | Out-Null
    & $upgradeScript -InstallRoot $testRoot -MarkerDirectory $markers
    if (@(Get-ChildItem -LiteralPath $markers -File).Count -ne 0) {
        throw 'A clean install unexpectedly preserved a locked WinDivert file.'
    }
    Write-Host 'NoLag upgrade preflight empty-install smoke test passed.'
}
finally {
    Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $markers -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host 'NoLag upgrade and uninstall recovery checks passed.'

    if ([regex]::IsMatch($templateText, $declaration)) {
        throw ('The custom NSIS template must not redeclare 
$restoreIndex = $templateText.IndexOf('Call RestorePreviousInstallLocation')
$repairIndex = $templateText.IndexOf('Removing stale NoLag uninstall registration')
if ($restoreIndex -lt 0 -or $repairIndex -lt 0 -or $restoreIndex -gt $repairIndex -or
    -not $templateText.Contains('DeleteRegKey SHCTX "${UNINSTKEY}"')) {
    throw 'The custom NSIS template does not clean stale NoLag registration before the maintenance page.'
}

$hookText = Get-Content -LiteralPath $hookScript -Raw
foreach ($required in @('NSIS_HOOK_PREINSTALL', 'Prepare-NoLagUpgrade.ps1', 'NSIS_HOOK_PREUNINSTALL', 'Remove-NoLagService.ps1')) {
    if (-not $hookText.Contains($required)) {
        throw "NSIS hook is missing recovery entry point: $required"
    }
}

$testRoot = Join-Path $env:RUNNER_TEMP ('nolag-recovery-test-' + [guid]::NewGuid().ToString('N'))
$markers = Join-Path $env:RUNNER_TEMP ('nolag-recovery-markers-' + [guid]::NewGuid().ToString('N'))
try {
    New-Item -ItemType Directory -Path $testRoot -Force | Out-Null
    New-Item -ItemType Directory -Path $markers -Force | Out-Null
    & $upgradeScript -InstallRoot $testRoot -MarkerDirectory $markers
    if (@(Get-ChildItem -LiteralPath $markers -File).Count -ne 0) {
        throw 'A clean install unexpectedly preserved a locked WinDivert file.'
    }
    Write-Host 'NoLag upgrade preflight empty-install smoke test passed.'
}
finally {
    Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $markers -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host 'NoLag upgrade and uninstall recovery checks passed.'
 + $variable + '; Tauri pages\\reinstall.nsh declares it already.')
    }
    if (-not $templateText.Contains('
$restoreIndex = $templateText.IndexOf('Call RestorePreviousInstallLocation')
$repairIndex = $templateText.IndexOf('Removing stale NoLag uninstall registration')
if ($restoreIndex -lt 0 -or $repairIndex -lt 0 -or $restoreIndex -gt $repairIndex -or
    -not $templateText.Contains('DeleteRegKey SHCTX "${UNINSTKEY}"')) {
    throw 'The custom NSIS template does not clean stale NoLag registration before the maintenance page.'
}

$hookText = Get-Content -LiteralPath $hookScript -Raw
foreach ($required in @('NSIS_HOOK_PREINSTALL', 'Prepare-NoLagUpgrade.ps1', 'NSIS_HOOK_PREUNINSTALL', 'Remove-NoLagService.ps1')) {
    if (-not $hookText.Contains($required)) {
        throw "NSIS hook is missing recovery entry point: $required"
    }
}

$testRoot = Join-Path $env:RUNNER_TEMP ('nolag-recovery-test-' + [guid]::NewGuid().ToString('N'))
$markers = Join-Path $env:RUNNER_TEMP ('nolag-recovery-markers-' + [guid]::NewGuid().ToString('N'))
try {
    New-Item -ItemType Directory -Path $testRoot -Force | Out-Null
    New-Item -ItemType Directory -Path $markers -Force | Out-Null
    & $upgradeScript -InstallRoot $testRoot -MarkerDirectory $markers
    if (@(Get-ChildItem -LiteralPath $markers -File).Count -ne 0) {
        throw 'A clean install unexpectedly preserved a locked WinDivert file.'
    }
    Write-Host 'NoLag upgrade preflight empty-install smoke test passed.'
}
finally {
    Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $markers -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host 'NoLag upgrade and uninstall recovery checks passed.'
 + $variable)) {
        throw ('The stale-registration repair no longer uses Tauri variable 
$restoreIndex = $templateText.IndexOf('Call RestorePreviousInstallLocation')
$repairIndex = $templateText.IndexOf('Removing stale NoLag uninstall registration')
if ($restoreIndex -lt 0 -or $repairIndex -lt 0 -or $restoreIndex -gt $repairIndex -or
    -not $templateText.Contains('DeleteRegKey SHCTX "${UNINSTKEY}"')) {
    throw 'The custom NSIS template does not clean stale NoLag registration before the maintenance page.'
}

$hookText = Get-Content -LiteralPath $hookScript -Raw
foreach ($required in @('NSIS_HOOK_PREINSTALL', 'Prepare-NoLagUpgrade.ps1', 'NSIS_HOOK_PREUNINSTALL', 'Remove-NoLagService.ps1')) {
    if (-not $hookText.Contains($required)) {
        throw "NSIS hook is missing recovery entry point: $required"
    }
}

$testRoot = Join-Path $env:RUNNER_TEMP ('nolag-recovery-test-' + [guid]::NewGuid().ToString('N'))
$markers = Join-Path $env:RUNNER_TEMP ('nolag-recovery-markers-' + [guid]::NewGuid().ToString('N'))
try {
    New-Item -ItemType Directory -Path $testRoot -Force | Out-Null
    New-Item -ItemType Directory -Path $markers -Force | Out-Null
    & $upgradeScript -InstallRoot $testRoot -MarkerDirectory $markers
    if (@(Get-ChildItem -LiteralPath $markers -File).Count -ne 0) {
        throw 'A clean install unexpectedly preserved a locked WinDivert file.'
    }
    Write-Host 'NoLag upgrade preflight empty-install smoke test passed.'
}
finally {
    Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $markers -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host 'NoLag upgrade and uninstall recovery checks passed.'
 + $variable + '.')
    }
}
$restoreIndex = $templateText.IndexOf('Call RestorePreviousInstallLocation')
$repairIndex = $templateText.IndexOf('Removing stale NoLag uninstall registration')
if ($restoreIndex -lt 0 -or $repairIndex -lt 0 -or $restoreIndex -gt $repairIndex -or
    -not $templateText.Contains('DeleteRegKey SHCTX "${UNINSTKEY}"')) {
    throw 'The custom NSIS template does not clean stale NoLag registration before the maintenance page.'
}

$hookText = Get-Content -LiteralPath $hookScript -Raw
foreach ($required in @('NSIS_HOOK_PREINSTALL', 'Prepare-NoLagUpgrade.ps1', 'NSIS_HOOK_PREUNINSTALL', 'Remove-NoLagService.ps1')) {
    if (-not $hookText.Contains($required)) {
        throw "NSIS hook is missing recovery entry point: $required"
    }
}

$testRoot = Join-Path $env:RUNNER_TEMP ('nolag-recovery-test-' + [guid]::NewGuid().ToString('N'))
$markers = Join-Path $env:RUNNER_TEMP ('nolag-recovery-markers-' + [guid]::NewGuid().ToString('N'))
try {
    New-Item -ItemType Directory -Path $testRoot -Force | Out-Null
    New-Item -ItemType Directory -Path $markers -Force | Out-Null
    & $upgradeScript -InstallRoot $testRoot -MarkerDirectory $markers
    if (@(Get-ChildItem -LiteralPath $markers -File).Count -ne 0) {
        throw 'A clean install unexpectedly preserved a locked WinDivert file.'
    }
    Write-Host 'NoLag upgrade preflight empty-install smoke test passed.'
}
finally {
    Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $markers -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host 'NoLag upgrade and uninstall recovery checks passed.'
