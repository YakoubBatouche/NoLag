#requires -Version 5.1
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'NoLag service recovery validation must run on Windows.' }

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$tauriRoot = Join-Path $repoRoot 'apps\desktop\src-tauri'
$upgradeScript = Join-Path $tauriRoot 'windows\Prepare-NoLagUpgrade.ps1'
$registerScript = Join-Path $tauriRoot 'windows\Register-NoLagService.ps1'
$removeScript = Join-Path $tauriRoot 'windows\Remove-NoLagService.ps1'
$hookScript = Join-Path $tauriRoot 'windows\installer-hooks.nsh'

foreach ($scriptPath in @($upgradeScript, $registerScript, $removeScript)) {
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
if (-not $upgradeText.Contains('function Get-Sha256Hex') -or
    -not $upgradeText.Contains('[System.Security.Cryptography.SHA256]::Create()') -or
    $upgradeText.Contains('Get-FileHash')) {
    throw 'The upgrade helper must use .NET SHA-256 without the optional Get-FileHash cmdlet.'
}
foreach ($required in @("start=' 'disabled'", 'restart Windows once', 'nolag-service.exe')) {
    if (-not $upgradeText.Contains($required)) {
        throw "Upgrade recovery safeguard missing: $required"
    }
}

$registerText = Get-Content -LiteralPath $registerScript -Raw
foreach ($required in @('function Get-Sha256Hex', '[System.Security.Cryptography.SHA256]::Create()', 'Get-Command ConvertFrom-Json', 'Import-Module Microsoft.PowerShell.Utility', 'signatureStatus', 'driverSignerThumbprint')) {
    if (-not $registerText.Contains($required)) {
        throw "Windows service registration is missing its portable integrity check: $required"
    }
}
if ($registerText.Contains('Get-FileHash')) {
    throw 'Windows service registration must not depend on the optional Get-FileHash cmdlet.'
}
if ($registerText.Contains('Get-AuthenticodeSignature') -or $registerText.Contains('Microsoft.PowerShell.Security')) {
    throw 'The elevated installer must not reload the PowerShell Security module; Authenticode is verified during staging and pinned hashes are rechecked at install.'
}
if ($registerText.Contains('SetAccessRuleProtection') -or $registerText.Contains('RegistryAccessRule')) {
    throw 'NoLag service configuration must inherit the standard HKLM\SOFTWARE ACL instead of installing a custom protected DACL.'
}

# The installer invokes Windows PowerShell 5.1 rather than the PowerShell 7
# workflow host. Verify the required Authenticode module in that exact host.
$windowsPowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
if (-not (Test-Path -LiteralPath $windowsPowerShell -PathType Leaf)) {
    throw 'Windows PowerShell 5.1 is required by the NoLag installer.'
}
$moduleProbe = @'
$ErrorActionPreference = 'Stop'
if ($null -eq (Get-Command ConvertFrom-Json -ErrorAction SilentlyContinue)) {
    Import-Module Microsoft.PowerShell.Utility -ErrorAction Stop
}
$parsed = '{"product":"WinDivert","signatureStatus":"Valid"}' | ConvertFrom-Json -ErrorAction Stop
if ($parsed.product -ne 'WinDivert' -or $parsed.signatureStatus -ne 'Valid') {
    throw 'Windows PowerShell JSON manifest parsing failed.'
}
$sha = [System.Security.Cryptography.SHA256]::Create()
try {
    $bytes = [System.Text.Encoding]::UTF8.GetBytes('NoLag PowerShell preflight')
    if ($sha.ComputeHash($bytes).Length -ne 32) { throw 'SHA-256 preflight failed.' }
}
finally { $sha.Dispose() }
'@
$moduleOutput = & $windowsPowerShell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command $moduleProbe 2>&1
$moduleExitCode = $LASTEXITCODE
$moduleOutput | ForEach-Object { Write-Host $_ }
if ($moduleExitCode -ne 0) {
    throw "Windows PowerShell Authenticode module preflight failed with exit code $moduleExitCode."
}
Write-Host 'Windows PowerShell 5.1 JSON and .NET SHA-256 preflight passed.'

$removeText = Get-Content -LiteralPath $removeScript -Raw
foreach ($helper in @(@{ Name = 'upgrade'; Text = $upgradeText }, @{ Name = 'registration'; Text = $registerText }, @{ Name = 'uninstall'; Text = $removeText })) {
    if (-not $helper.Text.Contains('Microsoft.PowerShell.Utility')) {
        throw "The NoLag $($helper.Name) helper must resolve required PowerShell utility commands."
    }
}
foreach ($required in @("start=' 'disabled'", '1072', 'marked for deletion')) {
    if (-not $removeText.Contains($required)) {
        throw "Service-removal safeguard missing: $required"
    }
}
if ($removeText.Contains('OpenBaseKey') -or $removeText.Contains('DeleteSubKeyTree') -or $removeText.Contains('SOFTWARE\NoLag')) {
    throw 'The PowerShell uninstaller must not manage NoLag registry configuration; native NSIS owns this cleanup.'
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
    $declaration = 'Var ' + $variable
    if ($templateText.Contains($declaration)) {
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

# A custom pre-install hook may extract its helper into $PLUGINSDIR. NSIS File
# commands use the current SetOutPath, so assert that the shared template resets
# it to $INSTDIR after the hook and before copying the main desktop executable.
$installSectionIndex = $templateText.IndexOf('Section Install')
$preinstallHookIndex = $templateText.IndexOf('!insertmacro NSIS_HOOK_PREINSTALL', $installSectionIndex)
$checkAppIndex = $templateText.IndexOf('!insertmacro CheckIfAppIsRunning', $preinstallHookIndex)
$mainBinaryCopyIndex = $templateText.IndexOf('File "${MAINBINARYSRCPATH}"', $checkAppIndex)
$restoreOutputIndex = $templateText.IndexOf('SetOutPath "$INSTDIR"', $preinstallHookIndex)
if ($installSectionIndex -lt 0 -or $preinstallHookIndex -lt 0 -or
    $restoreOutputIndex -lt $preinstallHookIndex -or
    $checkAppIndex -lt $restoreOutputIndex -or
    $mainBinaryCopyIndex -lt $checkAppIndex) {
    throw 'The NSIS template must restore $INSTDIR after the pre-install hook and before copying the desktop executable.'
}

$hookText = Get-Content -LiteralPath $hookScript -Raw
foreach ($required in @(
    'NSIS_HOOK_PREINSTALL',
    'Prepare-NoLagUpgrade.ps1',
    'NSIS_HOOK_PREUNINSTALL',
    'Remove-NoLagService.ps1',
    'WindowsPowerShell\v1.0\powershell.exe',
    'nolag_upgrade_helper_ready',
    'NoLag upgrade preflight returned exit code',
    'NoLag service registration returned exit code',
    'NoLag service removal returned exit code',
    'SetRegView 64',
    'DeleteRegKey HKLM "SOFTWARE\NoLag"',
    'reg.exe',
    '/reg:64',
    'UNINSTALL: invoking service-removal helper',
    'UNINSTALL: registry SID value remains',
    'NoLagInstallerDiagnostics.log',
    'PREINSTALL: entered',
    'PREINSTALL: upgrade helper returned exit code $0',
    'POSTINSTALL: entered'
)) {
    if (-not $hookText.Contains($required)) {
        throw "NSIS hook is missing recovery entry point: $required"
    }
}

# Verify the installer relies on the inherited machine-software ACL. This
# matches the production key's effective permissions and keeps it deletable by
# the elevated NSIS uninstaller without custom owner/DACL manipulation.
$aclSmokePath = 'SOFTWARE\NoLagInstallerAclSmoke\' + [guid]::NewGuid().ToString('N')
$hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
    [Microsoft.Win32.RegistryHive]::LocalMachine,
    [Microsoft.Win32.RegistryView]::Registry64
)
$aclKey = $null
try {
    $aclKey = $hklm.CreateSubKey($aclSmokePath)
    if ($null -eq $aclKey) { throw 'Could not create disposable inherited-ACL registry test key.' }
    $security = $aclKey.GetAccessControl()
    if ($security.AreAccessRulesProtected) {
        throw 'A new NoLag registry key unexpectedly blocks inherited machine ACLs.'
    }
    $rules = $security.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
    foreach ($sidValue in @('S-1-5-18', 'S-1-5-32-544')) {
        $matched = @($rules | Where-Object {
            $_.IdentityReference.Value -eq $sidValue -and
            $_.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow -and
            (($_.RegistryRights -band [System.Security.AccessControl.RegistryRights]::FullControl) -eq [System.Security.AccessControl.RegistryRights]::FullControl)
        })
        if ($matched.Count -eq 0) {
            throw "The inherited HKLM\SOFTWARE ACL does not grant FullControl to $sidValue."
        }
    }
    $aclKey.SetValue('AclSmoke', 'passed', [Microsoft.Win32.RegistryValueKind]::String)
    $aclKey.Flush()
    Write-Host 'NoLag inherited HKLM\SOFTWARE ACL smoke test passed.'
}
finally {
    if ($null -ne $aclKey) { $aclKey.Dispose() }
    $hklm.DeleteSubKeyTree($aclSmokePath, $false)
    $hklm.Dispose()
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
