#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Container })]
    [string]$LegacySourceRoot
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath $LegacySourceRoot).Path
$configPath = Join-Path $root 'apps\desktop\src-tauri\tauri.conf.json'
$hooksPath = Join-Path $root 'apps\desktop\src-tauri\windows\installer-hooks.nsh'
$registrationPath = Join-Path $root 'apps\desktop\src-tauri\windows\Register-NoLagService.ps1'
$preflightPath = Join-Path $root 'apps\desktop\src-tauri\windows\Prepare-NoLagUpgrade.ps1'
$desktopPackagePath = Join-Path $root 'apps\desktop\package.json'

$config = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json -ErrorAction Stop
if ([string]$config.version -ne '0.1.0') {
    throw "Legacy fixture source must remain version 0.1.0; found '$($config.version)'."
}

# Pin the build-only Tauri CLI to match the committed pnpm fixture lockfile.
# This does not update the historical application or routing source.
$desktopPackage = Get-Content -LiteralPath $desktopPackagePath -Raw | ConvertFrom-Json -ErrorAction Stop
if ([string]$desktopPackage.version -ne '0.1.0') {
    throw "Legacy desktop manifest must remain version 0.1.0; found '$($desktopPackage.version)'."
}
if ($null -eq $desktopPackage.devDependencies) {
    throw 'Historical desktop manifest has no devDependencies object.'
}
$legacyTauriCli = $desktopPackage.devDependencies.'@tauri-apps/cli'
if ([string]::IsNullOrWhiteSpace([string]$legacyTauriCli)) {
    $desktopPackage.devDependencies | Add-Member -MemberType NoteProperty -Name '@tauri-apps/cli' -Value '2.13.1'
} elseif ([string]$legacyTauriCli -ne '2.13.1') {
    throw "Historical fixture Tauri CLI must be pinned to 2.13.1; found '$legacyTauriCli'."
}
$desktopPackage | ConvertTo-Json -Depth 32 | Set-Content -LiteralPath $desktopPackagePath -Encoding UTF8


# NSIS silent mode needs a deterministic default response for any existing
# MessageBox reached after a helper error. This changes only the UI response;
# the existing stop/Abort branches remain failures.
$hookText = Get-Content -LiteralPath $hooksPath -Raw
$preinstallMacroMatch = [regex]::Match($hookText, '(?s)!macro NSIS_HOOK_PREINSTALL.*?!macroend')
if (-not $preinstallMacroMatch.Success) {
    throw 'Could not locate the historical NSIS_HOOK_PREINSTALL macro.'
}

# The preflight helper is extracted into $PLUGINSDIR. Restore $OUTDIR after
# successful preflight so Tauri extracts nolag-desktop.exe under $INSTDIR.
$preinstallMacro = $preinstallMacroMatch.Value
$successfulLabelPattern = '(?m)^(\s*nolag_upgrade_ready:\s*)$'
if ($preinstallMacro -notmatch '(?m)^\s*nolag_upgrade_ready:\s*\r?\n\s*SetOutPath\s+"\$INSTDIR"') {
    $patchedPreinstall = [regex]::Replace(
        $preinstallMacro,
        $successfulLabelPattern,
        [System.Text.RegularExpressions.MatchEvaluator]{
            param($match)
            return $match.Groups[1].Value + [Environment]::NewLine + '  SetOutPath "$INSTDIR"'
        },
        1
    )
    if ($patchedPreinstall -eq $preinstallMacro) {
        throw 'Could not insert SetOutPath "$INSTDIR" after the historical PREINSTALL success label.'
    }
    $hookText = $hookText.Substring(0, $preinstallMacroMatch.Index) +
        $patchedPreinstall +
        $hookText.Substring($preinstallMacroMatch.Index + $preinstallMacroMatch.Length)
    Set-Content -LiteralPath $hooksPath -Value $hookText -Encoding UTF8
}

# Apply the silent default to every stop dialog while preserving Abort behavior.
$hookLines = @(Get-Content -LiteralPath $hooksPath)
$dialogCount = 0
for ($i = 0; $i -lt $hookLines.Count; $i++) {
    if ($hookLines[$i] -match '^\s*MessageBox\s+MB_ICONSTOP\b' -and $hookLines[$i] -notmatch '/SD\s+IDOK\b') {
        $hookLines[$i] = $hookLines[$i].TrimEnd() + ' /SD IDOK'
        $dialogCount++
    }
}
if ($dialogCount -lt 1) {
    throw 'No legacy MB_ICONSTOP lines needed the silent-mode default; refusing to label unmodified source as a fixture.'
}
if (@($hookLines | Where-Object { $_ -match '^\s*MessageBox\s+MB_ICONSTOP\b' -and $_ -notmatch '/SD\s+IDOK\b' }).Count -gt 0) {
    throw 'At least one legacy stop MessageBox still lacks /SD IDOK.'
}
Set-Content -LiteralPath $hooksPath -Value $hookLines -Encoding UTF8

$verifiedPreinstall = [regex]::Match((Get-Content -LiteralPath $hooksPath -Raw), '(?s)!macro NSIS_HOOK_PREINSTALL(.*?)!macroend').Value
if ($verifiedPreinstall -notmatch '(?m)^\s*nolag_upgrade_ready:\s*\r?\n\s*SetOutPath\s+"\$INSTDIR"') {
    throw 'Legacy fixture PREINSTALL success path is missing SetOutPath "$INSTDIR".'
}
# A helper-owned transcript survives independently of the lifecycle transcript.
# PowerShell exceptions remain nonzero and NSIS retains its existing Abort path.
$registration = Get-Content -LiteralPath $registrationPath -Raw
$anchor = '$ErrorActionPreference = ''Stop'''
if (-not $registration.Contains($anchor)) {
    throw 'Could not find the historical helper ErrorActionPreference anchor.'
}
$logSetup = @'
$legacyFixtureRegistrationLog = Join-Path $env:TEMP 'NoLagLegacyFixtureRegistration.log'
try { Remove-Item -LiteralPath $legacyFixtureRegistrationLog -Force -ErrorAction SilentlyContinue } catch { }
try {
    Start-Transcript -LiteralPath $legacyFixtureRegistrationLog -Force | Out-Null
} catch {
    Write-Warning "Could not start the legacy fixture registration transcript: $($_.Exception.Message)"
}
'@
$registration = $registration.Replace($anchor, $anchor + [Environment]::NewLine + $logSetup)

$catchPattern = '(?s)catch\s*\{\s*if\s*\(\$createdService\)\s*\{\s*(?<cleanup>.*?)\s*\}\s*throw\s*\}\s*finally\s*\{'
$catchMatch = [regex]::Match($registration, $catchPattern)
if (-not $catchMatch.Success) {
    throw 'Could not locate the historical registration failure/rollback block.'
}
$newline = [Environment]::NewLine
$replacement = 'catch {' + $newline +
    '    $ErrorRecord = $_' + $newline +
    '    Write-Host ("LEGACY FIXTURE REGISTRATION FAILED: " + $ErrorRecord.Exception.GetType().FullName + ": " + $ErrorRecord.Exception.Message)' + $newline +
    '    if ($ErrorRecord.ScriptStackTrace) { Write-Host ("LEGACY FIXTURE REGISTRATION STACK: " + $ErrorRecord.ScriptStackTrace) }' + $newline +
    '    if ($createdService) {' + $newline +
    $catchMatch.Groups['cleanup'].Value + $newline +
    '    }' + $newline +
    '    exit 1' + $newline +
    '}' + $newline +
    'finally {'
$registration = [regex]::Replace($registration, $catchPattern, [System.Text.RegularExpressions.MatchEvaluator]{
    param($match)
    return $replacement
}, 1)

$finallyAnchor = '$hklm.Dispose()'
if (-not $registration.Contains($finallyAnchor)) {
    throw 'Could not find the historical registry-handle cleanup anchor.'
}
$registration = $registration.Replace(
    $finallyAnchor,
    $finallyAnchor + $newline + '    try { Stop-Transcript | Out-Null } catch { }'
)
$registration = $registration.TrimEnd() + $newline + $newline + 'exit 0' + $newline
Set-Content -LiteralPath $registrationPath -Value $registration -Encoding UTF8

# The old installer can stop in PREINSTALL before it ever reaches service
# registration. Give that helper its own transcript and explicit exit codes.
$preflight = Get-Content -LiteralPath $preflightPath -Raw
$preflightAnchor = '$ErrorActionPreference = ''Stop'''
if (-not $preflight.Contains($preflightAnchor)) {
    throw 'Could not find the historical preflight ErrorActionPreference anchor.'
}
$preflightLogSetup = @'
$legacyFixturePreflightLog = Join-Path $env:TEMP 'NoLagLegacyFixtureUpgradePreparation.log'
try { Remove-Item -LiteralPath $legacyFixturePreflightLog -Force -ErrorAction SilentlyContinue } catch { }
try {
    Start-Transcript -LiteralPath $legacyFixturePreflightLog -Force | Out-Null
} catch {
    Write-Warning "Could not start the legacy fixture preflight transcript: $($_.Exception.Message)"
}
'@
$preflight = $preflight.Replace(
    $preflightAnchor,
    $preflightAnchor + [Environment]::NewLine + $preflightLogSetup + [Environment]::NewLine + 'try {'
)
$preflightTail = [Environment]::NewLine + @'
    exit 0
}
catch {
    $ErrorRecord = $_
    Write-Host ("LEGACY FIXTURE PREFLIGHT FAILED: " + $ErrorRecord.Exception.GetType().FullName + ": " + $ErrorRecord.Exception.Message)
    if ($ErrorRecord.ScriptStackTrace) { Write-Host ("LEGACY FIXTURE PREFLIGHT STACK: " + $ErrorRecord.ScriptStackTrace) }
    if ($ErrorRecord.Exception.InnerException) { Write-Host ("Inner exception: " + $ErrorRecord.Exception.InnerException.Message) }
    exit 1
}
finally {
    try { Stop-Transcript | Out-Null } catch { }
}
'@
$preflight = $preflight.TrimEnd() + $preflightTail
Set-Content -LiteralPath $preflightPath -Value $preflight -Encoding UTF8


$remainingDialogs = @((Get-Content -LiteralPath $hooksPath) | Where-Object {
    $_ -match '^\s*MessageBox\s+MB_ICONSTOP\b' -and $_ -notmatch '/SD\s+IDOK\b'
})
if ($remainingDialogs.Count -gt 0) {
    throw 'Legacy fixture hook validation failed: a stop MessageBox is still interactive.'
}
$verifiedPreinstall = [regex]::Match((Get-Content -LiteralPath $hooksPath -Raw), '(?s)!macro NSIS_HOOK_PREINSTALL(.*?)!macroend').Value
if ($verifiedPreinstall -notmatch '(?m)^\s*nolag_upgrade_ready:\s*\r?\n\s*SetOutPath\s+"\$INSTDIR"') {
    throw 'Legacy fixture PREINSTALL success path is missing SetOutPath "$INSTDIR".'
}
if ([string]$desktopPackage.devDependencies.'@tauri-apps/cli' -ne '2.13.1') {
    throw 'Legacy fixture does not have the pinned build-only @tauri-apps/cli 2.13.1 dependency.'
}
if (-not $registration.Contains('NoLagLegacyFixtureRegistration.log') -or
    -not $registration.Contains('exit 1')) {
    throw 'Legacy fixture registration helper is missing its independent log or explicit nonzero failure exit.'
}
if (-not $preflight.Contains('NoLagLegacyFixtureUpgradePreparation.log') -or
    -not $preflight.Contains('exit 1') -or -not $preflight.Contains('exit 0')) {
    throw 'Legacy preflight helper is missing its independent log or explicit success/failure exit codes.'
}

$notesPath = Join-Path $root 'LEGACY-FIXTURE-NOTES.txt'
@(
    'REBUILT LEGACY TEST FIXTURE — NOT THE ORIGINAL SHIPPED 0.1.0 INSTALLER'
    'Historical source commit: 8311a2e40abfe4aa3f421b3344ee5779b20d6126'
    "Historical application version: $($config.version)"
    "Silent-mode patch: appended /SD IDOK to $dialogCount legacy MB_ICONSTOP MessageBox calls."
    'Preflight helper patch: independent %TEMP%\NoLagLegacyFixtureUpgradePreparation.log transcript; explicit exit 1 on failure and exit 0 on success.'
    'Registration helper patch: independent %TEMP%\NoLagLegacyFixtureRegistration.log transcript; explicit exit 1 on failure and exit 0 on success.'
    'The original 0.1.0 artifact remains a separate diagnostic-only test input.'
    'PREINSTALL output-directory patch: the successful preflight path restores SetOutPath "$INSTDIR" before Tauri extracts the desktop executable.'
    'Build-only dependency: @tauri-apps/cli 2.13.1, pinned by the committed fixture lockfile; historical application version and routing source remain 0.1.0.'
    'Application/network routing code and package version were not changed for this fixture.'
) | Set-Content -LiteralPath $notesPath -Encoding UTF8

Write-Host "Prepared historical 0.1.0 legacy fixture source at: $root"
Write-Host "Patched stop MessageBox count: $dialogCount"
Write-Host 'Registration helper writes its own independent transcript to the Windows TEMP folder.'
Write-Host 'NoLag routing source was not modified.'

if ($preinstallMacro.Value -notmatch '(?m)^\s*nolag_upgrade_ready:\s*\r?\n\s*SetOutPath\s+"\$INSTDIR"') {
    $hookText = [regex]::Replace($hookText, $preinstallSuccessPattern, [System.Text.RegularExpressions.MatchEvaluator]{
        param($match)
        return $match.Groups[1].Value + [Environment]::NewLine + '  SetOutPath "$INSTDIR"'
    }, 1)
}
$preinstallMacro = [regex]::Match($hookText, '(?s)!macro NSIS_HOOK_PREINSTALL(.*?)!macroend')
if ($preinstallMacro.Value -notmatch '(?m)^\s*nolag_upgrade_ready:\s*\r?\n\s*SetOutPath\s+"\$INSTDIR"') {
    throw 'Historical PREINSTALL success path does not restore $OUTDIR to $INSTDIR.'
}
Set-Content -LiteralPath $hooksPath -Value $hookText -Encoding UTF8

$hookLines = @(Get-Content -LiteralPath $hooksPath)
$dialogCount = 0
for ($i = 0; $i -lt $hookLines.Count; $i++) {
    if ($hookLines[$i] -match '^\s*MessageBox\s+MB_ICONSTOP\b' -and $hookLines[$i] -notmatch '/SD\s+IDOK\b') {
        $hookLines[$i] = $hookLines[$i].TrimEnd() + ' /SD IDOK'
        $dialogCount++
    }
}
if ($dialogCount -lt 1) {
    throw 'No legacy MB_ICONSTOP lines needed the silent-mode default; refusing to label unmodified source as a fixture.'
}
if (@($hookLines | Where-Object { $_ -match '^\s*MessageBox\s+MB_ICONSTOP\b' -and $_ -notmatch '/SD\s+IDOK\b' }).Count -gt 0) {
    throw 'At least one legacy stop MessageBox still lacks /SD IDOK.'
}
Set-Content -LiteralPath $hooksPath -Value $hookLines -Encoding UTF8

# A helper-owned transcript survives independently of the lifecycle transcript.
# PowerShell exceptions remain nonzero and NSIS retains its existing Abort path.
$registration = Get-Content -LiteralPath $registrationPath -Raw
$anchor = '$ErrorActionPreference = ''Stop'''
if (-not $registration.Contains($anchor)) {
    throw 'Could not find the historical helper ErrorActionPreference anchor.'
}
$logSetup = @'
$legacyFixtureRegistrationLog = Join-Path $env:TEMP 'NoLagLegacyFixtureRegistration.log'
try { Remove-Item -LiteralPath $legacyFixtureRegistrationLog -Force -ErrorAction SilentlyContinue } catch { }
try {
    Start-Transcript -LiteralPath $legacyFixtureRegistrationLog -Force | Out-Null
} catch {
    Write-Warning "Could not start the legacy fixture registration transcript: $($_.Exception.Message)"
}
'@
$registration = $registration.Replace($anchor, $anchor + [Environment]::NewLine + $logSetup)

$catchPattern = '(?s)catch\s*\{\s*if\s*\(\$createdService\)\s*\{\s*(?<cleanup>.*?)\s*\}\s*throw\s*\}\s*finally\s*\{'
$catchMatch = [regex]::Match($registration, $catchPattern)
if (-not $catchMatch.Success) {
    throw 'Could not locate the historical registration failure/rollback block.'
}
$newline = [Environment]::NewLine
$replacement = 'catch {' + $newline +
    '    $ErrorRecord = $_' + $newline +
    '    Write-Host ("LEGACY FIXTURE REGISTRATION FAILED: " + $ErrorRecord.Exception.GetType().FullName + ": " + $ErrorRecord.Exception.Message)' + $newline +
    '    if ($ErrorRecord.ScriptStackTrace) { Write-Host ("LEGACY FIXTURE REGISTRATION STACK: " + $ErrorRecord.ScriptStackTrace) }' + $newline +
    '    if ($createdService) {' + $newline +
    $catchMatch.Groups['cleanup'].Value + $newline +
    '    }' + $newline +
    '    exit 1' + $newline +
    '}' + $newline +
    'finally {'
$registration = [regex]::Replace($registration, $catchPattern, [System.Text.RegularExpressions.MatchEvaluator]{
    param($match)
    return $replacement
}, 1)

$finallyAnchor = '$hklm.Dispose()'
if (-not $registration.Contains($finallyAnchor)) {
    throw 'Could not find the historical registry-handle cleanup anchor.'
}
$registration = $registration.Replace(
    $finallyAnchor,
    $finallyAnchor + $newline + '    try { Stop-Transcript | Out-Null } catch { }'
)
$registration = $registration.TrimEnd() + $newline + $newline + 'exit 0' + $newline
Set-Content -LiteralPath $registrationPath -Value $registration -Encoding UTF8

# The old installer can stop in PREINSTALL before it ever reaches service
# registration. Give that helper its own transcript and explicit exit codes.
$preflight = Get-Content -LiteralPath $preflightPath -Raw
$preflightAnchor = '$ErrorActionPreference = ''Stop'''
if (-not $preflight.Contains($preflightAnchor)) {
    throw 'Could not find the historical preflight ErrorActionPreference anchor.'
}
$preflightLogSetup = @'
$legacyFixturePreflightLog = Join-Path $env:TEMP 'NoLagLegacyFixtureUpgradePreparation.log'
try { Remove-Item -LiteralPath $legacyFixturePreflightLog -Force -ErrorAction SilentlyContinue } catch { }
try {
    Start-Transcript -LiteralPath $legacyFixturePreflightLog -Force | Out-Null
} catch {
    Write-Warning "Could not start the legacy fixture preflight transcript: $($_.Exception.Message)"
}
'@
$preflight = $preflight.Replace(
    $preflightAnchor,
    $preflightAnchor + [Environment]::NewLine + $preflightLogSetup + [Environment]::NewLine + 'try {'
)
$preflightTail = [Environment]::NewLine + @'
    exit 0
}
catch {
    $ErrorRecord = $_
    Write-Host ("LEGACY FIXTURE PREFLIGHT FAILED: " + $ErrorRecord.Exception.GetType().FullName + ": " + $ErrorRecord.Exception.Message)
    if ($ErrorRecord.ScriptStackTrace) { Write-Host ("LEGACY FIXTURE PREFLIGHT STACK: " + $ErrorRecord.ScriptStackTrace) }
    if ($ErrorRecord.Exception.InnerException) { Write-Host ("Inner exception: " + $ErrorRecord.Exception.InnerException.Message) }
    exit 1
}
finally {
    try { Stop-Transcript | Out-Null } catch { }
}
'@
$preflight = $preflight.TrimEnd() + $preflightTail
Set-Content -LiteralPath $preflightPath -Value $preflight -Encoding UTF8


$remainingDialogs = @((Get-Content -LiteralPath $hooksPath) | Where-Object {
    $_ -match '^\s*MessageBox\s+MB_ICONSTOP\b' -and $_ -notmatch '/SD\s+IDOK\b'
})
if ($remainingDialogs.Count -gt 0) {
    throw 'Legacy fixture hook validation failed: a stop MessageBox is still interactive.'
}
if (-not $registration.Contains('NoLagLegacyFixtureRegistration.log') -or
    -not $registration.Contains('exit 1')) {
    throw 'Legacy fixture registration helper is missing its independent log or explicit nonzero failure exit.'
}
if (-not $preflight.Contains('NoLagLegacyFixtureUpgradePreparation.log') -or
    -not $preflight.Contains('exit 1') -or -not $preflight.Contains('exit 0')) {
    throw 'Legacy preflight helper is missing its independent log or explicit success/failure exit codes.'
}

$notesPath = Join-Path $root 'LEGACY-FIXTURE-NOTES.txt'
@(
    'REBUILT LEGACY TEST FIXTURE — NOT THE ORIGINAL SHIPPED 0.1.0 INSTALLER'
    'Historical source commit: 8311a2e40abfe4aa3f421b3344ee5779b20d6126'
    "Historical application version: $($config.version)"
    "Silent-mode patch: appended /SD IDOK to $dialogCount legacy MB_ICONSTOP MessageBox calls."
    'Preflight helper patch: independent %TEMP%\NoLagLegacyFixtureUpgradePreparation.log transcript; explicit exit 1 on failure and exit 0 on success.'
    'Registration helper patch: independent %TEMP%\NoLagLegacyFixtureRegistration.log transcript; explicit exit 1 on failure and exit 0 on success.'
    'The original 0.1.0 artifact remains a separate diagnostic-only test input.'
    'Application/network routing code and package version were not changed for this fixture.'
) | Set-Content -LiteralPath $notesPath -Encoding UTF8

Write-Host "Prepared historical 0.1.0 legacy fixture source at: $root"
Write-Host "Patched stop MessageBox count: $dialogCount"
Write-Host 'Registration helper writes its own independent transcript to the Windows TEMP folder.'
Write-Host 'NoLag routing source was not modified.'
