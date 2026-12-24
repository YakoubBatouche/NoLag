#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$InstallerPath,

    [Parameter(Mandatory = $true)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$PreviousInstallerPath
)

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') {
    throw 'The NoLag NSIS lifecycle test must run on Windows.'
}

$InstallerPath = (Resolve-Path -LiteralPath $InstallerPath).Path
$PreviousInstallerPath = (Resolve-Path -LiteralPath $PreviousInstallerPath).Path
$InstallRoot = Join-Path $env:ProgramFiles 'NoLag'
$ServiceName = 'NoLagNetworkService'
$ServiceExe = Join-Path $InstallRoot 'nolag-service.exe'
$DesktopExe = Join-Path $InstallRoot 'nolag-desktop.exe'
$DriverDll = Join-Path $InstallRoot 'drivers\WinDivert.dll'
$DriverSys = Join-Path $InstallRoot 'drivers\WinDivert64.sys'
$Uninstaller = Join-Path $InstallRoot 'uninstall.exe'
$ExpectedDllSha256 = 'c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2'
$ExpectedSysSha256 = '8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2'
$ExpectedSignerThumbprint = '043589F75FCE2795E7F2CC3E526D46784D5DDAB3'
$LogDirectory = if (-not [string]::IsNullOrWhiteSpace($env:RUNNER_TEMP)) {
    Join-Path $env:RUNNER_TEMP 'NoLag-NSIS-Lifecycle'
} else {
    Join-Path $env:TEMP 'NoLag-NSIS-Lifecycle'
}
New-Item -ItemType Directory -Path $LogDirectory -Force | Out-Null
$TranscriptPath = Join-Path $LogDirectory 'NSIS-lifecycle-transcript.log'
Start-Transcript -LiteralPath $TranscriptPath -Force | Out-Null

function Get-NoLagArpEntries {
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine,
        [Microsoft.Win32.RegistryView]::Registry64
    )
    try {
        $uninstall = $base.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', $false)
        if ($null -eq $uninstall) { return @() }
        try {
            $found = New-Object System.Collections.Generic.List[object]
            foreach ($name in $uninstall.GetSubKeyNames()) {
                $key = $uninstall.OpenSubKey($name, $false)
                if ($null -eq $key) { continue }
                try {
                    $displayName = [string]$key.GetValue('DisplayName')
                    if ($displayName -match '(?i)^NoLag(?:\s|$)') {
                        $found.Add([pscustomobject]@{
                            Key = $name
                            DisplayName = $displayName
                            UninstallString = [string]$key.GetValue('UninstallString')
                        })
                    }
                }
                finally {
                    $key.Dispose()
                }
            }
            return @($found.ToArray())
        }
        finally {
            $uninstall.Dispose()
        }
    }
    finally {
        $base.Dispose()
    }
}

function Test-RegistryKeyExists {
    param([Parameter(Mandatory = $true)][string]$SubKey)
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine,
        [Microsoft.Win32.RegistryView]::Registry64
    )
    try {
        $key = $base.OpenSubKey($SubKey, $false)
        if ($null -eq $key) { return $false }
        $key.Dispose()
        return $true
    }
    finally {
        $base.Dispose()
    }
}

function Get-ScmService {
    Get-CimInstance -ClassName Win32_Service -Filter ("Name='" + $ServiceName + "'") -ErrorAction SilentlyContinue
}

function Wait-NoLagServiceRunning {
    param([Parameter(Mandatory = $true)][string]$Phase)
    $deadline = [DateTime]::UtcNow.AddSeconds(60)
    do {
        $service = Get-ScmService
        if ($null -ne $service -and $service.State -eq 'Running') {
            if ($service.StartMode -ne 'Auto') {
                throw "[$Phase] NoLag service startup mode is $($service.StartMode), not Auto."
            }
            if (($service.StartName -ne 'LocalSystem') -and ($service.StartName -ne 'NT AUTHORITY\SYSTEM')) {
                throw "[$Phase] NoLag service account is unexpected: $($service.StartName)."
            }
            return $service
        }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)

    $current = Get-ScmService
    $state = if ($null -eq $current) { 'not registered' } else { "$($current.State), exit code $($current.ExitCode)" }
    throw "[$Phase] NoLagNetworkService did not become Running (current state: $state)."
}

function Wait-NoLagServiceRemoved {
    param([Parameter(Mandatory = $true)][string]$Phase)
    $deadline = [DateTime]::UtcNow.AddSeconds(45)
    do {
        if ($null -eq (Get-ScmService)) { return }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)
    throw "[$Phase] NoLagNetworkService is still registered."
}

function Invoke-NoLagInstallerProcess {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Phase,
        [ValidateRange(10, 600)][int]$TimeoutSeconds = 90
    )

    Write-Host "[$Phase] Starting process (timeout: $TimeoutSeconds seconds): $Path"
    $process = Start-Process -FilePath $Path -ArgumentList '/S' -PassThru
    try {
        if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
            $processId = $process.Id
            Write-Warning "[$Phase] Process PID $processId did not exit within $TimeoutSeconds seconds; terminating its process tree."
            $taskkill = Join-Path $env:SystemRoot 'System32\taskkill.exe'
            if (Test-Path -LiteralPath $taskkill -PathType Leaf) {
                & $taskkill /PID $processId /T /F 2>&1 | ForEach-Object { Write-Host $_ }
            } else {
                Stop-Process -Id $processId -Force -ErrorAction SilentlyContinue
            }
            throw "[$Phase] Timed out after $TimeoutSeconds seconds. See the phase markers above for the stalled installer operation."
        }
        $process.Refresh()
        return [int]$process.ExitCode
    }
    finally {
        $process.Dispose()
    }
}

function Invoke-NoLagInstaller {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Phase
    )
    $exitCode = Invoke-NoLagInstallerProcess -Path $Path -Phase $Phase
    if ($exitCode -ne 0) {
        throw "[$Phase] NSIS installer returned exit code $exitCode."
    }
    Write-Host "[$Phase] Installer exited successfully."
}

function Test-NoLagInstalled {
    param([Parameter(Mandatory = $true)][string]$Phase)

    if (-not (Test-Path -LiteralPath $InstallRoot -PathType Container)) {
        throw "[$Phase] Install directory is missing: $InstallRoot"
    }

    $requiredFiles = @(
        $DesktopExe,
        $ServiceExe,
        $DriverDll,
        $DriverSys,
        $Uninstaller,
        (Join-Path $InstallRoot 'windivert-manifest.json'),
        (Join-Path $InstallRoot 'third_party\WinDivert-LICENSE.txt'),
        (Join-Path $InstallRoot 'third_party\WinDivert-2.2.2-Source.zip')
    )
    foreach ($file in $requiredFiles) {
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
            throw "[$Phase] Required installed file is missing: $file"
        }
    }

    $service = Wait-NoLagServiceRunning -Phase $Phase
    if ($service.PathName -notmatch [regex]::Escape($ServiceExe)) {
        throw "[$Phase] SCM service ImagePath does not point to this installation: $($service.PathName)"
    }

    $dllHash = (Get-FileHash -LiteralPath $DriverDll -Algorithm SHA256).Hash.ToLowerInvariant()
    $sysHash = (Get-FileHash -LiteralPath $DriverSys -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($dllHash -ne $ExpectedDllSha256) { throw "[$Phase] WinDivert DLL hash mismatch: $dllHash" }
    if ($sysHash -ne $ExpectedSysSha256) { throw "[$Phase] WinDivert SYS hash mismatch: $sysHash" }

    $signature = Get-AuthenticodeSignature -FilePath $DriverSys
    if ($signature.Status -ne [System.Management.Automation.SignatureStatus]::Valid -or
        $null -eq $signature.SignerCertificate -or
        $signature.SignerCertificate.Thumbprint -ne $ExpectedSignerThumbprint) {
        throw "[$Phase] WinDivert driver Authenticode signature or signer thumbprint is invalid."
    }

    if (@(Get-NoLagArpEntries).Count -ne 1) {
        throw "[$Phase] Expected exactly one NoLag Apps & Features registration."
    }
    if (-not (Test-RegistryKeyExists 'SOFTWARE\NoLag')) {
        throw "[$Phase] HKLM\SOFTWARE\NoLag was not created."
    }

    Write-Host "[$Phase] PASS: files, service state/account/start mode, driver hash/signature, and Apps & Features registration verified."
}

function Invoke-NoLagUninstall {
    param([Parameter(Mandatory = $true)][string]$Phase)

    if (-not (Test-Path -LiteralPath $Uninstaller -PathType Leaf)) {
        throw "[$Phase] NSIS uninstaller is missing: $Uninstaller"
    }

    Write-Host "[$Phase] Running NSIS uninstaller silently."
    $exitCode = Invoke-NoLagInstallerProcess -Path $Uninstaller -Phase "$Phase-uninstaller"
    if ($exitCode -ne 0) {
        throw "[$Phase] NSIS uninstaller returned exit code $exitCode."
    }

    Wait-NoLagServiceRemoved -Phase $Phase
    if (Test-Path -LiteralPath $InstallRoot) {
        throw "[$Phase] NSIS left the install directory behind: $InstallRoot"
    }
    if (@(Get-NoLagArpEntries).Count -ne 0) {
        throw "[$Phase] NSIS left a NoLag Apps & Features entry behind."
    }
    if (Test-RegistryKeyExists 'SOFTWARE\NoLag') {
        throw "[$Phase] NSIS left HKLM\SOFTWARE\NoLag behind."
    }

    # WinDivert may be shared. Fail only if its service ImagePath still points
    # inside this removed NoLag directory; do not remove another product's service.
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine,
        [Microsoft.Win32.RegistryView]::Registry64
    )
    try {
        $key = $base.OpenSubKey('SYSTEM\CurrentControlSet\Services\WinDivert', $false)
        if ($null -ne $key) {
            try {
                $imagePath = [string]$key.GetValue('ImagePath')
                $imagePath = $imagePath.Trim().Trim('"')
                $imagePath = $imagePath -replace '^\\\?\?\\', ''
                $imagePath = $imagePath -replace '^\\\\\?\\', ''
                if ($imagePath -and [System.IO.Path]::IsPathRooted($imagePath)) {
                    $resolved = [System.IO.Path]::GetFullPath($imagePath)
                    $prefix = $InstallRoot.TrimEnd('\') + '\'
                    if ($resolved.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
                        throw "[$Phase] WinDivert service still points into the removed NoLag installation: $resolved"
                    }
                }
            }
            finally {
                $key.Dispose()
            }
        }
    }
    finally {
        $base.Dispose()
    }

    Write-Host "[$Phase] PASS: service, files, Apps & Features entry, and NoLag machine key were removed."
}

try {
    Write-Host "NSIS lifecycle runner: $env:COMPUTERNAME"
    Write-Host "Previous installer: $PreviousInstallerPath"
    Write-Host "Current installer: $InstallerPath"

    if (Test-Path -LiteralPath $InstallRoot) {
        throw "Unexpected pre-existing install directory on clean runner: $InstallRoot"
    }
    if ($null -ne (Get-ScmService)) {
        throw 'Unexpected pre-existing NoLagNetworkService on clean runner.'
    }
    if (@(Get-NoLagArpEntries).Count -ne 0) {
        throw 'Unexpected pre-existing NoLag Apps & Features registration.'
    }
    if (Test-RegistryKeyExists 'SOFTWARE\NoLag') {
        throw 'Unexpected pre-existing HKLM\SOFTWARE\NoLag key.'
    }

    Invoke-NoLagInstaller -Path $PreviousInstallerPath -Phase 'previous-version-fresh-install'
    Test-NoLagInstalled -Phase 'previous-version-fresh-install'

    Invoke-NoLagInstaller -Path $InstallerPath -Phase 'major-upgrade-0.1.0-to-0.1.1'
    Test-NoLagInstalled -Phase 'major-upgrade-0.1.0-to-0.1.1'

    # NSIS has no MSI-style Repair action. Re-running the same package exercises
    # the supported idempotent reinstall path and the service/driver recovery hooks.
    Invoke-NoLagInstaller -Path $InstallerPath -Phase 'same-version-reinstall'
    Test-NoLagInstalled -Phase 'same-version-reinstall'

    Invoke-NoLagUninstall -Phase 'final-uninstall'

    Invoke-NoLagInstaller -Path $InstallerPath -Phase 'clean-reinstall'
    Test-NoLagInstalled -Phase 'clean-reinstall'
    Invoke-NoLagUninstall -Phase 'final-clean-reinstall-uninstall'

    Write-Host 'PASS: previous-version install, 0.1.0-to-0.1.1 upgrade, same-version reinstall, uninstall, clean reinstall, and final uninstall.'
}
finally {
    # Best-effort cleanup protects the ephemeral runner. The main flow still
    # fails above if a required uninstall or verification step did not pass.
    try {
        if (Test-Path -LiteralPath $Uninstaller -PathType Leaf) {
            $cleanupExitCode = Invoke-NoLagInstallerProcess -Path $Uninstaller -Phase 'best-effort-final-cleanup' -TimeoutSeconds 30
            if ($cleanupExitCode -ne 0) {
                Write-Warning "Best-effort final cleanup returned exit code $cleanupExitCode."
            }
        }
    }
    catch {
        Write-Warning "Best-effort runner cleanup failed: $($_.Exception.Message)"
    }
    Stop-Transcript | Out-Null
}
