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
$DriverDll = Join-Path $InstallRoot 'drivers\WinDivert.dll'
$DriverSys = Join-Path $InstallRoot 'drivers\WinDivert64.sys'
$ServiceExe = Join-Path $InstallRoot 'nolag-service.exe'
$DesktopExe = Join-Path $InstallRoot 'nolag-desktop.exe'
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
            $entries = foreach ($name in $uninstall.GetSubKeyNames()) {
                $key = $uninstall.OpenSubKey($name, $false)
                if ($null -eq $key) { continue }
                try {
                    $displayName = [string]$key.GetValue('DisplayName')
                    if ($displayName -match '^(?i)NoLag(?:\s|$)') {
                        [pscustomobject]@{
                            Key = $name
                            DisplayName = $displayName
                            UninstallString = [string]$key.GetValue('UninstallString')
                        }
                    }
                }
                finally { $key.Dispose() }
            }
            return @($entries)
        }
        finally { $uninstall.Dispose() }
    }
    finally { $base.Dispose() }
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
    finally { $base.Dispose() }
}

function Get-ScmService {
    Get-CimInstance -ClassName Win32_Service -Filter ("Name='" + $ServiceName + "'") -ErrorAction SilentlyContinue
}

function Wait-NoLagServiceRunning {
    param([string]$Phase)
    $deadline = [DateTime]::UtcNow.AddSeconds(60)
    do {
        $service = Get-ScmService
        if ($null -ne $service -and $service.State -eq 'Running') {
            if ($service.StartMode -ne 'Auto') {
                throw "[$Phase] NoLag service is running but its startup mode is $($service.StartMode), not Auto."
            }
            if ($service.StartName -notmatch '^(?:LocalSystem|NT AUTHORITY\\SYSTEM)
                throw "[$Phase] NoLag service is running under unexpected account $($service.StartName)."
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
    param([string]$Phase)
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    do {
        $service = Get-ScmService
        if ($null -eq $service) { return }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)
    throw "[$Phase] NoLagNetworkService is still registered."
}

function Invoke-NoLagInstaller {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Phase
    )
    Write-Host "[$Phase] Running per-machine NSIS installer: $Path"
    $process = Start-Process -FilePath $Path -ArgumentList '/S' -PassThru -Wait
    try {
        $process.Refresh()
        if ($process.ExitCode -ne 0) {
            throw "[$Phase] NSIS installer returned exit code $($process.ExitCode)."
        }
    }
    finally { $process.Dispose() }
    Write-Host "[$Phase] NSIS installer exited successfully."
}

function Test-NoLagInstalled {
    param([Parameter(Mandatory = $true)][string]$Phase)

    if (-not (Test-Path -LiteralPath $InstallRoot -PathType Container)) {
        throw "[$Phase] Installation directory is missing: $InstallRoot"
    }
    foreach ($file in @($DesktopExe, $ServiceExe, $DriverDll, $DriverSys, $Uninstaller,
                        (Join-Path $InstallRoot 'windivert-manifest.json'),
                        (Join-Path $InstallRoot 'third_party\WinDivert-LICENSE.txt'),
                        (Join-Path $InstallRoot 'third_party\WinDivert-2.2.2-Source.zip'))) {
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
            throw "[$Phase] Required installed file is missing: $file"
        }
    }

    $service = Wait-NoLagServiceRunning -Phase $Phase
    $servicePath = [string]$service.PathName
    if ($servicePath -notmatch [regex]::Escape($ServiceExe)) {
        throw "[$Phase] SCM service ImagePath does not point to this NoLag installation: $servicePath"
    }

    $dllHash = (Get-FileHash -LiteralPath $DriverDll -Algorithm SHA256).Hash.ToLowerInvariant()
    $sysHash = (Get-FileHash -LiteralPath $DriverSys -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($dllHash -ne $ExpectedDllSha256) { throw "[$Phase] WinDivert DLL hash mismatch: $dllHash" }
    if ($sysHash -ne $ExpectedSysSha256) { throw "[$Phase] WinDivert SYS hash mismatch: $sysHash" }

    $signature = Get-AuthenticodeSignature -FilePath $DriverSys
    if ($signature.Status -ne [System.Management.Automation.SignatureStatus]::Valid -or
        $null -eq $signature.SignerCertificate -or
        $signature.SignerCertificate.Thumbprint -ne $ExpectedSignerThumbprint) {
        throw "[$Phase] WinDivert kernel driver Authenticode signature or signer thumbprint is invalid."
    }

    $arp = @(Get-NoLagArpEntries)
    if ($arp.Count -ne 1) {
        throw "[$Phase] Expected one NoLag Apps & Features registration; found $($arp.Count)."
    }
    if (-not (Test-RegistryKeyExists 'SOFTWARE\NoLag')) {
        throw "[$Phase] HKLM\SOFTWARE\NoLag was not created."
    }

    Write-Host "[$Phase] PASS: desktop/service/drivers exist, service is Auto + LocalSystem + Running, driver hashes/signature match, one Apps & Features entry exists."
}

function Invoke-NoLagUninstall {
    param([Parameter(Mandatory = $true)][string]$Phase)
    if (-not (Test-Path -LiteralPath $Uninstaller -PathType Leaf)) {
        throw "[$Phase] NSIS uninstaller is missing: $Uninstaller"
    }

    Write-Host "[$Phase] Running NSIS uninstaller silently."
    $process = Start-Process -FilePath $Uninstaller -ArgumentList '/S' -PassThru -Wait
    try {
        $process.Refresh()
        if ($process.ExitCode -ne 0) {
            throw "[$Phase] NSIS uninstaller returned exit code $($process.ExitCode)."
        }
    }
    finally { $process.Dispose() }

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

    # WinDivert's service may be shared. Fail only when its configured image
    # still points inside the removed NoLag installation, not when another
    # product has registered a service with the same name.
    $driverKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine,
        [Microsoft.Win32.RegistryView]::Registry64
    )
    try {
        $key = $driverKey.OpenSubKey('SYSTEM\CurrentControlSet\Services\WinDivert', $false)
        if ($null -ne $key) {
            try {
                $imagePath = [string]$key.GetValue('ImagePath')
                $imagePath = $imagePath.Trim().Trim('"')
                $imagePath = $imagePath -replace '^\\\?\?\\', ''
                $imagePath = $imagePath -replace '^\\\\\?\\', ''
                if ($imagePath -and [System.IO.Path]::IsPathRooted($imagePath)) {
                    $resolved = [System.IO.Path]::GetFullPath($imagePath)
                    if ($resolved.StartsWith($InstallRoot.TrimEnd('\') + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
                        throw "[$Phase] WinDivert service still points into the removed NoLag install: $resolved"
                    }
                }
            }
            finally { $key.Dispose() }
        }
    }
    finally { $driverKey.Dispose() }

    Write-Host "[$Phase] PASS: service, application files, ARP registration, and NoLag machine key are removed."
}

try {
    Write-Host "NSIS lifecycle runner: $env:COMPUTERNAME"
    Write-Host "Previous installer: $PreviousInstallerPath"
    Write-Host "Current installer: $InstallerPath"

    if (Test-Path -LiteralPath $InstallRoot) {
        throw "Unexpected pre-existing NoLag install directory on clean runner: $InstallRoot"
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

    # Install the previous, proven version, then upgrade it to the current
    # 0.1.1 package. This exercises the locked-driver marker path.
    Invoke-NoLagInstaller -Path $PreviousInstallerPath -Phase 'previous-version-fresh-install'
    Test-NoLagInstalled -Phase 'previous-version-fresh-install'

    Invoke-NoLagInstaller -Path $InstallerPath -Phase 'major-upgrade-0.1.0-to-0.1.1'
    Test-NoLagInstalled -Phase 'major-upgrade-0.1.0-to-0.1.1'

    # NSIS has no MSI-style Repair operation. Running the same installer again
    # is the supported idempotent maintenance/reinstall path; service/driver
    # recovery hooks must safely stop and restore the running service.
    Invoke-NoLagInstaller -Path $InstallerPath -Phase 'same-version-reinstall'
    Test-NoLagInstalled -Phase 'same-version-reinstall'

    Invoke-NoLagUninstall -Phase 'final-uninstall'

    Invoke-NoLagInstaller -Path $InstallerPath -Phase 'clean-reinstall'
    Test-NoLagInstalled -Phase 'clean-reinstall'
    Invoke-NoLagUninstall -Phase 'final-clean-reinstall-uninstall'

    Write-Host 'PASS: NSIS previous-version install, 0.1.1 upgrade, same-version reinstall, uninstall, clean reinstall, and final uninstall.'
}
finally {
    try {
        if (Test-Path -LiteralPath $Uninstaller -PathType Leaf) {
            $cleanup = Start-Process -FilePath $Uninstaller -ArgumentList '/S' -PassThru -Wait
            $cleanup.Dispose()
        }
    }
    catch {
        Write-Warning "Best-effort runner cleanup failed: $($_.Exception.Message)"
    }
    Stop-Transcript | Out-Null
}
) {
                throw "[$Phase] NoLag service is running under unexpected account $($service.StartName)."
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
    param([string]$Phase)
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    do {
        $service = Get-ScmService
        if ($null -eq $service) { return }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)
    throw "[$Phase] NoLagNetworkService is still registered."
}

function Invoke-NoLagInstaller {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Phase
    )
    Write-Host "[$Phase] Running per-machine NSIS installer: $Path"
    $process = Start-Process -FilePath $Path -ArgumentList '/S' -PassThru -Wait
    try {
        $process.Refresh()
        if ($process.ExitCode -ne 0) {
            throw "[$Phase] NSIS installer returned exit code $($process.ExitCode)."
        }
    }
    finally { $process.Dispose() }
    Write-Host "[$Phase] NSIS installer exited successfully."
}

function Test-NoLagInstalled {
    param([Parameter(Mandatory = $true)][string]$Phase)

    if (-not (Test-Path -LiteralPath $InstallRoot -PathType Container)) {
        throw "[$Phase] Installation directory is missing: $InstallRoot"
    }
    foreach ($file in @($DesktopExe, $ServiceExe, $DriverDll, $DriverSys, $Uninstaller,
                        (Join-Path $InstallRoot 'windivert-manifest.json'),
                        (Join-Path $InstallRoot 'third_party\WinDivert-LICENSE.txt'),
                        (Join-Path $InstallRoot 'third_party\WinDivert-2.2.2-Source.zip'))) {
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
            throw "[$Phase] Required installed file is missing: $file"
        }
    }

    $service = Wait-NoLagServiceRunning -Phase $Phase
    $servicePath = [string]$service.PathName
    if ($servicePath -notmatch [regex]::Escape($ServiceExe)) {
        throw "[$Phase] SCM service ImagePath does not point to this NoLag installation: $servicePath"
    }

    $dllHash = (Get-FileHash -LiteralPath $DriverDll -Algorithm SHA256).Hash.ToLowerInvariant()
    $sysHash = (Get-FileHash -LiteralPath $DriverSys -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($dllHash -ne $ExpectedDllSha256) { throw "[$Phase] WinDivert DLL hash mismatch: $dllHash" }
    if ($sysHash -ne $ExpectedSysSha256) { throw "[$Phase] WinDivert SYS hash mismatch: $sysHash" }

    $signature = Get-AuthenticodeSignature -FilePath $DriverSys
    if ($signature.Status -ne [System.Management.Automation.SignatureStatus]::Valid -or
        $null -eq $signature.SignerCertificate -or
        $signature.SignerCertificate.Thumbprint -ne $ExpectedSignerThumbprint) {
        throw "[$Phase] WinDivert kernel driver Authenticode signature or signer thumbprint is invalid."
    }

    $arp = @(Get-NoLagArpEntries)
    if ($arp.Count -ne 1) {
        throw "[$Phase] Expected one NoLag Apps & Features registration; found $($arp.Count)."
    }
    if (-not (Test-RegistryKeyExists 'SOFTWARE\NoLag')) {
        throw "[$Phase] HKLM\SOFTWARE\NoLag was not created."
    }

    Write-Host "[$Phase] PASS: desktop/service/drivers exist, service is Auto + LocalSystem + Running, driver hashes/signature match, one Apps & Features entry exists."
}

function Invoke-NoLagUninstall {
    param([Parameter(Mandatory = $true)][string]$Phase)
    if (-not (Test-Path -LiteralPath $Uninstaller -PathType Leaf)) {
        throw "[$Phase] NSIS uninstaller is missing: $Uninstaller"
    }

    Write-Host "[$Phase] Running NSIS uninstaller silently."
    $process = Start-Process -FilePath $Uninstaller -ArgumentList '/S' -PassThru -Wait
    try {
        $process.Refresh()
        if ($process.ExitCode -ne 0) {
            throw "[$Phase] NSIS uninstaller returned exit code $($process.ExitCode)."
        }
    }
    finally { $process.Dispose() }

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

    # WinDivert's service may be shared. Fail only when its configured image
    # still points inside the removed NoLag installation, not when another
    # product has registered a service with the same name.
    $driverKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine,
        [Microsoft.Win32.RegistryView]::Registry64
    )
    try {
        $key = $driverKey.OpenSubKey('SYSTEM\CurrentControlSet\Services\WinDivert', $false)
        if ($null -ne $key) {
            try {
                $imagePath = [string]$key.GetValue('ImagePath')
                $imagePath = $imagePath.Trim().Trim('"')
                $imagePath = $imagePath -replace '^\\\?\?\\', ''
                $imagePath = $imagePath -replace '^\\\\\?\\', ''
                if ($imagePath -and [System.IO.Path]::IsPathRooted($imagePath)) {
                    $resolved = [System.IO.Path]::GetFullPath($imagePath)
                    if ($resolved.StartsWith($InstallRoot.TrimEnd('\') + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
                        throw "[$Phase] WinDivert service still points into the removed NoLag install: $resolved"
                    }
                }
            }
            finally { $key.Dispose() }
        }
    }
    finally { $driverKey.Dispose() }

    Write-Host "[$Phase] PASS: service, application files, ARP registration, and NoLag machine key are removed."
}

try {
    Write-Host "NSIS lifecycle runner: $env:COMPUTERNAME"
    Write-Host "Previous installer: $PreviousInstallerPath"
    Write-Host "Current installer: $InstallerPath"

    if (Test-Path -LiteralPath $InstallRoot) {
        throw "Unexpected pre-existing NoLag install directory on clean runner: $InstallRoot"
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

    # Install the previous, proven version, then upgrade it to the current
    # 0.1.1 package. This exercises the locked-driver marker path.
    Invoke-NoLagInstaller -Path $PreviousInstallerPath -Phase 'previous-version-fresh-install'
    Test-NoLagInstalled -Phase 'previous-version-fresh-install'

    Invoke-NoLagInstaller -Path $InstallerPath -Phase 'major-upgrade-0.1.0-to-0.1.1'
    Test-NoLagInstalled -Phase 'major-upgrade-0.1.0-to-0.1.1'

    # NSIS has no MSI-style Repair operation. Running the same installer again
    # is the supported idempotent maintenance/reinstall path; service/driver
    # recovery hooks must safely stop and restore the running service.
    Invoke-NoLagInstaller -Path $InstallerPath -Phase 'same-version-reinstall'
    Test-NoLagInstalled -Phase 'same-version-reinstall'

    Invoke-NoLagUninstall -Phase 'final-uninstall'

    Invoke-NoLagInstaller -Path $InstallerPath -Phase 'clean-reinstall'
    Test-NoLagInstalled -Phase 'clean-reinstall'
    Invoke-NoLagUninstall -Phase 'final-clean-reinstall-uninstall'

    Write-Host 'PASS: NSIS previous-version install, 0.1.1 upgrade, same-version reinstall, uninstall, clean reinstall, and final uninstall.'
}
finally {
    try {
        if (Test-Path -LiteralPath $Uninstaller -PathType Leaf) {
            $cleanup = Start-Process -FilePath $Uninstaller -ArgumentList '/S' -PassThru -Wait
            $cleanup.Dispose()
        }
    }
    catch {
        Write-Warning "Best-effort runner cleanup failed: $($_.Exception.Message)"
    }
    Stop-Transcript | Out-Null
}
