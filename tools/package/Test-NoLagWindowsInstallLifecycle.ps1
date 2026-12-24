#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$InstallerPath
)

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') {
    throw 'The NoLag MSI lifecycle test must run on Windows.'
}

$script:InstallerPath = (Resolve-Path -LiteralPath $InstallerPath).Path
if ([System.IO.Path]::GetExtension($script:InstallerPath) -ne '.msi') {
    throw "Expected a standard Windows Installer package (.msi): $script:InstallerPath"
}

$script:InstallRoot = Join-Path $env:ProgramFiles 'NoLag'
$script:DesktopExe = Join-Path $script:InstallRoot 'nolag-desktop.exe'
$script:ServiceExe = Join-Path $script:InstallRoot 'nolag-service.exe'
$script:DriverDll = Join-Path $script:InstallRoot 'drivers\WinDivert.dll'
$script:DriverSys = Join-Path $script:InstallRoot 'drivers\WinDivert64.sys'
$script:Manifest = Join-Path $script:InstallRoot 'windivert-manifest.json'
$script:License = Join-Path $script:InstallRoot 'third_party\WinDivert-LICENSE.txt'
$script:ServiceName = 'NoLagNetworkService'
$script:MsiExec = Join-Path $env:SystemRoot 'System32\msiexec.exe'
$script:RegistryBase = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
    [Microsoft.Win32.RegistryHive]::LocalMachine,
    [Microsoft.Win32.RegistryView]::Registry64
)
$script:RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$script:PackagedServiceExe = Join-Path $script:RepoRoot 'apps\desktop\src-tauri\windows\package-resources\nolag-service.exe'
$script:PackagedLicense = Join-Path $script:RepoRoot 'apps\desktop\src-tauri\windows\package-resources\third_party\WinDivert-LICENSE.txt'
if (-not (Test-Path -LiteralPath $script:PackagedServiceExe -PathType Leaf) -or
    -not (Test-Path -LiteralPath $script:PackagedLicense -PathType Leaf)) {
    throw 'The verified service binary/license staging files are required for MSI lifecycle hash checks.'
}
$script:ExpectedServiceSha256 = (Get-FileHash -LiteralPath $script:PackagedServiceExe -Algorithm SHA256).Hash.ToLowerInvariant()
$script:ExpectedLicenseSha256 = (Get-FileHash -LiteralPath $script:PackagedLicense -Algorithm SHA256).Hash.ToLowerInvariant()

function Get-MsiProductCode {
    $installerCom = $null
    $database = $null
    $view = $null
    $record = $null
    try {
        $installerCom = New-Object -ComObject WindowsInstaller.Installer
        $database = $installerCom.OpenDatabase($script:InstallerPath, 0)
        $query = 'SELECT `Value` FROM `Property` WHERE `Property`=''ProductCode'''
        $view = $database.OpenView($query)
        $view.Execute()
        $record = $view.Fetch()
        if ($null -eq $record) {
            throw 'The MSI Property table does not contain ProductCode.'
        }

        $code = [string]$record.StringData(1)
        if ($code -notmatch '^\{[0-9A-Fa-f-]{36}\}$') {
            throw "The MSI ProductCode is invalid: '$code'."
        }
        return $code
    }
    finally {
        foreach ($comObject in @($record, $view, $database, $installerCom)) {
            if ($null -ne $comObject -and [System.Runtime.InteropServices.Marshal]::IsComObject($comObject)) {
                [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($comObject)
            }
        }
    }
}

$script:ProductCode = Get-MsiProductCode
if ([string]::IsNullOrWhiteSpace($script:ProductCode)) {
    throw 'Could not read the MSI ProductCode.'
}
Write-Host "Read MSI ProductCode: $script:ProductCode"

function Get-NoLagArpEntries {
    $paths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    $entries = @()
    foreach ($path in $paths) {
        foreach ($item in @(Get-ItemProperty -Path $path -ErrorAction SilentlyContinue)) {
            $displayName = [string]$item.DisplayName
            $uninstallString = [string]$item.UninstallString
            $matchesName = $displayName.IndexOf('NoLag', [System.StringComparison]::OrdinalIgnoreCase) -ge 0
            $matchesCode = $uninstallString.IndexOf($script:ProductCode, [System.StringComparison]::OrdinalIgnoreCase) -ge 0
            if ($matchesName -or $matchesCode) {
                $entries += [pscustomobject]@{
                    RegistryPath = [string]$item.PSPath
                    DisplayName = $displayName
                    UninstallString = $uninstallString
                    InstallLocation = [string]$item.InstallLocation
                }
            }
        }
    }
    return $entries
}

function Test-RegistryKeyExists {
    param([Parameter(Mandatory = $true)][string]$Path)
    $key = $script:RegistryBase.OpenSubKey($Path, $false)
    if ($null -eq $key) {
        return $false
    }
    $key.Dispose()
    return $true
}


$script:DiagnosticsDirectory = if (-not [string]::IsNullOrWhiteSpace($env:RUNNER_TEMP)) {
    Join-Path $env:RUNNER_TEMP 'NoLag-MSI-Diagnostics'
} else {
    Join-Path $env:TEMP 'NoLag-MSI-Diagnostics'
}
New-Item -ItemType Directory -Path $script:DiagnosticsDirectory -Force | Out-Null
$script:TranscriptPath = Join-Path $script:DiagnosticsDirectory 'lifecycle-transcript.log'
Start-Transcript -LiteralPath $script:TranscriptPath -Force | Out-Null

if (-not ('NoLagRestartManager.NativeMethods' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Text;
using System.Runtime.InteropServices;

namespace NoLagRestartManager {
    [StructLayout(LayoutKind.Sequential)]
    public struct RM_UNIQUE_PROCESS {
        public int dwProcessId;
        public System.Runtime.InteropServices.ComTypes.FILETIME ProcessStartTime;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct RM_PROCESS_INFO {
        public RM_UNIQUE_PROCESS Process;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string strAppName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)]
        public string strServiceShortName;
        public int ApplicationType;
        public uint AppStatus;
        public uint TSSessionId;
        [MarshalAs(UnmanagedType.Bool)]
        public bool bRestartable;
    }

    public static class NativeMethods {
        [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
        public static extern int RmStartSession(out uint pSessionHandle, int dwSessionFlags, StringBuilder strSessionKey);

        [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
        public static extern int RmRegisterResources(
            uint pSessionHandle,
            uint nFiles,
            [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.LPWStr)] string[] rgsFilenames,
            uint nApplications,
            [In] RM_UNIQUE_PROCESS[] rgApplications,
            uint nServices,
            [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.LPWStr)] string[] rgsServiceNames);

        [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
        public static extern int RmGetList(
            uint dwSessionHandle,
            out uint pnProcInfoNeeded,
            ref uint pnProcInfo,
            [In, Out] RM_PROCESS_INFO[] rgAffectedApps,
            ref uint lpdwRebootReasons);

        [DllImport("rstrtmgr.dll")]
        public static extern int RmEndSession(uint pSessionHandle);
    }
}
'@
}

function Get-NoLagRestartManagerLocks {
    param([string[]]$FilePaths)

    $files = @($FilePaths | Where-Object {
        -not [string]::IsNullOrWhiteSpace($_) -and (Test-Path -LiteralPath $_ -PathType Leaf)
    } | Select-Object -Unique | Select-Object -First 1000)

    if ($files.Count -eq 0) { return @() }

    $session = [uint32]0
    $sessionKey = New-Object System.Text.StringBuilder 33
    $startResult = [NoLagRestartManager.NativeMethods]::RmStartSession([ref]$session, 0, $sessionKey)
    if ($startResult -ne 0) {
        return @([pscustomobject]@{ Error = 'RmStartSession'; ErrorCode = $startResult })
    }

    try {
        $registerResult = [NoLagRestartManager.NativeMethods]::RmRegisterResources(
            $session,
            [uint32]$files.Count,
            [string[]]$files,
            [uint32]0,
            $null,
            [uint32]0,
            $null
        )
        if ($registerResult -ne 0) {
            return @([pscustomobject]@{ Error = 'RmRegisterResources'; ErrorCode = $registerResult })
        }

        $needed = [uint32]0
        $count = [uint32]0
        $rebootReasons = [uint32]0
        $result = [NoLagRestartManager.NativeMethods]::RmGetList(
            $session, [ref]$needed, [ref]$count, $null, [ref]$rebootReasons
        )
        if ($result -eq 234 -and $needed -gt 0) {
            $count = $needed
            $affected = New-Object -TypeName 'NoLagRestartManager.RM_PROCESS_INFO[]' -ArgumentList ([int]$count)
            $result = [NoLagRestartManager.NativeMethods]::RmGetList(
                $session, [ref]$needed, [ref]$count, $affected, [ref]$rebootReasons
            )
            if ($result -eq 0) {
                return @($affected | Select-Object -First ([int]$count) | ForEach-Object {
                    [pscustomobject]@{
                        ProcessId = $_.Process.dwProcessId
                        AppName = $_.strAppName
                        ServiceName = $_.strServiceShortName
                        ApplicationType = $_.ApplicationType
                        AppStatus = $_.AppStatus
                        SessionId = $_.TSSessionId
                        Restartable = $_.bRestartable
                    }
                })
            }
        }
        if ($result -eq 0) { return @() }
        return @([pscustomobject]@{
            Error = 'RmGetList'
            ErrorCode = $result
            Needed = $needed
            RebootReasons = $rebootReasons
        })
    }
    finally {
        [void][NoLagRestartManager.NativeMethods]::RmEndSession($session)
    }
}

function Get-NoLagProcessTree {
    param([int[]]$RootProcessIds)

    $all = @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue)
    $known = New-Object 'System.Collections.Generic.HashSet[int]'
    $queue = New-Object 'System.Collections.Generic.Queue[int]'
    foreach ($rootPid in $RootProcessIds) {
        if ($rootPid -gt 0 -and $known.Add([int]$rootPid)) { $queue.Enqueue([int]$rootPid) }
    }
    while ($queue.Count -gt 0) {
        $parent = $queue.Dequeue()
        foreach ($child in $all | Where-Object { [int]$_.ParentProcessId -eq $parent }) {
            if ($known.Add([int]$child.ProcessId)) { $queue.Enqueue([int]$child.ProcessId) }
        }
    }
    return @($all | Where-Object { $known.Contains([int]$_.ProcessId) } | ForEach-Object {
        [pscustomobject]@{
            Name = $_.Name
            ProcessId = [int]$_.ProcessId
            ParentProcessId = [int]$_.ParentProcessId
            ExecutablePath = $_.ExecutablePath
            CommandLine = $_.CommandLine
        }
    })
}

function Get-NoLagProcessSnapshot {
    $all = @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue)
    $rootIds = @($all | Where-Object {
        $_.Name -match '(?i)^nolag-(desktop|service)\.exe

        [Parameter(Mandatory = $true)]
        [string]$Phase,

        [ValidateRange(60, 900)]
        [int]$TimeoutSeconds = 600
    )

    $safePhase = $Phase -replace '[^A-Za-z0-9-]', '-'
    $logPath = Join-Path $env:TEMP "NoLag-MSI-$safePhase.log"
    if (Test-Path -LiteralPath $logPath) {
        Remove-Item -LiteralPath $logPath -Force
    }
    $quotedLog = '"' + $logPath + '"'

    switch ($Operation) {
        'Install' {
            $arguments = '/i "' + $script:InstallerPath + '" /qn /norestart INSTALLDIR="' + $script:InstallRoot + '" /l*v ' + $quotedLog
        }
        'Repair' {
            $arguments = '/i "' + $script:InstallerPath + '" /qn /norestart REINSTALL=ALL REINSTALLMODE=amus INSTALLDIR="' + $script:InstallRoot + '" /l*v ' + $quotedLog
        }
        'Uninstall' {
            $arguments = '/x ' + $script:ProductCode + ' /qn /norestart /l*v ' + $quotedLog
        }
    }

    Write-Host "[$Phase] msiexec.exe $arguments"
    $process = Start-Process -FilePath $script:MsiExec -ArgumentList $arguments -PassThru
    try {
        if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
            try {
                $process.Kill()
            } catch {
            }
            throw "[$Phase] Windows Installer exceeded $TimeoutSeconds seconds."
        }

        $process.Refresh()
        if ($process.ExitCode -notin @(0, 3010)) {
            if (Test-Path -LiteralPath $logPath) {
                Write-Host "---- MSI log: $logPath ----"
                Get-Content -LiteralPath $logPath -Tail 120 | ForEach-Object { Write-Host ([string]$_) }
                Write-Host '---- End MSI log ----'
            }
            throw "[$Phase] msiexec returned exit code $($process.ExitCode)."
        }
        if ($process.ExitCode -eq 3010) {
            throw "[$Phase] Windows Installer requires a reboot; the unattended lifecycle test cannot continue."
        }
        Write-Host "[$Phase] Windows Installer completed successfully."
    }
    finally {
        $process.Dispose()
    }
}

function Wait-NoLagServiceRunning {
    param([Parameter(Mandatory = $true)][string]$Phase)

    $deadline = [DateTime]::UtcNow.AddSeconds(60)
    $last = $null
    do {
        $last = Get-CimInstance -ClassName Win32_Service -Filter "Name='$script:ServiceName'" -ErrorAction SilentlyContinue
        if ($null -ne $last -and $last.State -eq 'Running') {
            Write-Host "[$Phase] Service is running as $($last.StartName)."
            return
        }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)

    if ($null -eq $last) {
        throw "[$Phase] $script:ServiceName was not registered."
    }
    throw "[$Phase] Service did not reach Running state. State=$($last.State), start=$($last.StartMode), exit=$($last.ExitCode), path=$($last.PathName)."
}

function Stop-NoLagDesktopProcess {
    param([Parameter(Mandatory = $true)][System.Diagnostics.Process]$Process)

    $rootPid = [int]$Process.Id
    $beforeTree = @(Get-NoLagProcessTree -RootProcessIds @($rootPid))
    $treePath = Join-Path $script:DiagnosticsDirectory "desktop-process-tree-$rootPid.json"
    $beforeTree | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $treePath -Encoding UTF8
    Write-Host "Desktop process tree before close saved: $treePath"

    $closedGracefully = $false
    try {
        $closedGracefully = $Process.CloseMainWindow()
    } catch {
        Write-Warning "CloseMainWindow failed for NoLag desktop PID $rootPid: $($_.Exception.Message)"
    }

    if ($closedGracefully) {
        Write-Host "Requested a graceful WM_CLOSE for NoLag desktop PID $rootPid."
        [void]$Process.WaitForExit(20000)
    } else {
        Write-Host "NoLag desktop PID $rootPid has no closable main window; waiting briefly for natural shutdown."
        [void]$Process.WaitForExit(5000)
    }

    $Process.Refresh()
    if (-not $Process.HasExited) {
        Write-Warning "NoLag desktop PID $rootPid did not exit gracefully; terminating only its process tree as test cleanup."
        $taskkill = Join-Path $env:SystemRoot 'System32\taskkill.exe'
        if (Test-Path -LiteralPath $taskkill -PathType Leaf) {
            & $taskkill /PID $rootPid /T /F 2>&1 | ForEach-Object { Write-Host $_ }
        } else {
            Stop-Process -Id $rootPid -Force -ErrorAction SilentlyContinue
        }
        [void]$Process.WaitForExit(10000)
    }

    $descendantIds = @($beforeTree | Where-Object { $_.ProcessId -ne $rootPid } |
        ForEach-Object { [int]$_.ProcessId })
    $deadline = [DateTime]::UtcNow.AddSeconds(10)
    do {
        $alive = @($descendantIds | Where-Object {
            Get-Process -Id $_ -ErrorAction SilentlyContinue
        })
        if ($alive.Count -eq 0) { break }
        Start-Sleep -Milliseconds 250
    } while ([DateTime]::UtcNow -lt $deadline)

    if ($alive.Count -gt 0) {
        Write-Warning "NoLag-owned child processes remained after desktop exit: $($alive -join ', '). Terminating those captured descendants."
        foreach ($childPid in $alive) {
            $taskkill = Join-Path $env:SystemRoot 'System32\taskkill.exe'
            if (Test-Path -LiteralPath $taskkill -PathType Leaf) {
                & $taskkill /PID $childPid /T /F 2>&1 | ForEach-Object { Write-Host $_ }
            } else {
                Stop-Process -Id $childPid -Force -ErrorAction SilentlyContinue
            }
        }
    }

    $remaining = @($beforeTree | ForEach-Object { [int]$_.ProcessId } | Where-Object {
        Get-Process -Id $_ -ErrorAction SilentlyContinue
    })
    if ($remaining.Count -gt 0) {
        throw "NoLag desktop or child processes remain after cleanup: $($remaining -join ', ')."
    }
    Write-Host "NoLag desktop PID $rootPid and all captured descendants are closed."
}

function Test-NoLagInstalled {
    param([Parameter(Mandatory = $true)][string]$Phase)

    foreach ($file in @(
        $script:DesktopExe,
        $script:ServiceExe,
        $script:DriverDll,
        $script:DriverSys,
        $script:Manifest,
        $script:License
    )) {
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
            throw "[$Phase] MSI-installed file is missing: $file"
        }
    }

    $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$script:ServiceName'" -ErrorAction Stop
    if ($null -eq $service) {
        throw "[$Phase] MSI did not register $script:ServiceName."
    }
    if ($service.State -ne 'Running' -or $service.StartMode -ne 'Auto' -or $service.StartName -ne 'LocalSystem') {
        throw "[$Phase] Unexpected service configuration: state=$($service.State), start=$($service.StartMode), account=$($service.StartName)."
    }
    if ($service.PathName -notmatch [regex]::Escape($script:ServiceExe)) {
        throw "[$Phase] Service executable path is incorrect: $($service.PathName)"
    }

    $settingsKey = $script:RegistryBase.OpenSubKey('SOFTWARE\NoLag', $false)
    if ($null -eq $settingsKey) {
        throw "[$Phase] MSI-created HKLM\SOFTWARE\NoLag marker key is missing."
    }
    try {
        if ([string]$settingsKey.GetValue('InstallSource') -ne 'WindowsInstaller') {
            throw "[$Phase] MSI InstallSource marker is missing."
        }
    }
    finally {
        $settingsKey.Dispose()
    }

    $arpEntries = @(Get-NoLagArpEntries)
    if ($arpEntries.Count -eq 0) {
        throw "[$Phase] MSI installed files and service but did not create a NoLag Apps & Features registration."
    }
    $arpEntries | Format-List | Out-String | Write-Host

    $dllHash = (Get-FileHash -LiteralPath $script:DriverDll -Algorithm SHA256).Hash.ToLowerInvariant()
    $sysHash = (Get-FileHash -LiteralPath $script:DriverSys -Algorithm SHA256).Hash.ToLowerInvariant()
    $serviceHash = (Get-FileHash -LiteralPath $script:ServiceExe -Algorithm SHA256).Hash.ToLowerInvariant()
    $licenseHash = (Get-FileHash -LiteralPath $script:License -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($dllHash -ne 'c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2' -or
        $sysHash -ne '8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2' -or
        $serviceHash -ne $script:ExpectedServiceSha256 -or
        $licenseHash -ne $script:ExpectedLicenseSha256) {
        throw "[$Phase] Installed service/WinDivert/resource hashes do not match the exact staged package."
    }

    Write-Host "[$Phase] MSI files, service/driver/resource hashes, LocalSystem service, machine marker, and Apps & Features registration verified."
    $app = Start-Process -FilePath $script:DesktopExe -PassThru
    try {
        Start-Sleep -Seconds 8
        $app.Refresh()
        if ($app.HasExited) {
            throw "[$Phase] Desktop exited during startup (exit code $($app.ExitCode))."
        }
        Write-Host "[$Phase] Desktop startup smoke passed (PID $($app.Id))."
    }
    finally {
        try {
            $app.Refresh()
            if (-not $app.HasExited) {
                Stop-NoLagDesktopProcess -Process $app
            }
        }
        finally {
            $app.Dispose()
        }
    }
}

function Test-NoLagUninstalled {
    param([Parameter(Mandatory = $true)][string]$Phase)

    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    $service = $null
    do {
        $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$script:ServiceName'" -ErrorAction SilentlyContinue
        if ($null -eq $service) {
            break
        }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)

    if ($null -ne $service) {
        throw "[$Phase] MSI left $script:ServiceName registered."
    }
    foreach ($file in @(
        $script:DesktopExe,
        $script:ServiceExe,
        $script:DriverDll,
        $script:DriverSys,
        $script:Manifest,
        $script:License
    )) {
        if (Test-Path -LiteralPath $file) {
            throw "[$Phase] MSI left an installed file behind: $file"
        }
    }
    if (@(Get-NoLagArpEntries).Count -gt 0) {
        throw "[$Phase] MSI left a NoLag Apps & Features registration behind."
    }
    if (Test-RegistryKeyExists 'SOFTWARE\NoLag') {
        throw "[$Phase] MSI left the NoLag machine settings key behind."
    }
    Write-Host "[$Phase] Service, application files, MSI registration, and machine marker were removed."
}

try {
    if (Test-Path -LiteralPath $script:InstallRoot) {
        throw "Unexpected pre-existing install directory on the clean runner: $script:InstallRoot"
    }
    if ($null -ne (Get-Service -Name $script:ServiceName -ErrorAction SilentlyContinue)) {
        throw "Unexpected pre-existing service on the clean runner: $script:ServiceName"
    }
    if (@(Get-NoLagArpEntries).Count -gt 0) {
        throw 'Unexpected pre-existing NoLag Apps & Features registration.'
    }
    if (Test-RegistryKeyExists 'SOFTWARE\NoLag') {
        throw 'Unexpected pre-existing NoLag machine settings key.'
    }

    Write-Host "Testing native MSI ProductCode $script:ProductCode"
    Write-Host "Expected NoLag service SHA-256: $script:ExpectedServiceSha256"
    Write-Host "Expected WinDivert license SHA-256: $script:ExpectedLicenseSha256"

    Invoke-Msi -Operation Install -Phase 'fresh-install'
    Wait-NoLagServiceRunning -Phase 'fresh-install'
    Test-NoLagInstalled -Phase 'fresh-install'

    # A missing file that is the KeyPath of a non-service MSI component forces
    # normal resiliency repair without forcing replacements of every service and
    # driver binary. This proves omus does real work rather than skipping repair.
    if (-not (Test-Path -LiteralPath $script:License -PathType Leaf)) {
        throw 'Fresh install did not place the NoLag third-party license resource.'
    }
    Remove-Item -LiteralPath $script:License -Force
    if (Test-Path -LiteralPath $script:License) {
        throw 'Could not remove the non-service MSI license resource before normal repair.'
    }
    Write-Host "[normal-repair-missing-license] Deliberately removed non-service component key path: $script:License"
    Invoke-Msi -Operation Repair -Phase 'normal-repair-missing-license'
    Wait-NoLagServiceRunning -Phase 'normal-repair-missing-license'
    Test-NoLagInstalled -Phase 'normal-repair-missing-license'
    $restoredLicenseHash = (Get-FileHash -LiteralPath $script:License -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($restoredLicenseHash -ne $script:ExpectedLicenseSha256) {
        throw 'Normal REINSTALLMODE=omus repair did not restore the exact missing license resource.'
    }
    Write-Host '[normal-repair-missing-license] PASS: missing non-service component key path was restored.'

    # Retain a distinct forced-replacement pass. The verbose MSI log must show
    # StopServices -> InstallFiles -> StartServices, and the service/driver/
    # resource files must finish with the exact staged-package hashes.
    Invoke-Msi -Operation ForceRepair -Phase 'forced-replacement-repair'
    Wait-NoLagServiceRunning -Phase 'forced-replacement-repair'
    Test-NoLagInstalled -Phase 'forced-replacement-repair'

    Invoke-Msi -Operation Uninstall -Phase 'first-uninstall'
    Test-NoLagUninstalled -Phase 'first-uninstall'

    Invoke-Msi -Operation Install -Phase 'clean-reinstall'
    Wait-NoLagServiceRunning -Phase 'clean-reinstall'
    Test-NoLagInstalled -Phase 'clean-reinstall'

    Invoke-Msi -Operation Uninstall -Phase 'final-uninstall'
    Test-NoLagUninstalled -Phase 'final-uninstall'

    Write-Host 'PASS: fresh install, actual omus missing-resource repair, amus forced replacement, uninstall, clean reinstall, and final uninstall all passed.'
}
catch {
    $failure = $_
    Write-Host ''
    Write-Host 'NO LAG MSI LIFECYCLE FAILURE'
    Write-Host "Phase error: $($failure.Exception.GetType().FullName): $($failure.Exception.Message)"
    if (-not [string]::IsNullOrWhiteSpace($failure.ScriptStackTrace)) {
        Write-Host "PowerShell stack: $($failure.ScriptStackTrace)"
    }

    try {
        [void](Save-NoLagInstallerSnapshot -Phase 'failure-final-snapshot')
        $scPath = Join-Path $script:DiagnosticsDirectory 'service-control-on-failure.txt'
        & (Join-Path $env:SystemRoot 'System32\sc.exe') queryex $script:ServiceName 2>&1 |
            Out-File -LiteralPath $scPath -Encoding UTF8
        & (Join-Path $env:SystemRoot 'System32\tasklist.exe') /v /fo csv 2>&1 |
            Out-File -LiteralPath (Join-Path $script:DiagnosticsDirectory 'tasklist-on-failure.csv') -Encoding UTF8
        Write-Host "Complete diagnostic bundle is in $script:DiagnosticsDirectory"
        Get-ChildItem -LiteralPath $script:DiagnosticsDirectory -File |
            ForEach-Object { Write-Host ("Diagnostic: " + $_.Name + " (" + $_.Length + " bytes)") }
    }
    catch {
        Write-Host "Could not collect one or more final diagnostics: $($_.Exception.Message)"
    }

    throw
}
finally {
    try { $script:RegistryBase.Dispose() } catch { }
    try { Stop-Transcript | Out-Null } catch { }
}
 -or
        (-not [string]::IsNullOrWhiteSpace($_.ExecutablePath) -and
         $_.ExecutablePath.StartsWith($script:InstallRoot, [System.StringComparison]::OrdinalIgnoreCase))
    } | ForEach-Object { [int]$_.ProcessId })
    return @(Get-NoLagProcessTree -RootProcessIds $rootIds)
}

function Get-NoLagRebootState {
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine,
        [Microsoft.Win32.RegistryView]::Registry64
    )
    try {
        $sessionManager = $base.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager', $false)
        $pendingRenames = @()
        if ($null -ne $sessionManager) {
            try {
                $pendingRenames = @($sessionManager.GetValue(
                    'PendingFileRenameOperations',
                    $null,
                    [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
                ))
            } finally { $sessionManager.Dispose() }
        }

        $rebootKeys = @(
            'SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
            'SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired',
            'SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\RebootRequired',
            'SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\InProgress'
        )
        $flags = @()
        foreach ($keyPath in $rebootKeys) {
            $key = $base.OpenSubKey($keyPath, $false)
            if ($null -ne $key) {
                $flags += $keyPath
                $key.Dispose()
            }
        }
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
        return [pscustomobject]@{
            PendingFileRenameOperations = @($pendingRenames | ForEach-Object { [string]$_ })
            RebootPendingRegistryKeys = $flags
            LastBootUpTime = if ($null -ne $os) { $os.LastBootUpTime } else { $null }
        }
    }
    finally { $base.Dispose() }
}

function Get-NoLagInstallerFiles {
    if (-not (Test-Path -LiteralPath $script:InstallRoot -PathType Container)) { return @() }
    return @(Get-ChildItem -LiteralPath $script:InstallRoot -File -Recurse -ErrorAction SilentlyContinue |
        Select-Object -ExpandProperty FullName | Select-Object -First 1000)
}

function Save-NoLagInstallerSnapshot {
    param([Parameter(Mandatory = $true)][string]$Phase)

    $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$script:ServiceName'" -ErrorAction SilentlyContinue
    $files = @(Get-NoLagInstallerFiles)
    $snapshot = [pscustomobject]@{
        CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
        Phase = $Phase
        Service = if ($null -ne $service) {
            [pscustomobject]@{
                Name = $service.Name
                State = $service.State
                StartMode = $service.StartMode
                StartName = $service.StartName
                ProcessId = [int]$service.ProcessId
                PathName = $service.PathName
            }
        } else { $null }
        NoLagProcessTree = @(Get-NoLagProcessSnapshot)
        RestartManagerLocks = @(Get-NoLagRestartManagerLocks -FilePaths $files)
        RebootState = Get-NoLagRebootState
        InstalledFiles = $files
    }
    $path = Join-Path $script:DiagnosticsDirectory "$Phase.json"
    $snapshot | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $path -Encoding UTF8
    Write-Host "[$Phase] Full process, Restart Manager, and reboot snapshot saved: $path"
    return $snapshot
}

function Save-NoLagRebootDifference {
    param(
        [Parameter(Mandatory = $true)][string]$Phase,
        [Parameter(Mandatory = $true)]$Before,
        [Parameter(Mandatory = $true)]$After
    )
    $beforeNames = @($Before.PendingFileRenameOperations | ForEach-Object { [string]$_ })
    $afterNames = @($After.PendingFileRenameOperations | ForEach-Object { [string]$_ })
    $diff = [pscustomobject]@{
        Phase = $Phase
        AddedPendingFileRenameOperations = @(Compare-Object -ReferenceObject $beforeNames -DifferenceObject $afterNames |
            Where-Object SideIndicator -eq '=>' | Select-Object -ExpandProperty InputObject)
        RemovedPendingFileRenameOperations = @(Compare-Object -ReferenceObject $beforeNames -DifferenceObject $afterNames |
            Where-Object SideIndicator -eq '<=' | Select-Object -ExpandProperty InputObject)
        RebootKeysBefore = @($Before.RebootPendingRegistryKeys)
        RebootKeysAfter = @($After.RebootPendingRegistryKeys)
        LastBootBefore = $Before.LastBootUpTime
        LastBootAfter = $After.LastBootUpTime
    }
    $path = Join-Path $script:DiagnosticsDirectory "$Phase-reboot-difference.json"
    $diff | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $path -Encoding UTF8
    Write-Host "[$Phase] Pending-reboot difference saved: $path"
}

function Write-NoLagMsiLogAnalysis {
    param([Parameter(Mandatory = $true)][string]$LogPath)

    if (-not (Test-Path -LiteralPath $LogPath -PathType Leaf)) { return }
    $patterns = @(
        'Action start .*: StopServices\.',
        'Action ended .*: StopServices\.',
        'Action start .*: InstallFiles\.',
        'Action ended .*: InstallFiles\.',
        'Action start .*: StartServices\.',
        'Action ended .*: StartServices\.',
        'FilesInUse',
        'ReplacedInUseFiles',
        'Restart Manager',
        'RESTART MANAGER',
        'FileInUse',
        'in use',
        'sharing violation',
        'reboot',
        'Return value 3',
        'Source for file',
        'Copying file',
        'File:'
    )
    $matches = @(Select-String -LiteralPath $LogPath -Pattern $patterns -AllMatches)
    $analysisPath = [System.IO.Path]::ChangeExtension($LogPath, '.analysis.txt')
    $matches | ForEach-Object { $_.Line } | Set-Content -LiteralPath $analysisPath -Encoding UTF8
    Write-Host "MSI action/file-in-use analysis saved: $analysisPath"
}

function Assert-NoLagMsiServiceActionOrder {
    param([Parameter(Mandatory = $true)][string]$LogPath)

    $lines = @(Get-Content -LiteralPath $LogPath)
    $actions = @(
        [pscustomobject]@{ Name = 'StopServices'; Pattern = 'Action start .*: StopServices\.' },
        [pscustomobject]@{ Name = 'InstallFiles'; Pattern = 'Action start .*: InstallFiles\.' },
        [pscustomobject]@{ Name = 'StartServices'; Pattern = 'Action start .*: StartServices\.' }
    )
    $positions = @()
    foreach ($action in $actions) {
        $index = -1
        for ($i = 0; $i -lt $lines.Count; $i++) {
            if ($lines[$i] -match $action.Pattern) { $index = $i; break }
        }
        if ($index -lt 0) { throw "MSI verbose log does not show the $($action.Name) action." }
        $positions += $index
    }
    if (($positions[0] -ge $positions[1]) -or ($positions[1] -ge $positions[2])) {
        throw "MSI action order was not StopServices -> InstallFiles -> StartServices. Log: $LogPath"
    }
    Write-Host "MSI service lifecycle order verified: StopServices -> InstallFiles -> StartServices."
}

function Invoke-Msi {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('Install', 'Repair', 'ForceRepair', 'Uninstall')]
        [string]$Operation,

        [Parameter(Mandatory = $true)]
        [string]$Phase,

        [ValidateRange(60, 900)]
        [int]$TimeoutSeconds = 600
    )

    $safePhase = $Phase -replace '[^A-Za-z0-9-]', '-'
    $logPath = Join-Path $script:DiagnosticsDirectory "NoLag-MSI-$safePhase.log"
    if (Test-Path -LiteralPath $logPath) {
        Remove-Item -LiteralPath $logPath -Force
    }
    $quotedLog = '"' + $logPath + '"'

    switch ($Operation) {
        'Install' {
            $arguments = '/i "' + $script:InstallerPath + '" /qn /norestart INSTALLDIR="' + $script:InstallRoot + '" /l*vx! ' + $quotedLog
        }
        'Repair' {
            # Normal resiliency repair: reinstall missing/older files, not every
            # unchanged binary. The caller deliberately removes a non-service
            # package resource so this is a real repair, not a no-op.
            $arguments = '/i "' + $script:InstallerPath + '" /qn /norestart REINSTALL=ALL REINSTALLMODE=omus INSTALLDIR="' + $script:InstallRoot + '" /l*vx! ' + $quotedLog
        }
        'ForceRepair' {
            # Keep a separate forced-replacement test to prove that the service
            # executable and its dependencies can be replaced after StopServices.
            $arguments = '/i "' + $script:InstallerPath + '" /qn /norestart REINSTALL=ALL REINSTALLMODE=amus INSTALLDIR="' + $script:InstallRoot + '" /l*vx! ' + $quotedLog
        }
        'Uninstall' {
            $arguments = '/x ' + $script:ProductCode + ' /qn /norestart /l*vx! ' + $quotedLog
        }
    }

    $before = Save-NoLagInstallerSnapshot -Phase "$safePhase-before"
    $trace = New-Object System.Collections.Generic.List[object]
    Write-Host "[$Phase] msiexec.exe $arguments"
    $process = Start-Process -FilePath $script:MsiExec -ArgumentList $arguments -PassThru
    $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
    $nextSampleMs = 0
    $timedOut = $false
    try {
        while (-not $process.WaitForExit(250)) {
            if ($stopwatch.ElapsedMilliseconds -ge $nextSampleMs) {
                $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$script:ServiceName'" -ErrorAction SilentlyContinue
                $files = @(Get-NoLagInstallerFiles)
                $trace.Add([pscustomobject]@{
                    CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
                    ElapsedMilliseconds = $stopwatch.ElapsedMilliseconds
                    ServiceState = if ($null -ne $service) { $service.State } else { 'NotRegistered' }
                    ServiceProcessId = if ($null -ne $service) { [int]$service.ProcessId } else { 0 }
                    NoLagProcessTree = @(Get-NoLagProcessSnapshot)
                    RestartManagerLocks = @(Get-NoLagRestartManagerLocks -FilePaths $files)
                    PendingFileRenameOperations = @((Get-NoLagRebootState).PendingFileRenameOperations)
                })
                $nextSampleMs += 500
            }
            if ($stopwatch.Elapsed.TotalSeconds -ge $TimeoutSeconds) {
                $timedOut = $true
                try { $process.Kill() } catch { }
                break
            }
        }

        $process.Refresh()
        $after = Save-NoLagInstallerSnapshot -Phase "$safePhase-after"
        Save-NoLagRebootDifference -Phase $safePhase -Before $before.RebootState -After $after.RebootState
        $tracePath = Join-Path $script:DiagnosticsDirectory "$safePhase-during-msiexec.json"
        $trace | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $tracePath -Encoding UTF8
        Write-Host "[$Phase] In-transaction process/Restart Manager samples saved: $tracePath"
        Write-NoLagMsiLogAnalysis -LogPath $logPath

        if ($timedOut) {
            throw "[$Phase] Windows Installer exceeded $TimeoutSeconds seconds. Complete MSI log and lock samples are retained."
        }
        if ($process.ExitCode -notin @(0, 3010)) {
            throw "[$Phase] msiexec returned exit code $($process.ExitCode). Complete MSI log retained at $logPath."
        }
        if ($process.ExitCode -eq 3010) {
            throw "[$Phase] Windows Installer returned 3010 and requires a reboot. This is a failure, not a pass; complete logs and reboot/lock diagnostics were retained."
        }

        if ($Operation -in @('Repair', 'ForceRepair')) {
            Assert-NoLagMsiServiceActionOrder -LogPath $logPath
        }
        Write-Host "[$Phase] Windows Installer completed successfully (exit code 0)."
    }
    finally {
        $stopwatch.Stop()
        $process.Dispose()
    }
}

function Wait-NoLagServiceRunning {
    param([Parameter(Mandatory = $true)][string]$Phase)

    $deadline = [DateTime]::UtcNow.AddSeconds(60)
    $last = $null
    do {
        $last = Get-CimInstance -ClassName Win32_Service -Filter "Name='$script:ServiceName'" -ErrorAction SilentlyContinue
        if ($null -ne $last -and $last.State -eq 'Running') {
            Write-Host "[$Phase] Service is running as $($last.StartName)."
            return
        }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)

    if ($null -eq $last) {
        throw "[$Phase] $script:ServiceName was not registered."
    }
    throw "[$Phase] Service did not reach Running state. State=$($last.State), start=$($last.StartMode), exit=$($last.ExitCode), path=$($last.PathName)."
}

function Test-NoLagInstalled {
    param([Parameter(Mandatory = $true)][string]$Phase)

    foreach ($file in @(
        $script:DesktopExe,
        $script:ServiceExe,
        $script:DriverDll,
        $script:DriverSys,
        $script:Manifest,
        $script:License
    )) {
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
            throw "[$Phase] MSI-installed file is missing: $file"
        }
    }

    $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$script:ServiceName'" -ErrorAction Stop
    if ($null -eq $service) {
        throw "[$Phase] MSI did not register $script:ServiceName."
    }
    if ($service.State -ne 'Running' -or $service.StartMode -ne 'Auto' -or $service.StartName -ne 'LocalSystem') {
        throw "[$Phase] Unexpected service configuration: state=$($service.State), start=$($service.StartMode), account=$($service.StartName)."
    }
    if ($service.PathName -notmatch [regex]::Escape($script:ServiceExe)) {
        throw "[$Phase] Service executable path is incorrect: $($service.PathName)"
    }

    $settingsKey = $script:RegistryBase.OpenSubKey('SOFTWARE\NoLag', $false)
    if ($null -eq $settingsKey) {
        throw "[$Phase] MSI-created HKLM\SOFTWARE\NoLag marker key is missing."
    }
    try {
        if ([string]$settingsKey.GetValue('InstallSource') -ne 'WindowsInstaller') {
            throw "[$Phase] MSI InstallSource marker is missing."
        }
    }
    finally {
        $settingsKey.Dispose()
    }

    $arpEntries = @(Get-NoLagArpEntries)
    if ($arpEntries.Count -eq 0) {
        throw "[$Phase] MSI installed files and service but did not create a NoLag Apps & Features registration."
    }
    $arpEntries | Format-List | Out-String | Write-Host

    $dllHash = (Get-FileHash -LiteralPath $script:DriverDll -Algorithm SHA256).Hash.ToLowerInvariant()
    $sysHash = (Get-FileHash -LiteralPath $script:DriverSys -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($dllHash -ne 'c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2' -or
        $sysHash -ne '8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2') {
        throw "[$Phase] Installed WinDivert hashes do not match the pinned official package."
    }

    Write-Host "[$Phase] MSI files, hashes, LocalSystem service, machine marker, and Apps & Features registration verified."
    $app = Start-Process -FilePath $script:DesktopExe -PassThru
    try {
        Start-Sleep -Seconds 8
        $app.Refresh()
        if ($app.HasExited) {
            throw "[$Phase] Desktop exited during startup (exit code $($app.ExitCode))."
        }
        Write-Host "[$Phase] Desktop startup smoke passed (PID $($app.Id))."
    }
    finally {
        $app.Refresh()
        if (-not $app.HasExited) {
            Stop-Process -Id $app.Id -Force -ErrorAction SilentlyContinue
            Wait-Process -Id $app.Id -Timeout 10 -ErrorAction SilentlyContinue
        }
        $app.Dispose()
    }
}

function Test-NoLagUninstalled {
    param([Parameter(Mandatory = $true)][string]$Phase)

    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    $service = $null
    do {
        $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$script:ServiceName'" -ErrorAction SilentlyContinue
        if ($null -eq $service) {
            break
        }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)

    if ($null -ne $service) {
        throw "[$Phase] MSI left $script:ServiceName registered."
    }
    foreach ($file in @($script:DesktopExe, $script:ServiceExe, $script:DriverSys)) {
        if (Test-Path -LiteralPath $file) {
            throw "[$Phase] MSI left an installed file behind: $file"
        }
    }
    if (@(Get-NoLagArpEntries).Count -gt 0) {
        throw "[$Phase] MSI left a NoLag Apps & Features registration behind."
    }
    if (Test-RegistryKeyExists 'SOFTWARE\NoLag') {
        throw "[$Phase] MSI left the NoLag machine settings key behind."
    }
    Write-Host "[$Phase] Service, application files, MSI registration, and machine marker were removed."
}

try {
    if (Test-Path -LiteralPath $script:InstallRoot) {
        throw "Unexpected pre-existing install directory on the clean runner: $script:InstallRoot"
    }
    if ($null -ne (Get-Service -Name $script:ServiceName -ErrorAction SilentlyContinue)) {
        throw "Unexpected pre-existing service on the clean runner: $script:ServiceName"
    }
    if (@(Get-NoLagArpEntries).Count -gt 0) {
        throw 'Unexpected pre-existing NoLag Apps & Features registration.'
    }
    if (Test-RegistryKeyExists 'SOFTWARE\NoLag') {
        throw 'Unexpected pre-existing NoLag machine settings key.'
    }

    Write-Host "Testing native MSI ProductCode $script:ProductCode"
    Invoke-Msi -Operation Install -Phase 'fresh-install'
    Wait-NoLagServiceRunning -Phase 'fresh-install'
    Test-NoLagInstalled -Phase 'fresh-install'

    Invoke-Msi -Operation Repair -Phase 'in-place-repair'
    Wait-NoLagServiceRunning -Phase 'in-place-repair'
    Test-NoLagInstalled -Phase 'in-place-repair'

    Invoke-Msi -Operation Uninstall -Phase 'first-uninstall'
    Test-NoLagUninstalled -Phase 'first-uninstall'

    Invoke-Msi -Operation Install -Phase 'clean-reinstall'
    Wait-NoLagServiceRunning -Phase 'clean-reinstall'
    Test-NoLagInstalled -Phase 'clean-reinstall'

    Invoke-Msi -Operation Uninstall -Phase 'second-uninstall'
    Test-NoLagUninstalled -Phase 'second-uninstall'

    Write-Host 'PASS: Windows Installer fresh install, repair, uninstall, clean reinstall, and final removal all passed.'
}
catch {
    $failure = $_
    Write-Host ''
    Write-Host 'NO LAG MSI LIFECYCLE FAILURE'
    Write-Host "Phase error: $($failure.Exception.GetType().FullName): $($failure.Exception.Message)"
    if (-not [string]::IsNullOrWhiteSpace($failure.ScriptStackTrace)) {
        Write-Host "PowerShell stack: $($failure.ScriptStackTrace)"
    }

    try {
        Write-Host '---- Service Control Manager snapshot ----'
        & (Join-Path $env:SystemRoot 'System32\sc.exe') queryex $script:ServiceName 2>&1 |
            ForEach-Object { Write-Host ([string]$_) }
    }
    catch {
        Write-Host "Could not collect service diagnostics: $($_.Exception.Message)"
    }

    foreach ($log in @(Get-ChildItem -LiteralPath $env:TEMP -Filter 'NoLag-MSI-*.log' -File -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 2)) {
        Write-Host "---- Tail of MSI log: $($log.FullName) ----"
        Get-Content -LiteralPath $log.FullName -Tail 100 -ErrorAction SilentlyContinue |
            ForEach-Object { Write-Host ([string]$_) }
        Write-Host '---- End MSI log ----'
    }
    throw
}
finally {
    $script:RegistryBase.Dispose()
}
