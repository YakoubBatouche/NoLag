#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$InstallerPath
)

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'The NoLag MSI lifecycle test must run on Windows.' }
$script:InstallerPath = (Resolve-Path -LiteralPath $InstallerPath).Path
if ([IO.Path]::GetExtension($script:InstallerPath) -ne '.msi') { throw "Expected an MSI: $script:InstallerPath" }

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
    [Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64
)
$script:RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$stagedService = Join-Path $script:RepoRoot 'apps\desktop\src-tauri\windows\package-resources\nolag-service.exe'
$stagedLicense = Join-Path $script:RepoRoot 'apps\desktop\src-tauri\windows\package-resources\third_party\WinDivert-LICENSE.txt'
if (-not (Test-Path -LiteralPath $stagedService -PathType Leaf) -or
    -not (Test-Path -LiteralPath $stagedLicense -PathType Leaf)) {
    throw 'Staged NoLag service/license files are required for hash checks.'
}
$script:ExpectedServiceSha256 = (Get-FileHash -LiteralPath $stagedService -Algorithm SHA256).Hash.ToLowerInvariant()
$script:ExpectedLicenseSha256 = (Get-FileHash -LiteralPath $stagedLicense -Algorithm SHA256).Hash.ToLowerInvariant()
$script:DiagnosticsDirectory = if (-not [string]::IsNullOrWhiteSpace($env:RUNNER_TEMP)) {
    Join-Path $env:RUNNER_TEMP 'NoLag-MSI-Diagnostics'
} else {
    Join-Path $env:TEMP 'NoLag-MSI-Diagnostics'
}
New-Item -ItemType Directory -Path $script:DiagnosticsDirectory -Force | Out-Null
Start-Transcript -LiteralPath (Join-Path $script:DiagnosticsDirectory 'lifecycle-transcript.log') -Force | Out-Null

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
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string strAppName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)] public string strServiceShortName;
        public int ApplicationType;
        public uint AppStatus;
        public uint TSSessionId;
        [MarshalAs(UnmanagedType.Bool)] public bool bRestartable;
    }
    public static class NativeMethods {
        [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
        public static extern int RmStartSession(out uint handle, int flags, StringBuilder key);
        [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
        public static extern int RmRegisterResources(
            uint handle, uint fileCount,
            [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.LPWStr)] string[] files,
            uint appCount, [In] RM_UNIQUE_PROCESS[] apps,
            uint serviceCount,
            [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.LPWStr)] string[] services);
        [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
        public static extern int RmGetList(
            uint handle, out uint needed, ref uint count,
            [In, Out] RM_PROCESS_INFO[] affected, ref uint rebootReasons);
        [DllImport("rstrtmgr.dll")]
        public static extern int RmEndSession(uint handle);
    }
}
'@
}

function Get-MsiProductCode {
    $installer = $null; $database = $null; $view = $null; $record = $null
    try {
        $installer = New-Object -ComObject WindowsInstaller.Installer
        $database = $installer.OpenDatabase($script:InstallerPath, 0)
        $tick = [char]96
        $query = 'SELECT ' + $tick + 'Value' + $tick + ' FROM ' + $tick + 'Property' + $tick +
            ' WHERE ' + $tick + 'Property' + $tick + "='ProductCode'"
        $view = $database.OpenView($query)
        $view.Execute()
        $record = $view.Fetch()
        if ($null -eq $record) { throw 'The MSI Property table does not contain ProductCode.' }
        $code = [string]$record.StringData(1)
        if ($code -notmatch '^\{[0-9A-Fa-f-]{36}\}$') { throw "Invalid MSI ProductCode: '$code'." }
        return $code
    } finally {
        foreach ($obj in @($record, $view, $database, $installer)) {
            if ($null -ne $obj -and [Runtime.InteropServices.Marshal]::IsComObject($obj)) {
                [void][Runtime.InteropServices.Marshal]::ReleaseComObject($obj)
            }
        }
    }
}
$script:ProductCode = Get-MsiProductCode
if ([string]::IsNullOrWhiteSpace($script:ProductCode)) { throw 'Could not read the MSI ProductCode.' }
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
            $name = [string]$item.DisplayName
            $uninstall = [string]$item.UninstallString
            if ($name -match '(?i)NoLag' -or $uninstall.IndexOf($script:ProductCode, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                $entries += [pscustomobject]@{
                    RegistryPath = [string]$item.PSPath
                    DisplayName = $name
                    UninstallString = $uninstall
                    InstallLocation = [string]$item.InstallLocation
                }
            }
        }
    }
    return @($entries)
}

function Test-RegistryKeyExists {
    param([string]$Path)
    $key = $script:RegistryBase.OpenSubKey($Path, $false)
    if ($null -eq $key) { return $false }
    $key.Dispose()
    return $true
}

function Get-NoLagProcessTree {
    param([int[]]$RootProcessIds)
    $all = @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue)
    $seen = New-Object 'System.Collections.Generic.HashSet[int]'
    $queue = New-Object 'System.Collections.Generic.Queue[int]'
    foreach ($root in $RootProcessIds) {
        if ($root -gt 0 -and $seen.Add([int]$root)) { $queue.Enqueue([int]$root) }
    }
    while ($queue.Count -gt 0) {
        $parent = $queue.Dequeue()
        foreach ($child in $all | Where-Object { [int]$_.ParentProcessId -eq $parent }) {
            if ($seen.Add([int]$child.ProcessId)) { $queue.Enqueue([int]$child.ProcessId) }
        }
    }
    return @($all | Where-Object { $seen.Contains([int]$_.ProcessId) } | ForEach-Object {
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
    $roots = @($all | Where-Object {
        $_.Name -match '(?i)^nolag-(desktop|service)\.exe$' -or
        (-not [string]::IsNullOrWhiteSpace($_.ExecutablePath) -and
         $_.ExecutablePath.StartsWith($script:InstallRoot, [StringComparison]::OrdinalIgnoreCase))
    } | ForEach-Object { [int]$_.ProcessId })
    return @(Get-NoLagProcessTree -RootProcessIds $roots)
}

function Get-NoLagRestartManagerLocks {
    param([string[]]$FilePaths)
    $results = New-Object System.Collections.Generic.List[object]
    $files = @($FilePaths | Where-Object {
        -not [string]::IsNullOrWhiteSpace($_) -and (Test-Path -LiteralPath $_ -PathType Leaf)
    } | Select-Object -Unique | Select-Object -First 100)
    foreach ($file in $files) {
        $session = [uint32]0
        $key = New-Object System.Text.StringBuilder 33
        $start = [NoLagRestartManager.NativeMethods]::RmStartSession([ref]$session, 0, $key)
        if ($start -ne 0) {
            $results.Add([pscustomobject]@{ File = $file; Error = 'RmStartSession'; ErrorCode = $start })
            continue
        }
        try {
            $registered = [NoLagRestartManager.NativeMethods]::RmRegisterResources(
                $session, [uint32]1, [string[]]@($file), [uint32]0, $null, [uint32]0, $null
            )
            if ($registered -ne 0) {
                $results.Add([pscustomobject]@{ File = $file; Error = 'RmRegisterResources'; ErrorCode = $registered })
                continue
            }
            $needed = [uint32]0; $count = [uint32]0; $reasons = [uint32]0
            $result = [NoLagRestartManager.NativeMethods]::RmGetList($session, [ref]$needed, [ref]$count, $null, [ref]$reasons)
            if ($result -eq 234 -and $needed -gt 0) {
                $count = $needed
                $affected = New-Object -TypeName 'NoLagRestartManager.RM_PROCESS_INFO[]' -ArgumentList ([int]$count)
                $result = [NoLagRestartManager.NativeMethods]::RmGetList($session, [ref]$needed, [ref]$count, $affected, [ref]$reasons)
                if ($result -eq 0) {
                    foreach ($p in ($affected | Select-Object -First ([int]$count))) {
                        $results.Add([pscustomobject]@{
                            File = $file
                            ProcessId = $p.Process.dwProcessId
                            AppName = $p.strAppName
                            ServiceName = $p.strServiceShortName
                            ApplicationType = $p.ApplicationType
                            AppStatus = $p.AppStatus
                            Restartable = $p.bRestartable
                            RebootReasons = $reasons
                        })
                    }
                }
            } elseif ($result -ne 0) {
                $results.Add([pscustomobject]@{ File = $file; Error = 'RmGetList'; ErrorCode = $result; Needed = $needed; RebootReasons = $reasons })
            }
        } finally {
            [void][NoLagRestartManager.NativeMethods]::RmEndSession($session)
        }
    }
    return @($results.ToArray())
}

function Get-NoLagRebootState {
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64
    )
    try {
        $sm = $base.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager', $false)
        $pending = @()
        if ($null -ne $sm) {
            try {
                $pending = @($sm.GetValue('PendingFileRenameOperations', $null,
                    [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames))
            } finally { $sm.Dispose() }
        }
        $keys = @(
            'SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
            'SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired',
            'SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\RebootRequired',
            'SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\InProgress'
        )
        $flags = @()
        foreach ($path in $keys) {
            $key = $base.OpenSubKey($path, $false)
            if ($null -ne $key) { $flags += $path; $key.Dispose() }
        }
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
        return [pscustomobject]@{
            PendingFileRenameOperations = @($pending | ForEach-Object { [string]$_ })
            RebootPendingRegistryKeys = $flags
            LastBootUpTime = if ($null -ne $os) { $os.LastBootUpTime } else { $null }
        }
    } finally { $base.Dispose() }
}

function Get-NoLagInstallerFiles {
    if (-not (Test-Path -LiteralPath $script:InstallRoot -PathType Container)) { return @() }
    return @(Get-ChildItem -LiteralPath $script:InstallRoot -File -Recurse -ErrorAction SilentlyContinue |
        Select-Object -ExpandProperty FullName | Select-Object -First 100)
}

function Save-NoLagSnapshot {
    param([string]$Phase)
    $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$script:ServiceName'" -ErrorAction SilentlyContinue
    $files = @(Get-NoLagInstallerFiles)
    $snapshot = [pscustomobject]@{
        CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
        Phase = $Phase
        Service = if ($null -ne $service) {
            [pscustomobject]@{
                Name = $service.Name; State = $service.State; StartMode = $service.StartMode
                StartName = $service.StartName; ProcessId = [int]$service.ProcessId; PathName = $service.PathName
            }
        } else { $null }
        NoLagProcessTree = @(Get-NoLagProcessSnapshot)
        RestartManagerLocks = @(Get-NoLagRestartManagerLocks -FilePaths $files)
        RebootState = Get-NoLagRebootState
        InstalledFiles = $files
    }
    $path = Join-Path $script:DiagnosticsDirectory "$Phase.json"
    $snapshot | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $path -Encoding UTF8
    Write-Host "[$Phase] Service/process/Restart Manager/reboot snapshot: $path"
    return $snapshot
}

function Save-NoLagRebootDifference {
    param([string]$Phase, $Before, $After)
    $beforeOps = @($Before.PendingFileRenameOperations | ForEach-Object { [string]$_ })
    $afterOps = @($After.PendingFileRenameOperations | ForEach-Object { [string]$_ })
    $diff = [pscustomobject]@{
        Phase = $Phase
        AddedPendingFileRenameOperations = @(Compare-Object $beforeOps $afterOps |
            Where-Object SideIndicator -eq '=>' | Select-Object -ExpandProperty InputObject)
        RemovedPendingFileRenameOperations = @(Compare-Object $beforeOps $afterOps |
            Where-Object SideIndicator -eq '<=' | Select-Object -ExpandProperty InputObject)
        RebootKeysBefore = @($Before.RebootPendingRegistryKeys)
        RebootKeysAfter = @($After.RebootPendingRegistryKeys)
        LastBootBefore = $Before.LastBootUpTime
        LastBootAfter = $After.LastBootUpTime
    }
    $path = Join-Path $script:DiagnosticsDirectory "$Phase-reboot-difference.json"
    $diff | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $path -Encoding UTF8
    Write-Host "[$Phase] Pending reboot state diff: $path"
}

function Write-NoLagMsiLogAnalysis {
    param([string]$LogPath)
    if (-not (Test-Path -LiteralPath $LogPath -PathType Leaf)) { return }
    $patterns = @(
        'Action start .*: StopServices\.', 'Action ended .*: StopServices\.',
        'Action start .*: InstallFiles\.', 'Action ended .*: InstallFiles\.',
        'Action start .*: StartServices\.', 'Action ended .*: StartServices\.',
        'FilesInUse', 'ReplacedInUseFiles', 'Restart Manager', 'RESTART MANAGER',
        'FileInUse', 'in use', 'sharing violation', 'reboot', 'Return value 3',
        'Source for file', 'Copying file', 'File:'
    )
    $hits = @(Select-String -LiteralPath $LogPath -Pattern $patterns -AllMatches)
    $analysis = [IO.Path]::ChangeExtension($LogPath, '.analysis.txt')
    $hits | ForEach-Object { $_.Line } | Set-Content -LiteralPath $analysis -Encoding UTF8
    Write-Host "MSI analysis saved: $analysis"
}

function Assert-NoLagMsiActionOrder {
    param([string]$LogPath)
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
        if ($index -lt 0) { throw "MSI verbose log does not show $($action.Name)." }
        $positions += $index
    }
    if ($positions[0] -ge $positions[1] -or $positions[1] -ge $positions[2]) {
        throw "MSI action order was not StopServices -> InstallFiles -> StartServices. Log: $LogPath"
    }
    Write-Host 'MSI service action order verified: StopServices -> InstallFiles -> StartServices.'
}

function Invoke-Msi {
    param(
        [ValidateSet('Install', 'Repair', 'ForceRepair', 'Uninstall')][string]$Operation,
        [string]$Phase,
        [ValidateRange(60, 900)][int]$TimeoutSeconds = 600
    )
    $safePhase = $Phase -replace '[^A-Za-z0-9-]', '-'
    $logPath = Join-Path $script:DiagnosticsDirectory "NoLag-MSI-$safePhase.log"
    if (Test-Path -LiteralPath $logPath) { Remove-Item -LiteralPath $logPath -Force }
    $quotedLog = '"' + $logPath + '"'

    switch ($Operation) {
        'Install' {
            $arguments = '/i "' + $script:InstallerPath + '" /qn /norestart INSTALLDIR="' + $script:InstallRoot + '" /l*vx! ' + $quotedLog
        }
        'Repair' {
            $arguments = '/i "' + $script:InstallerPath + '" /qn /norestart REINSTALL=ALL REINSTALLMODE=omus INSTALLDIR="' + $script:InstallRoot + '" /l*vx! ' + $quotedLog
        }
        'ForceRepair' {
            $arguments = '/i "' + $script:InstallerPath + '" /qn /norestart REINSTALL=ALL REINSTALLMODE=amus INSTALLDIR="' + $script:InstallRoot + '" /l*vx! ' + $quotedLog
        }
        'Uninstall' {
            $arguments = '/x ' + $script:ProductCode + ' /qn /norestart /l*vx! ' + $quotedLog
        }
    }

    $before = Save-NoLagSnapshot -Phase "$safePhase-before"
    $samples = New-Object System.Collections.Generic.List[object]
    Write-Host "[$Phase] msiexec.exe $arguments"
    $process = Start-Process -FilePath $script:MsiExec -ArgumentList $arguments -PassThru
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $nextSample = 0
    $timedOut = $false
    try {
        while (-not $process.WaitForExit(250)) {
            if ($clock.ElapsedMilliseconds -ge $nextSample) {
                $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$script:ServiceName'" -ErrorAction SilentlyContinue
                $reboot = Get-NoLagRebootState
                $samples.Add([pscustomobject]@{
                    CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
                    ElapsedMilliseconds = $clock.ElapsedMilliseconds
                    ServiceState = if ($null -ne $service) { $service.State } else { 'NotRegistered' }
                    ServiceProcessId = if ($null -ne $service) { [int]$service.ProcessId } else { 0 }
                    NoLagProcessTree = @(Get-NoLagProcessSnapshot)
                    RestartManagerLocks = @(Get-NoLagRestartManagerLocks -FilePaths (Get-NoLagInstallerFiles))
                    PendingFileRenameOperations = @($reboot.PendingFileRenameOperations)
                })
                $nextSample += 1000
            }
            if ($clock.Elapsed.TotalSeconds -ge $TimeoutSeconds) {
                $timedOut = $true
                try { $process.Kill() } catch { }
                break
            }
        }
        $process.Refresh()
        $after = Save-NoLagSnapshot -Phase "$safePhase-after"
        Save-NoLagRebootDifference -Phase $safePhase -Before $before.RebootState -After $after.RebootState
        $samplePath = Join-Path $script:DiagnosticsDirectory "$safePhase-during-msiexec.json"
        $samples | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $samplePath -Encoding UTF8
        Write-NoLagMsiLogAnalysis -LogPath $logPath

        if ($timedOut) { throw "[$Phase] msiexec exceeded $TimeoutSeconds seconds. Full MSI log and samples retained." }
        if ($process.ExitCode -ne 0 -and $process.ExitCode -ne 3010) {
            throw "[$Phase] msiexec returned $($process.ExitCode). Full MSI log: $logPath"
        }
        if ($process.ExitCode -eq 3010) {
            throw "[$Phase] Windows Installer returned 3010. Reboot-required is a failure, not a pass; full diagnostics retained."
        }
        if ($Operation -eq 'Repair' -or $Operation -eq 'ForceRepair') { Assert-NoLagMsiActionOrder -LogPath $logPath }
        Write-Host "[$Phase] Windows Installer completed successfully (exit code 0)."
    } finally {
        $clock.Stop()
        $process.Dispose()
    }
}

function Wait-NoLagServiceRunning {
    param([string]$Phase)
    $deadline = [DateTime]::UtcNow.AddSeconds(60)
    $last = $null
    do {
        $last = Get-CimInstance -ClassName Win32_Service -Filter "Name='$script:ServiceName'" -ErrorAction SilentlyContinue
        if ($null -ne $last -and $last.State -eq 'Running') {
            if ($last.StartMode -ne 'Auto' -or $last.StartName -ne 'LocalSystem') {
                throw "[$Phase] Service config mismatch: start=$($last.StartMode), account=$($last.StartName)."
            }
            return
        }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)
    if ($null -eq $last) { throw "[$Phase] $script:ServiceName was not registered." }
    throw "[$Phase] Service did not reach Running. State=$($last.State), PID=$($last.ProcessId), path=$($last.PathName)."
}

function Stop-NoLagDesktopProcess {
    param([System.Diagnostics.Process]$Process)
    $rootPid = [int]$Process.Id
    $tree = @(Get-NoLagProcessTree -RootProcessIds @($rootPid))
    $tree | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $script:DiagnosticsDirectory "desktop-process-tree-$rootPid.json") -Encoding UTF8

    $closed = $false
    try { $closed = $Process.CloseMainWindow() }
    catch { Write-Warning "Could not request graceful desktop close: $($_.Exception.Message)" }
    if ($closed) { [void]$Process.WaitForExit(20000) } else { [void]$Process.WaitForExit(5000) }

    $Process.Refresh()
    if (-not $Process.HasExited) {
        Write-Warning "Desktop PID $rootPid did not exit gracefully; terminating captured NoLag process tree for test cleanup."
        $taskkill = Join-Path $env:SystemRoot 'System32\taskkill.exe'
        if (Test-Path -LiteralPath $taskkill -PathType Leaf) {
            & $taskkill /PID $rootPid /T /F 2>&1 | ForEach-Object { Write-Host $_ }
        } else {
            Stop-Process -Id $rootPid -Force -ErrorAction SilentlyContinue
        }
        [void]$Process.WaitForExit(10000)
    }

    $childIds = @($tree | Where-Object { $_.ProcessId -ne $rootPid } | ForEach-Object { [int]$_.ProcessId })
    $alive = @()
    $deadline = [DateTime]::UtcNow.AddSeconds(10)
    do {
        $alive = @($childIds | Where-Object { Get-Process -Id $_ -ErrorAction SilentlyContinue })
        if ($alive.Count -eq 0) { break }
        Start-Sleep -Milliseconds 250
    } while ([DateTime]::UtcNow -lt $deadline)
    if ($alive.Count -gt 0) {
        foreach ($child in $alive) {
            $taskkill = Join-Path $env:SystemRoot 'System32\taskkill.exe'
            if (Test-Path -LiteralPath $taskkill -PathType Leaf) {
                & $taskkill /PID $child /T /F 2>&1 | ForEach-Object { Write-Host $_ }
            } else {
                Stop-Process -Id $child -Force -ErrorAction SilentlyContinue
            }
        }
    }
    $remaining = @($tree | ForEach-Object { [int]$_.ProcessId } | Where-Object { Get-Process -Id $_ -ErrorAction SilentlyContinue })
    if ($remaining.Count -gt 0) { throw "NoLag desktop/child processes remain: $($remaining -join ', ')." }
}

function Test-NoLagInstalled {
    param([string]$Phase)
    foreach ($file in @($script:DesktopExe, $script:ServiceExe, $script:DriverDll, $script:DriverSys, $script:Manifest, $script:License)) {
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "[$Phase] Required file missing: $file" }
    }
    $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$script:ServiceName'" -ErrorAction Stop
    if ($null -eq $service -or $service.State -ne 'Running' -or $service.StartMode -ne 'Auto' -or $service.StartName -ne 'LocalSystem') {
        throw "[$Phase] Service is not running as automatic LocalSystem."
    }
    if ($service.PathName -notmatch [regex]::Escape($script:ServiceExe)) { throw "[$Phase] Service path incorrect: $($service.PathName)" }

    $settings = $script:RegistryBase.OpenSubKey('SOFTWARE\NoLag', $false)
    if ($null -eq $settings) { throw "[$Phase] HKLM\SOFTWARE\NoLag marker missing." }
    try {
        if ([string]$settings.GetValue('InstallSource') -ne 'WindowsInstaller') { throw "[$Phase] MSI InstallSource marker missing." }
    } finally { $settings.Dispose() }

    $arp = @(Get-NoLagArpEntries)
    if ($arp.Count -ne 1) { throw "[$Phase] Expected exactly one Apps & Features entry; found $($arp.Count)." }
    $dllHash = (Get-FileHash -LiteralPath $script:DriverDll -Algorithm SHA256).Hash.ToLowerInvariant()
    $sysHash = (Get-FileHash -LiteralPath $script:DriverSys -Algorithm SHA256).Hash.ToLowerInvariant()
    $serviceHash = (Get-FileHash -LiteralPath $script:ServiceExe -Algorithm SHA256).Hash.ToLowerInvariant()
    $licenseHash = (Get-FileHash -LiteralPath $script:License -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($dllHash -ne 'c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2' -or
        $sysHash -ne '8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2' -or
        $serviceHash -ne $script:ExpectedServiceSha256 -or $licenseHash -ne $script:ExpectedLicenseSha256) {
        throw "[$Phase] Installed service/driver/license hashes mismatch the staged package."
    }

    Write-Host "[$Phase] Files, hashes, service, marker and Apps & Features verified."
    $app = Start-Process -FilePath $script:DesktopExe -PassThru
    try {
        Start-Sleep -Seconds 8
        $app.Refresh()
        if ($app.HasExited) { throw "[$Phase] Desktop exited during startup (exit $($app.ExitCode))." }
        Write-Host "[$Phase] Desktop startup smoke passed (PID $($app.Id))."
    } finally {
        try {
            $app.Refresh()
            if (-not $app.HasExited) { Stop-NoLagDesktopProcess -Process $app }
        } finally { $app.Dispose() }
    }
}

function Test-NoLagUninstalled {
    param([string]$Phase)
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    do {
        $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$script:ServiceName'" -ErrorAction SilentlyContinue
        if ($null -eq $service) { break }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)
    if ($null -ne $service) { throw "[$Phase] Service remains registered." }
    foreach ($file in @($script:DesktopExe, $script:ServiceExe, $script:DriverDll, $script:DriverSys, $script:Manifest, $script:License)) {
        if (Test-Path -LiteralPath $file) { throw "[$Phase] MSI left file: $file" }
    }
    if (@(Get-NoLagArpEntries).Count -gt 0) { throw "[$Phase] Apps & Features entry remains." }
    if (Test-RegistryKeyExists 'SOFTWARE\NoLag') { throw "[$Phase] Machine settings key remains." }
    Write-Host "[$Phase] Service, package files, Apps & Features and machine marker removed."
}

try {
    if (Test-Path -LiteralPath $script:InstallRoot) { throw "Unexpected pre-existing install directory: $script:InstallRoot" }
    if ($null -ne (Get-Service -Name $script:ServiceName -ErrorAction SilentlyContinue)) { throw 'Unexpected pre-existing service.' }
    if (@(Get-NoLagArpEntries).Count -gt 0) { throw 'Unexpected pre-existing Apps & Features entry.' }
    if (Test-RegistryKeyExists 'SOFTWARE\NoLag') { throw 'Unexpected pre-existing HKLM\SOFTWARE\NoLag key.' }

    Write-Host "MSI ProductCode: $script:ProductCode"
    Write-Host "Expected service SHA-256: $script:ExpectedServiceSha256"
    Write-Host "Expected license SHA-256: $script:ExpectedLicenseSha256"

    Invoke-Msi -Operation Install -Phase 'fresh-install'
    Wait-NoLagServiceRunning -Phase 'fresh-install'
    Test-NoLagInstalled -Phase 'fresh-install'

    if (-not (Test-Path -LiteralPath $script:License -PathType Leaf)) { throw 'Fresh install omitted the third-party license.' }
    Remove-Item -LiteralPath $script:License -Force
    if (Test-Path -LiteralPath $script:License) { throw 'Could not remove license before normal repair.' }
    Invoke-Msi -Operation Repair -Phase 'normal-repair-missing-license'
    Wait-NoLagServiceRunning -Phase 'normal-repair-missing-license'
    Test-NoLagInstalled -Phase 'normal-repair-missing-license'
    Write-Host 'REINSTALLMODE=omus restored the deliberately deleted non-service license component.'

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

    Write-Host 'PASS: fresh install, omus missing-resource repair, amus forced replacement, uninstall, clean reinstall, and final uninstall.'
}
catch {
    Write-Host ''
    Write-Host 'NO LAG MSI LIFECYCLE FAILURE'
    Write-Host "Phase error: $($_.Exception.GetType().FullName): $($_.Exception.Message)"
    if ($_.ScriptStackTrace) { Write-Host "PowerShell stack: $($_.ScriptStackTrace)" }
    try {
        [void](Save-NoLagSnapshot -Phase 'failure-final-snapshot')
        & (Join-Path $env:SystemRoot 'System32\sc.exe') queryex $script:ServiceName 2>&1 |
            Out-File -LiteralPath (Join-Path $script:DiagnosticsDirectory 'service-control-on-failure.txt') -Encoding UTF8
        & (Join-Path $env:SystemRoot 'System32\tasklist.exe') /v /fo csv 2>&1 |
            Out-File -LiteralPath (Join-Path $script:DiagnosticsDirectory 'tasklist-on-failure.csv') -Encoding UTF8
        Get-ChildItem -LiteralPath $script:DiagnosticsDirectory -File |
            ForEach-Object { Write-Host ("Diagnostic: " + $_.Name + " (" + $_.Length + " bytes)") }
    } catch {
        Write-Host "Could not collect final diagnostics: $($_.Exception.Message)"
    }
    throw
}
finally {
    try { $script:RegistryBase.Dispose() } catch { }
    try { Stop-Transcript | Out-Null } catch { }
}
