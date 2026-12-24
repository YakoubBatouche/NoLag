#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$InstallerPath,

    [Parameter(Mandatory = $false)]
    [ValidateScript({ [string]::IsNullOrWhiteSpace($_) -or (Test-Path -LiteralPath $_ -PathType Leaf) })]
    [string]$PreviousInstallerPath,

    [switch]$DiagnosticOnly
)

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') {
    throw 'The NoLag NSIS lifecycle test must run on Windows.'
}

$InstallerPath = (Resolve-Path -LiteralPath $InstallerPath).Path
if (-not [string]::IsNullOrWhiteSpace($PreviousInstallerPath)) {
    $PreviousInstallerPath = (Resolve-Path -LiteralPath $PreviousInstallerPath).Path
}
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

    $scExe = Join-Path $env:SystemRoot 'System32\sc.exe'
    $deadline = [DateTime]::UtcNow.AddSeconds(45)
    do {
        $output = @(& $scExe query $ServiceName 2>&1 | ForEach-Object { [string]$_ })
        $scExitCode = $LASTEXITCODE
        if ($scExitCode -eq 1060) {
            Write-Host "[$Phase] PASS: sc.exe confirms $ServiceName is not registered (1060)."
            return
        }
        if ($scExitCode -notin @(0, 1072)) {
            throw "[$Phase] sc.exe query $ServiceName failed with exit code ${scExitCode}: $($output -join ' ')"
        }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)

    throw "[$Phase] NoLagNetworkService is still registered or marked for deletion after 45 seconds."
}


if (-not ('NoLagWindowDiagnostics.NativeMethods' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;

namespace NoLagWindowDiagnostics {
    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    public class ChildControlSnapshot {
        public string Handle { get; set; }
        public int ProcessId { get; set; }
        public int ControlId { get; set; }
        public bool Visible { get; set; }
        public bool Enabled { get; set; }
        public string ClassName { get; set; }
        public string Text { get; set; }
    }

    public class WindowSnapshot {
        public string Handle { get; set; }
        public int ProcessId { get; set; }
        public bool Visible { get; set; }
        public bool Enabled { get; set; }
        public string Title { get; set; }
        public string ClassName { get; set; }
        public ChildControlSnapshot[] ChildControls { get; set; }
    }

    public static class NativeMethods {
        [DllImport("user32.dll")]
        public static extern bool EnumWindows(EnumWindowsProc callback, IntPtr lParam);
        [DllImport("user32.dll")]
        public static extern bool EnumChildWindows(IntPtr parent, EnumWindowsProc callback, IntPtr lParam);
        [DllImport("user32.dll")]
        public static extern bool IsWindowVisible(IntPtr hWnd);
        [DllImport("user32.dll")]
        public static extern bool IsWindowEnabled(IntPtr hWnd);
        [DllImport("user32.dll")]
        public static extern int GetDlgCtrlID(IntPtr hWnd);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        public static extern int GetWindowTextLength(IntPtr hWnd);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        public static extern int GetWindowText(IntPtr hWnd, StringBuilder text, int maxCount);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        public static extern int GetClassName(IntPtr hWnd, StringBuilder className, int maxCount);
        [DllImport("user32.dll")]
        public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint processId);

        private static string HandleText(IntPtr hWnd) {
            return "0x" + hWnd.ToInt64().ToString("X");
        }

        private static string WindowText(IntPtr hWnd) {
            int length = GetWindowTextLength(hWnd);
            StringBuilder text = new StringBuilder(Math.Max(2, length + 1));
            GetWindowText(hWnd, text, text.Capacity);
            return text.ToString();
        }

        private static string WindowClass(IntPtr hWnd) {
            StringBuilder text = new StringBuilder(256);
            GetClassName(hWnd, text, text.Capacity);
            return text.ToString();
        }

        public static WindowSnapshot[] GetWindowSnapshot(int[] processIds) {
            List<WindowSnapshot> windows = new List<WindowSnapshot>();
            EnumWindowsProc topCallback = delegate(IntPtr hWnd, IntPtr lParam) {
                uint ownerPid = 0;
                GetWindowThreadProcessId(hWnd, out ownerPid);
                if (processIds != null && processIds.Length > 0 &&
                    Array.IndexOf(processIds, (int)ownerPid) < 0) {
                    return true;
                }

                List<ChildControlSnapshot> children = new List<ChildControlSnapshot>();
                EnumWindowsProc childCallback = delegate(IntPtr child, IntPtr childParam) {
                    uint childPid = 0;
                    GetWindowThreadProcessId(child, out childPid);
                    bool childVisible = IsWindowVisible(child);
                    string childText = WindowText(child);
                    if (childText.Length > 0 || childVisible) {
                        children.Add(new ChildControlSnapshot {
                            Handle = HandleText(child),
                            ProcessId = (int)childPid,
                            ControlId = GetDlgCtrlID(child),
                            Visible = childVisible,
                            Enabled = IsWindowEnabled(child),
                            ClassName = WindowClass(child),
                            Text = childText
                        });
                    }
                    return true;
                };
                EnumChildWindows(hWnd, childCallback, IntPtr.Zero);

                bool visible = IsWindowVisible(hWnd);
                string title = WindowText(hWnd);
                if (visible || title.Length > 0 || children.Count > 0) {
                    windows.Add(new WindowSnapshot {
                        Handle = HandleText(hWnd),
                        ProcessId = (int)ownerPid,
                        Visible = visible,
                        Enabled = IsWindowEnabled(hWnd),
                        Title = title,
                        ClassName = WindowClass(hWnd),
                        ChildControls = children.ToArray()
                    });
                }
                return true;
            };

            EnumWindows(topCallback, IntPtr.Zero);
            return windows.ToArray();
        }
    }
}
'@
}

function Get-NoLagProcessTreeSnapshot {
    param([Parameter(Mandatory = $true)][int]$RootProcessId)

    $all = @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue)
    $known = New-Object 'System.Collections.Generic.HashSet[int]'
    $queue = New-Object 'System.Collections.Generic.Queue[int]'
    if ($RootProcessId -gt 0 -and $known.Add($RootProcessId)) {
        $queue.Enqueue($RootProcessId)
    }

    while ($queue.Count -gt 0) {
        $parent = $queue.Dequeue()
        foreach ($child in $all | Where-Object { [int]$_.ParentProcessId -eq $parent }) {
            if ($known.Add([int]$child.ProcessId)) {
                $queue.Enqueue([int]$child.ProcessId)
            }
        }
    }

    return @($all | Where-Object { $known.Contains([int]$_.ProcessId) } | ForEach-Object {
        [pscustomobject]@{
            Name = $_.Name
            ProcessId = [int]$_.ProcessId
            ParentProcessId = [int]$_.ParentProcessId
            ExecutablePath = $_.ExecutablePath
            CommandLine = $_.CommandLine
            CreationDate = $_.CreationDate
        }
    })
}

function Get-VisibleWindowSnapshot {
    param([int[]]$ProcessIds)

    # Enumerate both top-level windows and their child controls in native code.
    # This avoids nested PowerShell callbacks while a modal dialog is open.
    return @([NoLagWindowDiagnostics.NativeMethods]::GetWindowSnapshot([int[]]$ProcessIds))
}

function Save-NoLagInstallerTimeoutDiagnostics {
    param(
        [Parameter(Mandatory = $true)][string]$Phase,
        [Parameter(Mandatory = $true)][int]$ProcessId,
        [Parameter(Mandatory = $true)][string]$InstallerPath
    )

    $phaseName = $Phase -replace '[^A-Za-z0-9_-]', '-'
    $processTree = @(Get-NoLagProcessTreeSnapshot -RootProcessId $ProcessId)
    $processIds = @($processTree | ForEach-Object { [int]$_.ProcessId })
    $windows = @(Get-VisibleWindowSnapshot -ProcessIds $processIds)
    $scm = @(Get-CimInstance -ClassName Win32_Service -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '(?i)NoLag|WinDivert' -or $_.DisplayName -match '(?i)NoLag|WinDivert' } |
        Select-Object Name, DisplayName, State, Status, StartMode, StartName, ProcessId, PathName, ExitCode, ServiceSpecificExitCode)

    $scSnapshots = @()
    foreach ($serviceName in @('NoLagNetworkService', 'WinDivert')) {
        $scSnapshots += [pscustomobject]@{
            Service = $serviceName
            QueryEx = @(& (Join-Path $env:SystemRoot 'System32\sc.exe') queryex $serviceName 2>&1 | ForEach-Object { [string]$_ })
            Config = @(& (Join-Path $env:SystemRoot 'System32\sc.exe') qc $serviceName 2>&1 | ForEach-Object { [string]$_ })
        }
    }

    $registrySnapshots = @()
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine,
        [Microsoft.Win32.RegistryView]::Registry64
    )
    try {
        foreach ($serviceName in @('NoLagNetworkService', 'WinDivert')) {
            $key = $base.OpenSubKey("SYSTEM\CurrentControlSet\Services\$serviceName", $false)
            if ($null -ne $key) {
                try {
                    $registrySnapshots += [pscustomobject]@{
                        Service = $serviceName
                        ImagePath = [string]$key.GetValue('ImagePath')
                        Start = $key.GetValue('Start')
                        Type = $key.GetValue('Type')
                        ObjectName = [string]$key.GetValue('ObjectName')
                        DisplayName = [string]$key.GetValue('DisplayName')
                    }
                } finally { $key.Dispose() }
            }
        }
    } finally { $base.Dispose() }

    $installFiles = @()
    if (Test-Path -LiteralPath $InstallRoot -PathType Container) {
        $installFiles = @(Get-ChildItem -LiteralPath $InstallRoot -File -Recurse -ErrorAction SilentlyContinue |
            Select-Object FullName, Length, LastWriteTimeUtc)
    }

    # NSIS extracts PREINSTALL payloads into a temporary ns*.tmp plugin directory.
    # Preserve the actual helper script and helper-owned logs before taskkill
    # removes that directory. The pre-kill JSON also records each original path/hash.
    $tempRoots = @(Get-ChildItem -LiteralPath $env:TEMP -Directory -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -like 'ns*' -or $_.Name -like 'NoLag*' })
    $tempHelperFiles = New-Object System.Collections.Generic.List[object]
    $copyIndex = 0
    foreach ($tempRoot in $tempRoots) {
        $matches = @(Get-ChildItem -LiteralPath $tempRoot.FullName -File -Recurse -Force -ErrorAction SilentlyContinue |
            Where-Object {
                $_.Name -match '^(Prepare-NoLagUpgrade|Register-NoLagService|Remove-NoLagService)\.ps1$' -or
                $_.Name -match '^NoLag.*\.log$'
            })
        foreach ($file in $matches) {
            $copyIndex++
            $destinationName = switch -Regex ($file.Name) {
                '^Prepare-NoLagUpgrade\.ps1$' { 'original-0.1.0-Prepare-NoLagUpgrade.ps1'; break }
                '^Register-NoLagService\.ps1$' { 'original-0.1.0-Register-NoLagService.ps1'; break }
                '^Remove-NoLagService\.ps1$' { 'original-0.1.0-Remove-NoLagService.ps1'; break }
                default { "original-0.1.0-temp-helper-$copyIndex-$($file.Name)" }
            }
            $destinationPath = Join-Path $LogDirectory $destinationName
            Copy-Item -LiteralPath $file.FullName -Destination $destinationPath -Force
            $tempHelperFiles.Add([pscustomobject]@{
                OriginalPath = $file.FullName
                CapturedPath = $destinationPath
                Name = $file.Name
                Length = $file.Length
                LastWriteTimeUtc = $file.LastWriteTimeUtc
                SHA256 = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
            })
        }
    }

    $tempLogs = @(Get-ChildItem -LiteralPath $env:TEMP -File -Filter 'NoLag*.log' -Force -ErrorAction SilentlyContinue)
    foreach ($file in $tempLogs) {
        $copyIndex++
        $destinationPath = Join-Path $LogDirectory "original-0.1.0-temp-log-$copyIndex-$($file.Name)"
        Copy-Item -LiteralPath $file.FullName -Destination $destinationPath -Force
        $tempHelperFiles.Add([pscustomobject]@{
            OriginalPath = $file.FullName
            CapturedPath = $destinationPath
            Name = $file.Name
            Length = $file.Length
            LastWriteTimeUtc = $file.LastWriteTimeUtc
            SHA256 = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        })
    }

    $snapshot = [pscustomobject]@{
        CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
        Phase = $Phase
        InstallerPath = $InstallerPath
        InstallerProcessId = $ProcessId
        ProcessTree = $processTree
        Windows = $windows
        Services = $scm
        ServiceControlManager = $scSnapshots
        ServiceRegistry = $registrySnapshots
        InstallFiles = $installFiles
        TemporaryHelperFiles = @($tempHelperFiles.ToArray())
        NSISTemporaryDirectories = @($tempRoots | Select-Object -ExpandProperty FullName)
        InstallDirectoryExists = (Test-Path -LiteralPath $InstallRoot -PathType Container)
        UninstallerExists = (Test-Path -LiteralPath $Uninstaller -PathType Leaf)
    }
    $snapshotPath = Join-Path $LogDirectory "$phaseName-before-kill.json"
    $snapshot | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $snapshotPath -Encoding UTF8
    Write-Host "[$Phase] Pre-kill process/window/SCM/temp-helper snapshot saved: $snapshotPath"
    foreach ($window in $windows) {
        Write-Host "[$Phase] WINDOW PID=$($window.ProcessId) Visible=$($window.Visible) Enabled=$($window.Enabled) Class='$($window.ClassName)' Title='$($window.Title)'"
        foreach ($child in $window.ChildControls) {
            Write-Host "[$Phase] WINDOW CHILD PID=$($child.ProcessId) ID=$($child.ControlId) Visible=$($child.Visible) Enabled=$($child.Enabled) Class='$($child.ClassName)' Text='$($child.Text)'"
        }
    }
    foreach ($service in $scm) {
        Write-Host "[$Phase] SERVICE $($service.Name) State=$($service.State) PID=$($service.ProcessId) Start=$($service.StartMode) Account=$($service.StartName) Path=$($service.PathName)"
    }
    foreach ($file in $tempHelperFiles) {
        Write-Host "[$Phase] TEMP HELPER $($file.Name) SHA256=$($file.SHA256) captured=$($file.CapturedPath)"
    }
    if (-not ($tempHelperFiles | Where-Object { $_.Name -eq 'Prepare-NoLagUpgrade.ps1' })) {
        'The original installer plugin directory did not expose Prepare-NoLagUpgrade.ps1 before termination.' |
            Set-Content -LiteralPath (Join-Path $LogDirectory "$phaseName-prepare-helper-not-found.txt") -Encoding UTF8
    }
    if (-not ($tempHelperFiles | Where-Object { $_.Name -match '^NoLag.*\.log$' })) {
        'No helper-owned NoLag*.log file existed before termination; the historical helper source did not provide an independent transcript.' |
            Set-Content -LiteralPath (Join-Path $LogDirectory "$phaseName-helper-logs-absent.txt") -Encoding UTF8
    }
}

function Invoke-LegacyRegistrationHelperProbe {
    # PREINSTALL is implicated when only uninstall.exe exists and the service
    # and installed scripts folder are absent. Prefer the exact helper extracted
    # from the old NSIS plugin directory before the parent process was killed.
    $prepareHelper = Join-Path $LogDirectory 'original-0.1.0-Prepare-NoLagUpgrade.ps1'
    $historicalPrepare = Join-Path $PSScriptRoot '..\..\legacy-src\apps\desktop\src-tauri\windows\Prepare-NoLagUpgrade.ps1'
    $currentPrepareFallback = Join-Path $PSScriptRoot '..\apps\desktop\src-tauri\windows\Prepare-NoLagUpgrade.ps1'
    if (-not (Test-Path -LiteralPath $prepareHelper -PathType Leaf)) {
        if (Test-Path -LiteralPath $historicalPrepare -PathType Leaf) {
            $prepareHelper = (Resolve-Path -LiteralPath $historicalPrepare).Path
            'The exact NSIS temp payload was unavailable; the helper probe uses the exact historical 0.1.0 source from commit 8311a2e.' |
                Set-Content -LiteralPath (Join-Path $LogDirectory 'original-0.1.0-prepare-helper-historical-source-fallback.txt') -Encoding UTF8
        } elseif (Test-Path -LiteralPath $currentPrepareFallback -PathType Leaf) {
            $prepareHelper = (Resolve-Path -LiteralPath $currentPrepareFallback).Path
            'The exact NSIS temp payload and historical source checkout were unavailable; the probe is using current source as a last-resort fallback.' |
                Set-Content -LiteralPath (Join-Path $LogDirectory 'original-0.1.0-prepare-helper-current-source-fallback.txt') -Encoding UTF8
        }
    }

    $registrationHelper = Join-Path $InstallRoot 'scripts\Register-NoLagService.ps1'
    $probes = @()
    if (Test-Path -LiteralPath $prepareHelper -PathType Leaf) {
        $probes += [pscustomobject]@{ Name = 'Prepare-NoLagUpgrade'; Path = $prepareHelper; Kind = 'Prepare' }
    } else {
        'No extracted or fallback Prepare-NoLagUpgrade.ps1 was available for an independent probe.' |
            Set-Content -LiteralPath (Join-Path $LogDirectory 'original-0.1.0-prepare-helper-absent.txt') -Encoding UTF8
    }
    if (Test-Path -LiteralPath $registrationHelper -PathType Leaf) {
        $probes += [pscustomobject]@{ Name = 'Register-NoLagService'; Path = $registrationHelper; Kind = 'Register' }
    } else {
        'Register-NoLagService.ps1 was absent. The pre-kill snapshot shows POSTINSTALL service registration was not reached.' |
            Set-Content -LiteralPath (Join-Path $LogDirectory 'original-0.1.0-registration-helper-absent.txt') -Encoding UTF8
    }

    foreach ($item in $probes) {
        $probeName = $item.Name
        $helperCopy = Join-Path $LogDirectory "original-0.1.0-$probeName.ps1"
        if ($item.Path -ne $helperCopy) {
            Copy-Item -LiteralPath $item.Path -Destination $helperCopy -Force
        }
        $wrapperPath = Join-Path $LogDirectory "Invoke-OriginalLegacy-$probeName.ps1"
        $transcriptPath = Join-Path $LogDirectory "original-0.1.0-$probeName-transcript.log"
        $stdoutPath = Join-Path $LogDirectory "original-0.1.0-$probeName-stdout.log"
        $stderrPath = Join-Path $LogDirectory "original-0.1.0-$probeName-stderr.log"

        $wrapper = @'
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Mode,
    [Parameter(Mandatory = $true)][string]$InstallRoot,
    [Parameter(Mandatory = $true)][string]$HelperPath,
    [Parameter(Mandatory = $true)][string]$MarkerDirectory,
    [Parameter(Mandatory = $true)][string]$TranscriptPath
)
$ErrorActionPreference = 'Stop'
try { Start-Transcript -LiteralPath $TranscriptPath -Force | Out-Null }
catch { Write-Warning "Could not start independent helper transcript: $($_.Exception.Message)" }
try {
    Write-Host "Re-running extracted historical helper in a separate diagnostic process."
    Write-Host "Mode=$Mode"
    Write-Host "HelperPath=$HelperPath"
    Write-Host "InstallRoot=$InstallRoot"
    if ($Mode -eq 'Prepare') {
        & $HelperPath -InstallRoot $InstallRoot -MarkerDirectory $MarkerDirectory
    } elseif ($Mode -eq 'Register') {
        & $HelperPath -InstallRoot $InstallRoot
    } else {
        throw "Unsupported helper mode: $Mode"
    }
    exit 0
}
catch {
    $failure = $_
    Write-Host "LEGACY HELPER FAILED: $($failure.Exception.GetType().FullName): $($failure.Exception.Message)"
    if ($failure.ScriptStackTrace) { Write-Host "Helper stack: $($failure.ScriptStackTrace)" }
    if ($failure.Exception.InnerException) { Write-Host "Inner exception: $($failure.Exception.InnerException.Message)" }
    exit 1
}
finally {
    try { Stop-Transcript | Out-Null } catch { }
}
'@
        Set-Content -LiteralPath $wrapperPath -Value $wrapper -Encoding UTF8

        $powerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        if (-not (Test-Path -LiteralPath $powerShell -PathType Leaf)) {
            throw 'Windows PowerShell 5.1 was not found for the independent legacy helper probe.'
        }
        $arguments = '-NoProfile -ExecutionPolicy Bypass -File "' + $wrapperPath +
            '" -Mode ' + $item.Kind + ' -InstallRoot "' + $InstallRoot +
            '" -HelperPath "' + $helperCopy + '" -MarkerDirectory "' + $LogDirectory +
            '" -TranscriptPath "' + $transcriptPath + '"'
        Write-Host "Running separate post-capture diagnostic for $probeName."
        $probe = Start-Process -FilePath $powerShell -ArgumentList $arguments -PassThru -RedirectStandardOutput $stdoutPath -RedirectStandardError $stderrPath
        try {
            if (-not $probe.WaitForExit(60000)) {
                $probePid = $probe.Id
                $probeTree = @(Get-NoLagProcessTreeSnapshot -RootProcessId $probePid)
                $probeTree | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $LogDirectory "original-0.1.0-$probeName-probe-timeout-process-tree.json") -Encoding UTF8
                Write-Warning "The independent $probeName probe timed out (PID $probePid); terminating it only after capturing its process tree."
                & (Join-Path $env:SystemRoot 'System32\taskkill.exe') /PID $probePid /T /F 2>&1 |
                    ForEach-Object { Write-Host ([string]$_) }
            } else {
                $probe.Refresh()
                Write-Host "Independent $probeName helper probe exit code: $($probe.ExitCode)"
            }
        } finally {
            $probe.Dispose()
        }

        foreach ($logPath in @($transcriptPath, $stdoutPath, $stderrPath)) {
            if (Test-Path -LiteralPath $logPath -PathType Leaf) {
                Write-Host "Independent helper evidence saved: $logPath"
                Get-Content -LiteralPath $logPath -Tail 100 -ErrorAction SilentlyContinue |
                    ForEach-Object { Write-Host ([string]$_) }
            }
        }
    }
}

function Get-NoLagInstallerLogRoots {
    $candidateRoots = New-Object System.Collections.Generic.List[string]
    foreach ($root in @(
        $env:TEMP,
        (Join-Path $env:WINDIR 'Temp'),
        (Join-Path $env:LOCALAPPDATA 'Temp'),
        (Join-Path (Join-Path $env:SystemRoot 'System32\config\systemprofile') 'AppData\Local\Temp')
    )) {
        if (-not [string]::IsNullOrWhiteSpace([string]$root)) { $candidateRoots.Add([string]$root) }
    }

    $usersRoot = Join-Path $env:SystemDrive 'Users'
    if (Test-Path -LiteralPath $usersRoot -PathType Container) {
        foreach ($profile in Get-ChildItem -LiteralPath $usersRoot -Directory -Force -ErrorAction SilentlyContinue) {
            $candidateRoots.Add((Join-Path $profile.FullName 'AppData\Local\Temp'))
        }
    }

    return @($candidateRoots.ToArray() |
        Where-Object { Test-Path -LiteralPath $_ -PathType Container } |
        Select-Object -Unique)
}

function Clear-NoLagInstallerHookLogs {
    $knownNames = @(
        'NoLagInstallerDiagnostics.log',
        'NoLagServiceRegistration.log',
        'NoLagServiceRemoval.log',
        'NoLagLegacyFixtureUpgradePreparation.log',
        'NoLagLegacyFixtureRegistration.log'
    )
    foreach ($root in (Get-NoLagInstallerLogRoots)) {
        foreach ($file in Get-ChildItem -LiteralPath $root -File -Recurse -Force -ErrorAction SilentlyContinue) {
            if ($knownNames -contains $file.Name) {
                Remove-Item -LiteralPath $file.FullName -Force -ErrorAction SilentlyContinue
            }
        }
    }
}

function Save-NoLagInstallerHookLogs {
    param(
        [Parameter(Mandatory = $true)][string]$Phase,
        [Parameter(Mandatory = $true)][string]$ExitCode
    )

    $phaseName = $Phase -replace '[^A-Za-z0-9_-]', '-'
    $captured = 0
    $rootIndex = 0
    foreach ($root in (Get-NoLagInstallerLogRoots)) {
        $rootIndex++
        $files = @(Get-ChildItem -LiteralPath $root -File -Filter 'NoLag*.log' -Recurse -Force -ErrorAction SilentlyContinue)
        foreach ($file in $files) {
            $relative = $file.FullName.Substring($root.Length).TrimStart('\', '/')
            $safeRelative = $relative -replace '[^A-Za-z0-9_.-]', '-'
            $destination = Join-Path $LogDirectory "$phaseName-hook-$rootIndex-$safeRelative"
            try {
                $destinationDirectory = Split-Path -Parent $destination
                New-Item -ItemType Directory -Path $destinationDirectory -Force | Out-Null
                Copy-Item -LiteralPath $file.FullName -Destination $destination -Force -ErrorAction Stop
                $hash = (Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash.ToLowerInvariant()
                Write-Host "[$Phase] Captured hook/helper log '$($file.FullName)' (SHA256 $hash): $destination"
                $captured++
            } catch {
                Write-Warning "[$Phase] Could not copy hook/helper log '$($file.FullName)': $($_.Exception.Message)"
            }
        }
    }

    if ($captured -eq 0 -and $ExitCode -ne 'RUNNING') {
        $note = Join-Path $LogDirectory "$phaseName-hook-logs-not-found.txt"
        "NoLag NSIS/helper logs were not present in user, system, or system-profile temp roots after installer exit code $ExitCode." |
            Set-Content -LiteralPath $note -Encoding UTF8
        Write-Warning "[$Phase] No NSIS/helper logs were found in known temp roots after exit code $ExitCode."
    }
}

function Invoke-NoLagInstallerProcess {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Phase,
        [string[]]$Arguments = @('/S'),
        [ValidateRange(10, 600)][int]$TimeoutSeconds = 90
    )

    Clear-NoLagInstallerHookLogs
    Write-Host "[$Phase] Starting process (timeout: $TimeoutSeconds seconds): $Path"
    Write-Host "[$Phase] Arguments: $($Arguments -join ' ')"
    $process = Start-Process -FilePath $Path -ArgumentList $Arguments -PassThru
    try {
        $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
        $exited = $false
        while ([DateTime]::UtcNow -lt $deadline) {
            if ($process.WaitForExit(250)) {
                $exited = $true
                break
            }
            Save-NoLagInstallerHookLogs -Phase $Phase -ExitCode 'RUNNING'
        }
        if (-not $exited) {
            $processId = $process.Id
            # Capture process/window/SCM and helper logs while the installer is
            # still alive. The snapshot must precede taskkill; otherwise its
            # dialog and any SCM state transition disappear from the evidence.
            Save-NoLagInstallerTimeoutDiagnostics -Phase $Phase -ProcessId $processId -InstallerPath $Path
            Save-NoLagInstallerHookLogs -Phase $Phase -ExitCode 'TIMEOUT'

            Write-Warning "[$Phase] Process PID $processId did not exit within $TimeoutSeconds seconds; pre-kill diagnostics are saved. Terminating its process tree now."
            $taskkill = Join-Path $env:SystemRoot 'System32\taskkill.exe'
            if (Test-Path -LiteralPath $taskkill -PathType Leaf) {
                & $taskkill /PID $processId /T /F 2>&1 | ForEach-Object { Write-Host $_ }
            } else {
                Stop-Process -Id $processId -Force -ErrorAction SilentlyContinue
            }
            throw "[$Phase] Timed out after $TimeoutSeconds seconds. The process/window/SCM snapshot was captured before termination."
        }
        $process.Refresh()
        $exitCode = [int]$process.ExitCode
        # Preserve NSIS/helper diagnostics before the caller throws for a
        # nonzero installer result, not only when the process times out.
        Save-NoLagInstallerHookLogs -Phase $Phase -ExitCode ([string]$exitCode)
        Write-Host "[$Phase] Installer process exited with code $exitCode; hook logs captured."
        return $exitCode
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

function Invoke-NoLagServiceIpcRequest {
    param(
        [Parameter(Mandatory = $true)][string]$RequestId,
        [Parameter(Mandatory = $true)][ValidateSet('ping', 'get_status', 'disconnect')][string]$CommandType
    )

    $pipe = $null
    $writer = $null
    $reader = $null
    try {
        $pipe = [System.IO.Pipes.NamedPipeClientStream]::new('.', 'NoLag.Control.v1', [System.IO.Pipes.PipeDirection]::InOut)
        $pipe.Connect(8000)
        $encoding = [System.Text.UTF8Encoding]::new($false)
        $writer = [System.IO.StreamWriter]::new($pipe, $encoding, 1024, $true)
        $reader = [System.IO.StreamReader]::new($pipe, $encoding, $false, 1024, $true)
        $writer.AutoFlush = $true
        $request = [ordered]@{
            protocolVersion = 1
            requestId = $RequestId
            command = @{ type = $CommandType }
        }
        $writer.WriteLine(($request | ConvertTo-Json -Depth 5 -Compress))
        # NamedPipeClientStream does not support ReadTimeout. Bound the response
        # with Task.Wait instead, then unwrap the result without changing IPC.
        $readTask = $reader.ReadLineAsync()
        if (-not $readTask.Wait(8000)) {
            throw "Timed out waiting for NoLag service IPC response for '$CommandType'."
        }
        $responseLine = $readTask.GetAwaiter().GetResult()
        if ([string]::IsNullOrWhiteSpace($responseLine)) {
            throw "NoLag service returned an empty IPC response for '$CommandType'."
        }
        $response = $responseLine | ConvertFrom-Json -ErrorAction Stop
        if ([int]$response.protocolVersion -ne 1 -or [string]$response.requestId -ne $RequestId) {
            throw "NoLag service IPC response did not match request '$RequestId'."
        }
        return $response
    }
    finally {
        if ($null -ne $reader) { $reader.Dispose() }
        if ($null -ne $writer) { $writer.Dispose() }
        if ($null -ne $pipe) { $pipe.Dispose() }
    }
}

function Test-NoLagInstalledDesktopLaunch {
    param([Parameter(Mandatory = $true)][string]$Phase)

    $startupLog = Join-Path $env:LOCALAPPDATA 'NoLag\logs\startup.log'
    Remove-Item -LiteralPath $startupLog -Force -ErrorAction SilentlyContinue
    $desktop = Start-Process -FilePath $DesktopExe -PassThru
    try {
        $deadline = [DateTime]::UtcNow.AddSeconds(12)
        $started = $false
        do {
            $desktop.Refresh()
            if ($desktop.HasExited) {
                throw "[$Phase] Installed NoLag desktop exited during startup (exit code $($desktop.ExitCode))."
            }
            if (Test-Path -LiteralPath $startupLog -PathType Leaf) {
                $startupText = Get-Content -LiteralPath $startupLog -Raw -ErrorAction SilentlyContinue
                if ($startupText -match 'NoLag desktop process started\.') {
                    $started = $true
                    break
                }
            }
            Start-Sleep -Milliseconds 250
        } while ([DateTime]::UtcNow -lt $deadline)

        if (-not $started) {
            throw "[$Phase] Installed desktop process stayed alive but did not write its startup marker: $startupLog"
        }
        Write-Host "[$Phase] PASS: installed desktop launched and wrote its startup marker."
    }
    finally {
        $desktop.Refresh()
        if (-not $desktop.HasExited) {
            $closed = $false
            try { $closed = $desktop.CloseMainWindow() } catch { }
            if ($closed) { [void]$desktop.WaitForExit(8000) } else { [void]$desktop.WaitForExit(2000) }
            $desktop.Refresh()
            if (-not $desktop.HasExited) {
                & (Join-Path $env:SystemRoot 'System32\taskkill.exe') /PID $desktop.Id /T /F
                [void]$desktop.WaitForExit(10000)
            }
        }
        $desktop.Dispose()
        if (Test-Path -LiteralPath $startupLog -PathType Leaf) {
            Copy-Item -LiteralPath $startupLog -Destination (Join-Path $LogDirectory "$($Phase -replace '[^A-Za-z0-9_-]', '-')-desktop-startup.log") -Force
        }
    }
}

function Test-NoLagDisconnectRecovery {
    param([Parameter(Mandatory = $true)][string]$Phase)

    $before = Invoke-NoLagServiceIpcRequest -RequestId 'nolag-before-disconnect' -CommandType 'get_status'
    if (-not $before.ok) {
        throw "[$Phase] Service status request failed before Disconnect: $($before.error.message)"
    }
    Write-Host "[$Phase] Pre-disconnect service state: $($before.status.serviceState); redirected=$($before.status.trafficRedirected)."

    $disconnect = Invoke-NoLagServiceIpcRequest -RequestId 'nolag-disconnect-smoke' -CommandType 'disconnect'
    if (-not $disconnect.ok) {
        throw "[$Phase] Service Disconnect request failed: $($disconnect.error.message)"
    }
    if ($disconnect.status.trafficRedirected) {
        throw "[$Phase] Service still reports redirected traffic after Disconnect."
    }

    $after = Invoke-NoLagServiceIpcRequest -RequestId 'nolag-after-disconnect' -CommandType 'get_status'
    if (-not $after.ok -or $after.status.trafficRedirected) {
        throw "[$Phase] Service did not recover to its normal, non-redirecting state after Disconnect."
    }
    $service = Wait-NoLagServiceRunning -Phase "$Phase-after-disconnect"
    Write-Host "[$Phase] PASS: Disconnect is idempotent, the IPC pipe responds again, service remains Running ($($service.StartMode)), and no traffic is redirected."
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

    Write-Host "[$Phase] Running NSIS uninstaller silently and synchronously."
    # NSIS normally copies the uninstaller to %TEMP% and exits the original
    # process early. _?=$InstallRoot prevents that self-copy so WaitForExit
    # observes the real uninstall section, hooks, service cleanup, and result.
    # Per NSIS syntax this final argument is intentionally unquoted.
    $uninstallArguments = @('/S', "_?=$InstallRoot")
    $exitCode = Invoke-NoLagInstallerProcess -Path $Uninstaller -Phase "$Phase-uninstaller" -Arguments $uninstallArguments
    if ($exitCode -ne 0) {
        throw "[$Phase] NSIS uninstaller returned exit code $exitCode."
    }

    $scExe = Join-Path $env:SystemRoot 'System32\sc.exe'
    $serviceQuery = @(& $scExe queryex $ServiceName 2>&1 | ForEach-Object { [string]$_ })
    $serviceQueryExit = $LASTEXITCODE
    $protectedKeyExists = Test-RegistryKeyExists 'SOFTWARE\NoLag'
    $arpEntries = @(Get-NoLagArpEntries)
    $winDivertScExe = Join-Path $env:SystemRoot 'System32\sc.exe'
    $winDivertQuery = @(& $winDivertScExe queryex 'WinDivert' 2>&1 | ForEach-Object { [string]$_ })
    $winDivertQueryExit = $LASTEXITCODE
    $winDivertQc = @(& $winDivertScExe qc 'WinDivert' 2>&1 | ForEach-Object { [string]$_ })
    $winDivertQcExit = $LASTEXITCODE
    $winDivertServiceKeyValues = @{}
    $serviceRegistry = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine,
        [Microsoft.Win32.RegistryView]::Registry64
    )
    try {
        $winDivertServiceKey = $serviceRegistry.OpenSubKey('SYSTEM\CurrentControlSet\Services\WinDivert', $false)
        if ($null -ne $winDivertServiceKey) {
            try {
                foreach ($name in @('ImagePath', 'Start', 'Type', 'ObjectName', 'DisplayName')) {
                    $winDivertServiceKeyValues[$name] = $winDivertServiceKey.GetValue(
                        $name,
                        $null,
                        [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
                    )
                }
            }
            finally { $winDivertServiceKey.Dispose() }
        }
    }
    finally { $serviceRegistry.Dispose() }
    $pendingFileRenameOperations = @()
    $sessionManagerRegistry = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine,
        [Microsoft.Win32.RegistryView]::Registry64
    )
    try {
        $sessionManagerKey = $sessionManagerRegistry.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager', $false)
        if ($null -ne $sessionManagerKey) {
            try {
                $pendingFileRenameOperations = @($sessionManagerKey.GetValue(
                    'PendingFileRenameOperations',
                    @(),
                    [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
                ))
            }
            finally { $sessionManagerKey.Dispose() }
        }
    }
    finally { $sessionManagerRegistry.Dispose() }
    $remainingSnapshot = @()
    if (Test-Path -LiteralPath $InstallRoot -PathType Container) {
        $remainingSnapshot = @(Get-ChildItem -LiteralPath $InstallRoot -Force -Recurse |
            Select-Object FullName, PSIsContainer, Length, Attributes)
    }
    $postUninstallSnapshot = [pscustomobject]@{
        CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
        Phase = $Phase
        InstallerExitCode = $exitCode
        ServiceQueryExitCode = $serviceQueryExit
        ServiceQuery = $serviceQuery
        ProtectedRegistryKeyExists = $protectedKeyExists
        ArpEntries = $arpEntries
        WinDivertServiceQueryExitCode = $winDivertQueryExit
        WinDivertServiceQuery = $winDivertQuery
        WinDivertServiceConfigExitCode = $winDivertQcExit
        WinDivertServiceConfig = $winDivertQc
        WinDivertServiceRegistry = $winDivertServiceKeyValues
        PendingFileRenameOperations = $pendingFileRenameOperations
        InstallTree = $remainingSnapshot
    }
    $snapshotFile = Join-Path $LogDirectory "$($Phase -replace '[^A-Za-z0-9_-]', '-')-post-uninstall-state.json"
    $postUninstallSnapshot | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $snapshotFile -Encoding UTF8
    Write-Host "[$Phase] Post-uninstall snapshot: service sc.exe exit=$serviceQueryExit; SOFTWARE\\NoLag exists=$protectedKeyExists; ARP entries=$($arpEntries.Count); remaining files=$($remainingSnapshot.Count)."
    $serviceQuery | ForEach-Object { Write-Host "[$Phase] SCM NoLag: $_" }
    Write-Host "[$Phase] WinDivert sc.exe query exit=$winDivertQueryExit; config exit=$winDivertQcExit."
    $winDivertQuery | ForEach-Object { Write-Host "[$Phase] SCM WinDivert: $_" }
    $winDivertQc | ForEach-Object { Write-Host "[$Phase] SCM WinDivert config: $_" }
    Write-Host "[$Phase] WinDivert registry: $(ConvertTo-Json -InputObject $winDivertServiceKeyValues -Compress -Depth 5)"
    Write-Host "[$Phase] PendingFileRenameOperations: $(ConvertTo-Json -InputObject $pendingFileRenameOperations -Compress -Depth 4)"

    Wait-NoLagServiceRemoved -Phase $Phase
    $pendingDriverDelete = $false
    if (Test-Path -LiteralPath $InstallRoot -PathType Container) {
        $remainingFiles = @(Get-ChildItem -LiteralPath $InstallRoot -File -Force -Recurse -ErrorAction Stop)
        $remainingDirectories = @(Get-ChildItem -LiteralPath $InstallRoot -Directory -Force -Recurse -ErrorAction Stop)
        $driverPath = Join-Path $InstallRoot 'drivers\WinDivert64.sys'
        $driverDirectory = Join-Path $InstallRoot 'drivers'

        if (Test-Path -LiteralPath $driverPath -PathType Leaf) {
            $unexpectedFiles = @($remainingFiles | Where-Object {
                -not [string]::Equals($_.FullName, $driverPath, [System.StringComparison]::OrdinalIgnoreCase) -and
                -not [string]::Equals($_.FullName, $Uninstaller, [System.StringComparison]::OrdinalIgnoreCase)
            })
            $unexpectedDirectories = @($remainingDirectories | Where-Object {
                -not [string]::Equals($_.FullName, $driverDirectory, [System.StringComparison]::OrdinalIgnoreCase)
            })
            if ($unexpectedFiles.Count -gt 0 -or $unexpectedDirectories.Count -gt 0) {
                $list = @($unexpectedFiles | ForEach-Object FullName)
                throw "[$Phase] NSIS left unexpected NoLag payload after uninstall: $($list -join '; ')"
            }

            if (Test-Path -LiteralPath $Uninstaller -PathType Leaf) {
                Write-Host "[$Phase] Removing only the known self-uninstaller now that its process has exited."
                Remove-Item -LiteralPath $Uninstaller -Force -ErrorAction Stop
            }

            # NSIS /REBOOTOK must have registered this exact locked driver for
            # deletion. The raw queue and driver-service state were saved above.
            $registry = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
                [Microsoft.Win32.RegistryHive]::LocalMachine,
                [Microsoft.Win32.RegistryView]::Registry64
            )
            try {
                $sessionManager = $registry.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager', $false)
                if ($null -ne $sessionManager) {
                    try {
                        $pending = @($sessionManager.GetValue(
                            'PendingFileRenameOperations',
                            @(),
                            [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
                        ))
                        $expectedDriver = [System.IO.Path]::GetFullPath($driverPath)
                        for ($i = 0; $i -lt ($pending.Count - 1); $i += 2) {
                            $source = [string]$pending[$i]
                            $destination = [string]$pending[$i + 1]
                            $normalizedSource = $source -replace '^(?:\*\d+)?\\\?\?\\', ''
                            if ([string]::Equals($normalizedSource, $expectedDriver, [System.StringComparison]::OrdinalIgnoreCase) -and
                                [string]::IsNullOrEmpty($destination)) {
                                $pendingDriverDelete = $true
                                break
                            }
                        }
                    }
                    finally { $sessionManager.Dispose() }
                }
            }
            finally { $registry.Dispose() }

            if (-not $pendingDriverDelete) {
                $rawQueue = ConvertTo-Json -InputObject $pendingFileRenameOperations -Compress -Depth 4
                $driverRegistry = ConvertTo-Json -InputObject $winDivertServiceKeyValues -Compress -Depth 4
                throw "[$Phase] WinDivert64.sys remains but no exact reboot-delete pair was found. WinDivert SCM query exit=$winDivertQueryExit; config exit=$winDivertQcExit; service registry=$driverRegistry; PendingFileRenameOperations=$rawQueue"
            }
            Write-Host "[$Phase] PASS: application/service/registry files are removed; only the locked WinDivert64.sys remains and its exact deletion is queued at reboot."
        } elseif ($remainingFiles.Count -eq 1 -and
            [string]::Equals($remainingFiles[0].FullName, $Uninstaller, [System.StringComparison]::OrdinalIgnoreCase)) {
            Write-Host "[$Phase] Only the self-uninstaller remains after NSIS /REBOOTOK; deleting it after the process exited."
            Remove-Item -LiteralPath $Uninstaller -Force -ErrorAction Stop
        } elseif ($remainingFiles.Count -eq 1 -and
            [string]::Equals($remainingFiles[0].FullName, $Uninstaller, [System.StringComparison]::OrdinalIgnoreCase)) {
            Write-Host "[$Phase] Only the self-uninstaller remains after NSIS /REBOOTOK; deleting it after the process exited."
            Remove-Item -LiteralPath $Uninstaller -Force -ErrorAction Stop
        } elseif ($remainingFiles.Count -gt 0) {
            $list = @($remainingFiles | ForEach-Object FullName)
            throw "[$Phase] NSIS left NoLag payload files behind: $($list -join '; ')"
        }

        if (-not $pendingDriverDelete -and (Test-Path -LiteralPath $InstallRoot)) {
            Remove-Item -LiteralPath $InstallRoot -Recurse -Force -ErrorAction Stop
        }
    }
    if (-not $pendingDriverDelete -and (Test-Path -LiteralPath $InstallRoot)) {
        throw "[$Phase] NSIS left the install directory behind after uninstall cleanup: $InstallRoot"
    }
    if (@(Get-NoLagArpEntries).Count -ne 0) {
        throw "[$Phase] NSIS left a NoLag Apps & Features entry behind."
    }
    if (Test-RegistryKeyExists 'SOFTWARE\NoLag') {
        throw "[$Phase] NSIS left HKLM\SOFTWARE\NoLag behind."
    }

    # WinDivert is shared system-wide. Only this package's exact service image
    # may be considered ours; if it remains in the registry, SCM must prove it
    # is already marked for deletion or no longer installed.
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine,
        [Microsoft.Win32.RegistryView]::Registry64
    )
    try {
        $key = $base.OpenSubKey('SYSTEM\CurrentControlSet\Services\WinDivert', $false)
        if ($null -ne $key) {
            try {
                $imagePath = [string]$key.GetValue('ImagePath')
                $imagePath = [Environment]::ExpandEnvironmentVariables($imagePath.Trim().Trim('"'))
                $imagePath = $imagePath -replace '^\\\?\?\\', ''
                $imagePath = $imagePath -replace '^\\\\\?\\', ''
                if ($imagePath -and [System.IO.Path]::IsPathRooted($imagePath)) {
                    $resolved = [System.IO.Path]::GetFullPath($imagePath)
                    $expectedDriver = [System.IO.Path]::GetFullPath((Join-Path $InstallRoot 'drivers\WinDivert64.sys'))
                    if ([string]::Equals($resolved, $expectedDriver, [System.StringComparison]::OrdinalIgnoreCase)) {
                        $scExe = Join-Path $env:SystemRoot 'System32\sc.exe'
                        $driverServiceOutput = @(& $scExe query 'WinDivert' 2>&1 | ForEach-Object { [string]$_ })
                        $driverServiceExitCode = $LASTEXITCODE
                        if ($driverServiceExitCode -eq 1072) {
                            Write-Host "[$Phase] PASS: this install's WinDivert service is marked for deletion by SCM (1072)."
                        } elseif ($driverServiceExitCode -eq 1060) {
                            Write-Host "[$Phase] PASS: this install's WinDivert service is no longer registered (1060)."
                        } elseif ($driverServiceExitCode -eq 0) {
                            $stateText = $driverServiceOutput -join ' '
                            throw "[$Phase] NoLag-owned WinDivert service is still registered after uninstall (SCM exit 0): $stateText; ImagePath=$resolved"
                        } else {
                            $stateText = $driverServiceOutput -join ' '
                            throw "[$Phase] Could not prove NoLag-owned WinDivert service deletion (SCM exit $driverServiceExitCode): $stateText; ImagePath=$resolved"
                        }
                    } else {
                        Write-Host "[$Phase] Leaving external/shared WinDivert service untouched (ImagePath=$resolved)."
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
    Write-Host "Previous installer fixture: $(if ([string]::IsNullOrWhiteSpace($PreviousInstallerPath)) { 'not used: clean-current-version lane' } else { $PreviousInstallerPath })"
    Write-Host "Current installer: $InstallerPath"

    if ($DiagnosticOnly) {
        # This is a symptom-reproduction lane for the original shipped 0.1.0
        # binary. A reproduced hang is a successful diagnostic observation,
        # not an installation/lifecycle pass.
        try {
            $exitCode = Invoke-NoLagInstallerProcess -Path $InstallerPath -Phase 'original-shipped-0.1.0-diagnostic' -TimeoutSeconds 90
            throw "Original installer exited within the diagnostic window (exit code $exitCode); the expected hang was not reproduced."
        }
        catch {
            $diagnosticError = $_
            $snapshotPath = Join-Path $LogDirectory 'original-shipped-0-1-0-diagnostic-before-kill.json'
            if ($diagnosticError.Exception.Message -like '*Timed out after 90 seconds*' -and
                (Test-Path -LiteralPath $snapshotPath -PathType Leaf)) {
                Invoke-LegacyRegistrationHelperProbe
                Write-Warning 'DIAGNOSTIC ONLY: reproduced the original 0.1.0 installer hang and captured pre-kill process/window/SCM state plus a separate post-capture registration-helper probe.'
                Write-Host "Pre-kill snapshot: $snapshotPath"
            } else {
                throw $diagnosticError
            }
        }
    } else {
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

        if ([string]::IsNullOrWhiteSpace($PreviousInstallerPath)) {
            Invoke-NoLagInstaller -Path $InstallerPath -Phase 'current-0.1.1-clean-install'
            Test-NoLagInstalled -Phase 'current-0.1.1-clean-install'
            Test-NoLagInstalledDesktopLaunch -Phase 'current-0.1.1-clean-install'
            Test-NoLagDisconnectRecovery -Phase 'current-0.1.1-clean-install'
            Invoke-NoLagUninstall -Phase 'current-0.1.1-clean-uninstall'
            Write-Host 'PASS: current 0.1.1 clean install and uninstall completed independently.'
        } else {
            # This is explicitly the rebuilt 0.1.0 legacy fixture; it is not the
            # original shipped binary. The latter is diagnosed separately.
            Invoke-NoLagInstaller -Path $PreviousInstallerPath -Phase 'rebuilt-0.1.0-fixture-fresh-install'
            Test-NoLagInstalled -Phase 'rebuilt-0.1.0-fixture-fresh-install'

            Invoke-NoLagInstaller -Path $InstallerPath -Phase 'major-upgrade-0.1.0-fixture-to-0.1.1'
            Test-NoLagInstalled -Phase 'major-upgrade-0.1.0-fixture-to-0.1.1'

            Invoke-NoLagInstaller -Path $InstallerPath -Phase 'same-version-reinstall'
            Test-NoLagInstalled -Phase 'same-version-reinstall'
            Test-NoLagInstalledDesktopLaunch -Phase 'same-version-reinstall'
            Test-NoLagDisconnectRecovery -Phase 'same-version-reinstall'

            Invoke-NoLagUninstall -Phase 'upgrade-lane-final-uninstall'
            Write-Host 'PASS: rebuilt 0.1.0 fixture install, upgrade to 0.1.1, same-version reinstall, and final uninstall.'
        }
    }
}
finally {
    # Do not run another UI-based uninstaller during the original-binary
    # diagnostic lane. That runner is disposable and its pre-kill evidence
    # must remain the primary result, not be obscured by a second timeout.
    if (-not $DiagnosticOnly) {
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
    }
    Stop-Transcript | Out-Null
}
