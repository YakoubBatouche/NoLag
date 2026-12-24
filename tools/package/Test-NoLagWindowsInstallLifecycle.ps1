#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$InstallerPath
)

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'The NoLag install lifecycle test must run on Windows.' }
$installer = (Resolve-Path -LiteralPath $InstallerPath).Path
$installRoot = Join-Path $env:ProgramFiles 'NoLag'
$appExe = Join-Path $installRoot 'nolag-desktop.exe'
$uninstaller = Join-Path $installRoot 'uninstall.exe'
$serviceExe = Join-Path $installRoot 'nolag-service.exe'
$driver = Join-Path $installRoot 'drivers\WinDivert64.sys'
$serviceName = 'NoLagNetworkService'
$upgradeHelper = Join-Path (Split-Path -Parent $PSScriptRoot) '..\apps\desktop\src-tauri\windows\Prepare-NoLagUpgrade.ps1'
$upgradeHelper = (Resolve-Path -LiteralPath $upgradeHelper).Path
$installerDiagnosticLog = Join-Path $env:TEMP 'NoLagInstallerDiagnostics.log'
$serviceRegistrationLog = Join-Path $env:TEMP 'NoLagServiceRegistration.log'
$serviceRemovalLog = Join-Path $env:TEMP 'NoLagServiceRemoval.log'
$registryView = [Microsoft.Win32.RegistryView]::Registry64
$baseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $registryView)
$uninstallSubkey = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NoLag'

function Get-RegistrySubKey {
    param([string]$Path)
    return $baseKey.OpenSubKey($Path, $false)
}

function Test-RegistrySubKeyExists {
    param([string]$Path)
    $key = Get-RegistrySubKey $Path
    if ($null -eq $key) { return $false }
    $key.Dispose()
    return $true
}

function Write-InstallerProcessSnapshot {
    param([int]$ProcessId)

    Write-Host "---- Installer process diagnostics (PID $ProcessId) ----"
    $processes = @(Get-Process -ErrorAction SilentlyContinue | Where-Object {
        $_.Id -eq $ProcessId -or $_.ProcessName -match 'NoLag|powershell|msiexec'
    } | Select-Object Id, ProcessName, Responding, MainWindowTitle)
    if ($processes.Count -eq 0) {
        Write-Warning 'No matching installer or helper processes remain.'
    } else {
        $processes | Format-Table -AutoSize | Out-String | Write-Host
    }
    Write-Host '---- End installer process diagnostics ----'
}

function Invoke-BoundedInstallerProcess {
    param(
        [Parameter(Mandatory = $true)][string]$Executable,
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [Parameter(Mandatory = $true)][string]$Phase,
        [ValidateRange(30, 1800)][int]$TimeoutSeconds = 180
    )

    Write-Host "[$Phase] Starting: $Executable $($Arguments -join ' ')"
    $process = Start-Process -FilePath $Executable -ArgumentList $Arguments -PassThru
    try {
        if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
            Write-Warning "[$Phase] Process exceeded the $TimeoutSeconds-second limit (PID $($process.Id))."
            Write-InstallerProcessSnapshot -ProcessId $process.Id
            try {
                $process.Kill($true)
                [void]$process.WaitForExit(10000)
            } catch {
                Write-Warning "Could not terminate the full installer process tree: $($_.Exception.Message)"
                try { Stop-Process -Id $process.Id -Force -ErrorAction Stop } catch { }
            }
            throw "[$Phase] Timed out after $TimeoutSeconds seconds. The process tree was terminated. See process diagnostics above."
        }

        $process.Refresh()
        if ($process.ExitCode -ne 0) {
            Write-InstallerProcessSnapshot -ProcessId $process.Id
            Write-Host "---- Partial NoLag installation state ($Phase) ----"
            if (Test-Path -LiteralPath $installRoot -PathType Container) {
                Get-ChildItem -LiteralPath $installRoot -Force -Recurse -ErrorAction SilentlyContinue |
                    Select-Object FullName, Length, LastWriteTime |
                    Format-Table -AutoSize | Out-String | Write-Host
            } else {
                Write-Host "Install directory is missing: $installRoot"
            }
            $serviceState = Get-CimInstance -ClassName Win32_Service -Filter "Name='$serviceName'" -ErrorAction SilentlyContinue
            if ($null -eq $serviceState) {
                Write-Host 'NoLagNetworkService is not registered.'
            } else {
                $serviceState | Select-Object Name, State, StartMode, PathName, ProcessId |
                    Format-List | Out-String | Write-Host
            }
            Write-Host "Uninstall registry key exists: $(Test-RegistrySubKeyExists $uninstallSubkey)"
            Write-Host "Protected service registry key exists: $(Test-RegistrySubKeyExists 'SOFTWARE\NoLag')"
            Write-Host '---- End partial NoLag installation state ----'
            if (Test-Path -LiteralPath $serviceRegistrationLog -PathType Leaf) {
                Write-Host "---- NoLag service registration log: $serviceRegistrationLog ----"
                Get-Content -LiteralPath $serviceRegistrationLog -Tail 150 | ForEach-Object { Write-Host $_ }
                Write-Host '---- End NoLag service registration log ----'
            } else {
                Write-Warning 'NoLag service registration log was not created.'
            }
            if (Test-Path -LiteralPath $serviceRemovalLog -PathType Leaf) {
                Write-Host "---- NoLag service removal log: $serviceRemovalLog ----"
                Get-Content -LiteralPath $serviceRemovalLog -Tail 150 | ForEach-Object { Write-Host $_ }
                Write-Host '---- End NoLag service removal log ----'
            } else {
                Write-Warning 'NoLag service removal log was not created.'
            }
            if (Test-Path -LiteralPath $installerDiagnosticLog -PathType Leaf) {
                Write-Host "---- NSIS installer diagnostic log: $installerDiagnosticLog ----"
                Get-Content -LiteralPath $installerDiagnosticLog -Tail 100 | ForEach-Object { Write-Host $_ }
                Write-Host '---- End NSIS installer diagnostic log ----'
            } else {
                Write-Warning 'NSIS installer diagnostic log was not created; the failure occurred before the custom pre-install hook.'
            }
            throw "[$Phase] Process exited with code $($process.ExitCode). See process and NSIS diagnostics above."
        }
        Write-Host "[$Phase] Process exited successfully (PID $($process.Id))."
    }
    finally {
        $process.Dispose()
    }
}

function Invoke-NoLagInstaller {
    param([string]$Phase)
    # NSIS accepts /S and /D=...; /LOG is not a standard NSIS installer switch.
    # /D must be the final argument and must not be quoted, even with spaces.
    $arguments = @('/S', "/D=$installRoot")
    Write-Host "[$Phase] Running NoLag setup silently into: $installRoot"
    Invoke-BoundedInstallerProcess -Executable $installer -Arguments $arguments -Phase $Phase -TimeoutSeconds 180
}

function Wait-NoLagServiceRemoved {
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    do {
        $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$serviceName'" -ErrorAction SilentlyContinue
        if ($null -eq $service) { return }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)
    throw 'NoLagNetworkService remained registered after uninstall.'
}

function Test-NoLagInstall {
    param([string]$Phase)
    foreach ($path in @($appExe, $uninstaller, $serviceExe, $driver)) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "[$Phase] Required installed file is missing: $path" }
    }
    $service = Get-Service -Name $serviceName -ErrorAction Stop
    try {
        if ($service.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Running) {
            throw "[$Phase] NoLagNetworkService is not running. Current state: $($service.Status)."
        }
    }
    finally { $service.Dispose() }
    $uninstallKey = Get-RegistrySubKey $uninstallSubkey
    if ($null -eq $uninstallKey) { throw "[$Phase] Windows Apps & Features registration is missing." }
    try {
        $uninstallString = [string]$uninstallKey.GetValue('UninstallString')
        if ([string]::IsNullOrWhiteSpace($uninstallString) -or -not (Test-Path -LiteralPath $uninstaller -PathType Leaf)) {
            throw "[$Phase] Windows uninstall registration does not point to a real uninstaller."
        }
    }
    finally { $uninstallKey.Dispose() }
    $protectedConfig = Get-RegistrySubKey 'SOFTWARE\NoLag'
    if ($null -eq $protectedConfig) { throw "[$Phase] Protected NoLag service configuration was not created." }
    $protectedConfig.Dispose()

    Write-Host "[$Phase] Installed files, Windows service, and uninstall registry registration verified."
    Write-Host "[$Phase] Testing the installed desktop process startup..."
    $app = Start-Process -FilePath $appExe -PassThru
    try {
        Start-Sleep -Seconds 8
        $app.Refresh()
        if ($app.HasExited) { throw "[$Phase] Installed NoLag desktop exited during startup (exit code $($app.ExitCode))." }
    }
    finally {
        $app.Refresh()
        if (-not $app.HasExited) {
            Stop-Process -Id $app.Id -Force -ErrorAction SilentlyContinue
            Wait-Process -Id $app.Id -Timeout 10 -ErrorAction SilentlyContinue
        }
    }
}

function Invoke-NoLagUninstall {
    param([string]$Phase)
    Write-Host "[$Phase] Running NoLag uninstaller silently..."
    # _?= keeps the uninstaller in its actual install directory; it must be last.
    Write-Host "[$Phase] Running NoLag uninstaller silently from: $installRoot"
    Invoke-BoundedInstallerProcess -Executable $uninstaller -Arguments @('/S', "_?=$installRoot") -Phase "$Phase uninstall" -TimeoutSeconds 180
    Wait-NoLagServiceRemoved
    if (Test-Path -LiteralPath $appExe) { throw "[$Phase] Desktop executable remains after uninstall." }
    if (Test-Path -LiteralPath $serviceExe) { throw "[$Phase] NoLag service executable remains after uninstall." }
    if (Test-RegistrySubKeyExists $uninstallSubkey) { throw "[$Phase] Stale Windows Apps & Features registration remains after uninstall." }
    if (Test-RegistrySubKeyExists 'SOFTWARE\NoLag') { throw "[$Phase] Protected NoLag service configuration remains after uninstall." }
    Write-Host "[$Phase] Uninstall removed the service, application, and registry entries."
}

try {
    if (Test-Path -LiteralPath $installRoot) { throw "Unexpected pre-existing NoLag install directory on clean runner: $installRoot" }
    if ($null -ne (Get-Service -Name $serviceName -ErrorAction SilentlyContinue)) { throw 'Unexpected pre-existing NoLagNetworkService on clean runner.' }
    if (Test-RegistrySubKeyExists $uninstallSubkey) { throw 'Unexpected pre-existing NoLag uninstall registration on clean runner.' }
    if (Test-RegistrySubKeyExists 'SOFTWARE\NoLag') { throw 'Unexpected pre-existing protected NoLag registry key on clean runner.' }

    # Verify the exact upgrade preflight independently before invoking NSIS.
    $preflightMarkers = Join-Path $env:RUNNER_TEMP ('nolag-preflight-markers-' + [guid]::NewGuid().ToString('N'))
    $preflightLog = Join-Path $env:RUNNER_TEMP 'nolag-upgrade-preflight.log'
    New-Item -ItemType Directory -Path $preflightMarkers -Force | Out-Null
    try {
        Write-Host 'Running the NoLag upgrade preflight directly before the NSIS test.'
        try {
            & $upgradeHelper -InstallRoot $installRoot -MarkerDirectory $preflightMarkers *>&1 |
                Tee-Object -FilePath $preflightLog
        }
        catch {
            throw "Direct NoLag upgrade preflight failed: $($_.Exception.Message). See $preflightLog."
        }
        if (@(Get-ChildItem -LiteralPath $preflightMarkers -File).Count -ne 0) {
            throw 'A clean runner unexpectedly requested preservation of an existing WinDivert driver.'
        }
        Write-Host 'Direct NoLag upgrade preflight passed.'
    }
    finally {
        Remove-Item -LiteralPath $preflightMarkers -Recurse -Force -ErrorAction SilentlyContinue
    }

    foreach ($diagnostic in @($installerDiagnosticLog, $serviceRegistrationLog)) {
        if (Test-Path -LiteralPath $diagnostic) { Remove-Item -LiteralPath $diagnostic -Force }
    }

    # Reproduce the user's failure: a failed old uninstall left only the Tauri
    # uninstall key behind while the actual NoLag installation directory is gone.
    $stale = $baseKey.CreateSubKey($uninstallSubkey)
    try {
        $stale.SetValue('', $installRoot, [Microsoft.Win32.RegistryValueKind]::String)
        $stale.SetValue('DisplayName', 'NoLag', [Microsoft.Win32.RegistryValueKind]::String)
        $stale.SetValue('DisplayVersion', '0.1.0', [Microsoft.Win32.RegistryValueKind]::String)
        $stale.SetValue('Publisher', 'NoLag', [Microsoft.Win32.RegistryValueKind]::String)
        $stale.SetValue('InstallLocation', ('"' + $installRoot + '"'), [Microsoft.Win32.RegistryValueKind]::String)
        $stale.SetValue('UninstallString', ('"' + $uninstaller + '"'), [Microsoft.Win32.RegistryValueKind]::String)
        $stale.Flush()
    }
    finally { $stale.Dispose() }
    Write-Host 'Seeded the exact stale NoLag uninstall registration with no installed files.'
    Write-Host "Lifecycle test install target: $installRoot"
    Write-Host "Lifecycle test installer: $installer"

    Invoke-NoLagInstaller 'stale-registration recovery'
    Test-NoLagInstall 'stale-registration recovery'

    # Re-run setup over an installed copy while the NoLag service is live.
    # This exercises the user's former WinDivert file-in-use failure path:
    # preflight must stop/disable the service, preserve only exact pinned files
    # that remain locked, and finish registration without leaving a half-install.
    Invoke-NoLagInstaller 'in-place upgrade'
    Test-NoLagInstall 'in-place upgrade'
    Invoke-NoLagUninstall 'first uninstall'

    Invoke-NoLagInstaller 'clean reinstall'
    Test-NoLagInstall 'clean reinstall'
    Invoke-NoLagUninstall 'second uninstall'

    Write-Host 'PASS: stale-registration recovery, real install, installed-app startup, uninstall, and clean reinstall/uninstall lifecycle all passed.'
}
finally {
    $baseKey.Dispose()
}
