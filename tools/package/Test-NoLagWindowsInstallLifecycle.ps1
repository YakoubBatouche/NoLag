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

function Write-InstallerLogTail {
    param([string]$Path)
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        Write-Host "---- Installer log tail: $Path ----"
        Get-Content -LiteralPath $Path -Tail 100 | ForEach-Object { Write-Host $_ }
        Write-Host '---- End installer log ----'
    } else {
        Write-Warning "The installer did not create its expected log: $Path"
    }
}

function Invoke-BoundedInstallerProcess {
    param(
        [Parameter(Mandatory = $true)][string]$Executable,
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [Parameter(Mandatory = $true)][string]$Phase,
        [Parameter(Mandatory = $true)][string]$LogPath,
        [ValidateRange(30, 1800)][int]$TimeoutSeconds = 600
    )

    Write-Host "[$Phase] Starting: $Executable $($Arguments -join ' ')"
    $process = Start-Process -FilePath $Executable -ArgumentList $Arguments -PassThru
    try {
        if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
            Write-Warning "[$Phase] Process exceeded the $TimeoutSeconds-second limit (PID $($process.Id))."
            Write-InstallerLogTail -Path $LogPath
            try {
                $process.Kill($true)
                [void]$process.WaitForExit(10000)
            } catch {
                Write-Warning "Could not terminate the full installer process tree: $($_.Exception.Message)"
                try { Stop-Process -Id $process.Id -Force -ErrorAction Stop } catch { }
            }
            throw "[$Phase] Timed out after $TimeoutSeconds seconds. The process was terminated. Log: $LogPath"
        }

        $process.Refresh()
        if ($process.ExitCode -ne 0) {
            Write-InstallerLogTail -Path $LogPath
            throw "[$Phase] Process exited with code $($process.ExitCode). Log: $LogPath"
        }
        Write-Host "[$Phase] Process exited successfully (PID $($process.Id))."
    }
    finally {
        $process.Dispose()
    }
}

function Invoke-NoLagInstaller {
    param([string]$Phase)
    $log = Join-Path $env:RUNNER_TEMP ("nolag-install-" + ($Phase -replace '[^a-zA-Z0-9]+', '-') + ".log")
    Write-Host "[$Phase] Running NoLag setup silently. NSIS log: $log"
    Invoke-BoundedInstallerProcess -Executable $installer -Arguments @('/S', "/LOG=$log") -Phase $Phase -LogPath $log -TimeoutSeconds 300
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
    $log = Join-Path $env:RUNNER_TEMP ("nolag-uninstall-" + ($Phase -replace '[^a-zA-Z0-9]+', '-') + ".log")
    Write-Host "[$Phase] Running NoLag uninstaller silently. NSIS log: $log"
    Invoke-BoundedInstallerProcess -Executable $uninstaller -Arguments @('/S', "/LOG=$log") -Phase "$Phase uninstall" -LogPath $log -TimeoutSeconds 300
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
    Invoke-NoLagUninstall 'first uninstall'

    Invoke-NoLagInstaller 'clean reinstall'
    Test-NoLagInstall 'clean reinstall'
    Invoke-NoLagUninstall 'second uninstall'

    Write-Host 'PASS: stale-registration recovery, real install, installed-app startup, uninstall, and clean reinstall/uninstall lifecycle all passed.'
}
finally {
    $baseKey.Dispose()
}
