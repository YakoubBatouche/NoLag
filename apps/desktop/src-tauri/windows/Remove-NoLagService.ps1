#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Import-Module Microsoft.PowerShell.Utility -ErrorAction Stop
$serviceName = 'NoLagNetworkService'
$scExe = Join-Path $env:SystemRoot 'System32\sc.exe'
$removalLog = Join-Path $env:TEMP 'NoLagServiceRemoval.log'
try { Remove-Item -LiteralPath $removalLog -Force -ErrorAction SilentlyContinue } catch { }

function Get-ScmServiceState {
    param([Parameter(Mandatory = $true)][string[]]$Output)

    foreach ($line in $Output) {
        if ([string]$line -match '^\s*STATE\s*:\s*\d+\s+([A-Z_]+)') {
            return $Matches[1]
        }
    }
    return $null
}

function Stop-OwnedWinDivertDriver {
    $installRoot = Split-Path -Parent $PSScriptRoot
    $expectedDriver = [System.IO.Path]::GetFullPath((Join-Path $installRoot 'drivers\WinDivert64.sys'))
    $registry = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine,
        [Microsoft.Win32.RegistryView]::Registry64
    )
    $imagePath = $null
    try {
        $driverKey = $registry.OpenSubKey('SYSTEM\CurrentControlSet\Services\WinDivert', $false)
        if ($null -eq $driverKey) {
            Write-RemovalLog 'No WinDivert driver service is registered.'
            return
        }
        try {
            $imagePath = [string]$driverKey.GetValue(
                'ImagePath',
                '',
                [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
            )
        }
        finally { $driverKey.Dispose() }
    }
    finally { $registry.Dispose() }

    if ([string]::IsNullOrWhiteSpace($imagePath)) {
        Write-RemovalLog 'WinDivert service has no ImagePath. Leaving it untouched as ownership cannot be established.'
        return
    }

    $normalizedImagePath = [Environment]::ExpandEnvironmentVariables($imagePath.Trim().Trim('"'))
    $normalizedImagePath = $normalizedImagePath -replace '^\\\?\?\\', ''
    $normalizedImagePath = $normalizedImagePath -replace '^\\\\\?\\', ''
    if (-not [System.IO.Path]::IsPathRooted($normalizedImagePath)) {
        Write-RemovalLog "WinDivert service uses a non-local image path '$imagePath'. Leaving it untouched."
        return
    }

    $resolvedImagePath = [System.IO.Path]::GetFullPath($normalizedImagePath)
    if (-not [string]::Equals(
        $resolvedImagePath,
        $expectedDriver,
        [System.StringComparison]::OrdinalIgnoreCase
    )) {
        Write-RemovalLog "WinDivert service image '$resolvedImagePath' is not this install's driver '$expectedDriver'. Leaving the shared/external service untouched."
        return
    }

    Write-RemovalLog "WinDivert driver service is owned by this install (ImagePath=$resolvedImagePath). Disabling, stopping, and removing only this service."

    $configOutput = & $scExe config 'WinDivert' 'start=' 'disabled' 2>&1
    $configExitCode = $LASTEXITCODE
    $configOutput | ForEach-Object { Write-RemovalLog ([string]$_) }
    if ($configExitCode -notin @(0, 1060, 1072)) {
        throw "Could not disable this install's WinDivert driver service (sc.exe exit code $configExitCode). NoLag files have been left in place."
    }

    $queryOutput = @(& $scExe query 'WinDivert' 2>&1 | ForEach-Object { [string]$_ })
    $queryExitCode = $LASTEXITCODE
    if ($queryExitCode -eq 1060) {
        Write-RemovalLog 'WinDivert service disappeared after disabling; no stop/delete is required.'
        return
    }
    if ($queryExitCode -eq 1072) {
        # ERROR_SERVICE_MARKED_FOR_DELETE does not include a query-state body.
        # Do not bind an empty response to Get-ScmServiceState or retry a
        # stop/open operation against a service Windows has already deleted.
        Write-RemovalLog 'WinDivert service is already marked for deletion. Windows will complete removal when its final service handle closes.'
        return
    }
    if ($queryExitCode -ne 0) {
        throw "Could not query this install's WinDivert service (sc.exe exit code $queryExitCode)."
    }

    $state = Get-ScmServiceState -Output $queryOutput
    if ($state -eq 'RUNNING' -or $state -eq 'STOP_PENDING') {
        if ($state -eq 'RUNNING') {
            Write-RemovalLog 'Stopping the still-loaded WinDivert kernel driver before deleting its image.'
            $stopOutput = & $scExe stop 'WinDivert' 2>&1
            $stopExitCode = $LASTEXITCODE
            $stopOutput | ForEach-Object { Write-RemovalLog ([string]$_) }
            if ($stopExitCode -notin @(0, 1062, 1072)) {
                throw "Could not stop this install's WinDivert kernel driver (sc.exe exit code $stopExitCode). NoLag files have been left in place."
            }
        }

        $deadline = [DateTime]::UtcNow.AddSeconds(30)
        do {
            Start-Sleep -Milliseconds 500
            $queryOutput = @(& $scExe query 'WinDivert' 2>&1 | ForEach-Object { [string]$_ })
            $queryExitCode = $LASTEXITCODE
            if ($queryExitCode -in @(1060, 1072)) { break }
            if ($queryExitCode -ne 0) {
                throw "WinDivert driver state query failed while stopping (sc.exe exit code $queryExitCode)."
            }
            $state = Get-ScmServiceState -Output $queryOutput
            if ($state -eq 'STOPPED') { break }
            if ($state -notin @('RUNNING', 'STOP_PENDING', 'STOPPED')) {
                throw "WinDivert driver entered unexpected SCM state '$state'."
            }
        } while ([DateTime]::UtcNow -lt $deadline)

        if ($queryExitCode -eq 0 -and $state -ne 'STOPPED') {
            throw "This install's WinDivert kernel driver did not reach STOPPED. NoLag files have been left in place."
        }
        Write-RemovalLog 'WinDivert kernel driver has stopped; its file handle can now be released.'
    } elseif ($state -eq 'STOPPED') {
        Write-RemovalLog "This install's WinDivert kernel driver is already STOPPED."
    } elseif ($queryExitCode -eq 1072) {
        Write-RemovalLog "This install's WinDivert driver service is already marked for deletion."
    } else {
        throw "WinDivert driver state '$state' is not safe for uninstall."
    }

    $deleteOutput = & $scExe delete 'WinDivert' 2>&1
    $deleteExitCode = $LASTEXITCODE
    $deleteOutput | ForEach-Object { Write-RemovalLog ([string]$_) }
    if ($deleteExitCode -notin @(0, 1060, 1072)) {
        throw "Could not delete this install's WinDivert service (sc.exe exit code $deleteExitCode). NoLag files have been left in place."
    }
    Write-RemovalLog "Owned WinDivert service delete request completed (sc.exe exit code $deleteExitCode)."
}

function Write-RemovalLog {
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Message
    )
    if ([string]::IsNullOrWhiteSpace($Message)) { return }
    $timestamp = [DateTime]::UtcNow.ToString('o')
    try { Add-Content -LiteralPath $removalLog -Value "[$timestamp] $Message" -Encoding UTF8 -ErrorAction Stop }
    catch { Write-Warning "Could not write NoLag service-removal log: $($_.Exception.Message)" }
    Write-Host $Message
}

try {
    Write-RemovalLog "Starting NoLag service removal. PowerShell=$($PSVersionTable.PSVersion), edition=$($PSVersionTable.PSEdition)."

# Prevent the service from loading WinDivert again after a reboot if deletion is
# pending. This is important on systems where Windows keeps a kernel image open.
Write-RemovalLog 'Checking the NoLag service state.'
$existing = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($null -ne $existing) {
    Write-RemovalLog 'Disabling NoLag automatic startup.'
    $scOutput = & $scExe config $serviceName 'start=' 'disabled' 2>&1
    $scExitCode = $LASTEXITCODE
    $scOutput | ForEach-Object { Write-Host $_ }
    if ($scExitCode -notin @(0, 1072)) {
        throw "Could not disable NoLag automatic startup (sc.exe exit code $scExitCode). NoLag files and configuration have been left in place."
    }

    $existing = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    if ($null -ne $existing -and $existing.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
        Stop-Service -Name $serviceName -Force -ErrorAction Stop
        $controller = [System.ServiceProcess.ServiceController]::new($serviceName)
        try {
            $controller.WaitForStatus(
                [System.ServiceProcess.ServiceControllerStatus]::Stopped,
                [TimeSpan]::FromSeconds(45)
            )
        }
        finally {
            $controller.Dispose()
        }
    }

    # The service must have stopped before its executable or driver files are
    # removed. Do not require SCM to forget the service record immediately:
    # Windows can legitimately report ERROR_SERVICE_MARKED_FOR_DELETE (1072)
    # until the last service handle closes.
    $deadline = [DateTime]::UtcNow.AddSeconds(20)
    do {
        $serviceState = Get-CimInstance -ClassName Win32_Service -Filter ("Name='" + $serviceName + "'")
        if ($null -eq $serviceState -or ($serviceState.State -eq 'Stopped' -and [uint32]$serviceState.ProcessId -eq 0)) {
            break
        }
        Start-Sleep -Milliseconds 250
    } while ([DateTime]::UtcNow -lt $deadline)

    if ($null -ne $serviceState -and ($serviceState.State -ne 'Stopped' -or [uint32]$serviceState.ProcessId -ne 0)) {
        throw 'The NoLag service process is still running. Automatic startup has been disabled. Restart Windows once, then retry uninstall.'
    }

    $deleteOutput = & $scExe delete $serviceName 2>&1
    $deleteExitCode = $LASTEXITCODE
    $deleteOutput | ForEach-Object { Write-Host $_ }
    if ($deleteExitCode -notin @(0, 1060, 1072)) {
        throw "Could not remove the NoLag service (sc.exe exit code $deleteExitCode). Automatic startup is disabled; retry uninstall after restarting Windows."
    }
    if ($deleteExitCode -eq 1072) {
        Write-Host 'The NoLag service is marked for deletion. Windows will complete removal when its final service handle closes.'
    }
}

# WinDivert's user-mode handle is opened by the NoLag service, but SCM may
# keep its kernel-driver service loaded after the user-mode service exits.
# Remove it only when its ImagePath resolves exactly to this package's .sys;
# never stop or delete a WinDivert service installed by another application.
Stop-OwnedWinDivertDriver

# The installer uses the 64-bit registry view even when NSIS launches the
# 32-bit Windows PowerShell host. Use that same explicit view here; HKLM:\
# provider paths can otherwise be redirected to Wow6432Node on 64-bit Windows.
Write-RemovalLog 'Service has been stopped and removed from SCM. Native NSIS will remove and verify the protected 64-bit registry configuration.'
}
catch {
    $removalError = $_
    Write-RemovalLog "FAILED: $($removalError.Exception.GetType().FullName): $($removalError.Exception.Message)"
    if ($removalError.ScriptStackTrace) { Write-RemovalLog "PowerShell stack: $($removalError.ScriptStackTrace)" }
    if ($removalError.Exception.InnerException) { Write-RemovalLog "Inner exception: $($removalError.Exception.InnerException.Message)" }
    throw $removalError
}
