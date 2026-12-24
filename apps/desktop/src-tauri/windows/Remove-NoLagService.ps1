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

function Write-RemovalLog {
    param([Parameter(Mandatory = $true)][string]$Message)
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

# The installer uses the 64-bit registry view even when NSIS launches the
# 32-bit Windows PowerShell host. Use that same explicit view here; HKLM:\
# provider paths can otherwise be redirected to Wow6432Node on 64-bit Windows.
Write-RemovalLog 'Opening the 64-bit HKLM registry view for protected configuration cleanup.'
$registryBase = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
    [Microsoft.Win32.RegistryHive]::LocalMachine,
    [Microsoft.Win32.RegistryView]::Registry64
)
try {
    $configKey = $registryBase.OpenSubKey('SOFTWARE\NoLag', $true)
    if ($null -ne $configKey) {
        $configKey.Dispose()
        Write-RemovalLog 'Deleting protected HKLM\SOFTWARE\NoLag.'
        $registryBase.DeleteSubKeyTree('SOFTWARE\NoLag', $false)
    } else {
        Write-RemovalLog 'No protected configuration key exists in the 64-bit HKLM view.'
    }

    $remainingKey = $registryBase.OpenSubKey('SOFTWARE\NoLag', $false)
    if ($null -ne $remainingKey) {
        $remainingKey.Dispose()
        throw 'HKLM\SOFTWARE\NoLag still exists after the 64-bit registry delete operation.'
    }
    Write-RemovalLog 'Verified that protected HKLM\SOFTWARE\NoLag is absent.'
}
finally {
    $registryBase.Dispose()
}
Write-RemovalLog 'NoLag service stopped and disabled/removed. Protected NoLag session configuration was deleted.'
}
catch {
    $removalError = $_
    Write-RemovalLog "FAILED: $($removalError.Exception.GetType().FullName): $($removalError.Exception.Message)"
    if ($removalError.ScriptStackTrace) { Write-RemovalLog "PowerShell stack: $($removalError.ScriptStackTrace)" }
    if ($removalError.Exception.InnerException) { Write-RemovalLog "Inner exception: $($removalError.Exception.InnerException.Message)" }
    throw $removalError
}
