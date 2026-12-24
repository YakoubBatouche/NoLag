#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$InstallRoot,

    [Parameter(Mandatory = $true)]
    [string]$MarkerDirectory
)

$ErrorActionPreference = 'Stop'
Import-Module Microsoft.PowerShell.Utility -ErrorAction Stop
$serviceName = 'NoLagNetworkService'
$expectedDllSha256 = 'c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2'
$expectedSysSha256 = '8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2'

$root = [System.IO.Path]::GetFullPath($InstallRoot).TrimEnd('\')
$expectedServiceExe = [System.IO.Path]::GetFullPath((Join-Path $root 'nolag-service.exe'))
$scExe = Join-Path $env:SystemRoot 'System32\sc.exe'
[void][System.IO.Directory]::CreateDirectory($MarkerDirectory)
foreach ($marker in 'keep-WinDivert.dll', 'keep-WinDivert64.sys') {
    $markerPath = Join-Path $MarkerDirectory $marker
    if (Test-Path -LiteralPath $markerPath) {
        Remove-Item -LiteralPath $markerPath -Force
    }
}

# This exact service name is reserved for NoLag. Parse its image path and refuse
# to touch it if it no longer points to a NoLag service executable.
$serviceImageExe = $expectedServiceExe
$service = Get-CimInstance -ClassName Win32_Service -Filter ("Name='" + $serviceName + "'")
if ($null -ne $service) {
    $serviceImage = [string]$service.PathName
    if ($serviceImage -match '^\s*"([^"]+)"') {
        $serviceImageExe = [System.IO.Path]::GetFullPath($Matches[1])
    } elseif ($serviceImage -match '^\s*(.+?\.exe)(?:\s|$)') {
        # Older installations may have stored an unquoted Program Files path.
        # Capture through the executable suffix rather than splitting at spaces.
        $serviceImageExe = [System.IO.Path]::GetFullPath($Matches[1].Trim())
    } else {
        throw "The existing $serviceName service has an unrecognised image path. Refusing to change an unrelated service."
    }
    if ([System.IO.Path]::GetFileName($serviceImageExe) -ine 'nolag-service.exe') {
        throw "The existing $serviceName service does not point to nolag-service.exe. Refusing to change an unrelated service."
    }

    # Critical recovery fix: prevent this auto-start service from loading the
    # old WinDivert driver again after a reboot. The successful install restores
    # Automatic startup in Register-NoLagService.ps1.
    $scOutput = & $scExe config $serviceName 'start=' 'disabled' 2>&1
    $scExitCode = $LASTEXITCODE
    $scOutput | ForEach-Object { Write-Host $_ }
    if ($scExitCode -notin @(0, 1072)) {
        throw "Could not temporarily disable the NoLag service before upgrade (sc.exe exit code $scExitCode)."
    }
    if ($scExitCode -eq 1072) {
        Write-Host 'The NoLag service is already marked for deletion; continuing with its stopped files.'
    }

    if ($service.State -ne 'Stopped') {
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

    # Wait until the service has no process. The service remains Disabled if
    # an old driver is still locked, so rebooting cannot immediately reload it.
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    do {
        $service = Get-CimInstance -ClassName Win32_Service -Filter ("Name='" + $serviceName + "'")
        if ($null -eq $service -or ($service.State -eq 'Stopped' -and [uint32]$service.ProcessId -eq 0)) {
            break
        }
        Start-Sleep -Milliseconds 250
    } while ([DateTime]::UtcNow -lt $deadline)

    if ($null -ne $service -and ($service.State -ne 'Stopped' -or [uint32]$service.ProcessId -ne 0)) {
        throw 'The NoLag service did not fully stop. It has been disabled so it cannot reload the driver at reboot; restart Windows once, then retry setup.'
    }
}

# Also wait for a stale process from an older NoLag installation path.
$processDeadline = [DateTime]::UtcNow.AddSeconds(15)
do {
    $remainingProcesses = @(Get-CimInstance -ClassName Win32_Process -Filter "Name='nolag-service.exe'")
    if ($remainingProcesses.Count -eq 0) {
        break
    }
    Start-Sleep -Milliseconds 250
} while ([DateTime]::UtcNow -lt $processDeadline)

if ($remainingProcesses.Count -gt 0) {
    throw 'A NoLag service process is still exiting. The NoLag service has been disabled; restart Windows once, then retry setup.'
}

function Get-Sha256Hex {
    param([Parameter(Mandatory = $true)][string]$Path)

    $algorithm = [System.Security.Cryptography.SHA256]::Create()
    $stream = [System.IO.File]::OpenRead($Path)
    try {
        $bytes = $algorithm.ComputeHash($stream)
        return ([System.BitConverter]::ToString($bytes)).Replace('-', '').ToLowerInvariant()
    }
    finally {
        $stream.Dispose()
        $algorithm.Dispose()
    }
}

function Protect-LockedPinnedFile {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$ExpectedHash,
        [Parameter(Mandatory = $true)][string]$MarkerName
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return
    }

    $stream = $null
    $locked = $false
    try {
        $stream = [System.IO.File]::Open(
            $Path,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::ReadWrite,
            [System.IO.FileShare]::None
        )
    }
    catch [System.IO.IOException] {
        $locked = $true
    }
    finally {
        if ($null -ne $stream) {
            $stream.Dispose()
        }
    }

    if (-not $locked) {
        return
    }

    $actualHash = Get-Sha256Hex -Path $Path
    if ($actualHash -ne $ExpectedHash) {
        throw "$([System.IO.Path]::GetFileName($Path)) is still locked and does not match the pinned WinDivert package. The NoLag service is disabled to prevent it reloading at startup. Restart Windows once, then retry setup."
    }

    [System.IO.File]::WriteAllText(
        (Join-Path $MarkerDirectory $MarkerName),
        'verified-existing-pinned-file',
        [System.Text.Encoding]::ASCII
    )
    Write-Host "Keeping the already verified pinned file because Windows still has it open: $Path"
}

Protect-LockedPinnedFile -Path (Join-Path $root 'drivers\WinDivert.dll') -ExpectedHash $expectedDllSha256 -MarkerName 'keep-WinDivert.dll'
Protect-LockedPinnedFile -Path (Join-Path $root 'drivers\WinDivert64.sys') -ExpectedHash $expectedSysSha256 -MarkerName 'keep-WinDivert64.sys'

Write-Host 'NoLag upgrade preflight completed. The service is stopped and disabled until the installer registers the new version.'
