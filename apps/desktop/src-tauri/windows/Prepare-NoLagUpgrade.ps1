#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$InstallRoot,

    [Parameter(Mandatory = $true)]
    [string]$MarkerDirectory
)

$ErrorActionPreference = 'Stop'
$serviceName = 'NoLagNetworkService'
$expectedDllSha256 = 'c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2'
$expectedSysSha256 = '8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2'

$root = [System.IO.Path]::GetFullPath($InstallRoot).TrimEnd('\')
$expectedServiceExe = [System.IO.Path]::GetFullPath((Join-Path $root 'nolag-service.exe'))
$expectedServicePath = '"' + $expectedServiceExe + '"'
[void][System.IO.Directory]::CreateDirectory($MarkerDirectory)
foreach ($marker in 'keep-WinDivert.dll', 'keep-WinDivert64.sys') {
    $markerPath = Join-Path $MarkerDirectory $marker
    if (Test-Path -LiteralPath $markerPath) {
        Remove-Item -LiteralPath $markerPath -Force
    }
}

# Stop only the exact NoLag service installed under this selected directory.
# A service with the same name but a different executable path is not ours.
$service = Get-CimInstance -ClassName Win32_Service -Filter ("Name='" + $serviceName + "'") -ErrorAction SilentlyContinue
if ($null -ne $service) {
    if ($service.PathName -cne $expectedServicePath) {
        throw "The existing $serviceName service points to an unexpected executable. Refusing to stop or replace it."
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

    # Do not start copying while the old service process still owns WinDivert handles.
    $deadline = [DateTime]::UtcNow.AddSeconds(15)
    do {
        $service = Get-CimInstance -ClassName Win32_Service -Filter ("Name='" + $serviceName + "'") -ErrorAction SilentlyContinue
        if ($null -eq $service -or ($service.State -eq 'Stopped' -and [uint32]$service.ProcessId -eq 0)) {
            break
        }
        Start-Sleep -Milliseconds 250
    } while ([DateTime]::UtcNow -lt $deadline)

    if ($null -ne $service -and ($service.State -ne 'Stopped' -or [uint32]$service.ProcessId -ne 0)) {
        throw 'The NoLag service did not fully release its process and WinDivert handles. Restart Windows before installing this update.'
    }
}

# The service may already have been deleted by the old uninstaller. Still wait for
# its process image to exit before testing whether Windows released the driver DLL.
$processDeadline = [DateTime]::UtcNow.AddSeconds(15)
do {
    $remainingProcesses = @(Get-CimInstance -ClassName Win32_Process -Filter "Name='nolag-service.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.ExecutablePath -and [System.IO.Path]::GetFullPath($_.ExecutablePath) -ieq $expectedServiceExe })
    if ($remainingProcesses.Count -eq 0) {
        break
    }
    Start-Sleep -Milliseconds 250
} while ([DateTime]::UtcNow -lt $processDeadline)

if ($remainingProcesses.Count -gt 0) {
    throw 'The previous NoLag service process is still exiting and has not released its WinDivert handles. Restart Windows before updating.'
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
        # Exclusive read/write access is a conservative check that no process or
        # image section still holds the old driver/DLL open for replacement.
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

    $actualHash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne $ExpectedHash) {
        throw "$([System.IO.Path]::GetFileName($Path)) is still locked and does not match the pinned WinDivert package. Restart Windows to release it before updating. Do not choose Ignore."
    }

    # The existing file is already byte-for-byte the pinned, signature-verified
    # release. Leave it in place rather than trying to overwrite a loaded driver.
    [System.IO.File]::WriteAllText(
        (Join-Path $MarkerDirectory $MarkerName),
        'verified-existing-pinned-file',
        [System.Text.Encoding]::ASCII
    )
    Write-Host "Keeping the already verified pinned file because Windows still has it open: $Path"
}

Protect-LockedPinnedFile -Path (Join-Path $root 'drivers\WinDivert.dll') -ExpectedHash $expectedDllSha256 -MarkerName 'keep-WinDivert.dll'
Protect-LockedPinnedFile -Path (Join-Path $root 'drivers\WinDivert64.sys') -ExpectedHash $expectedSysSha256 -MarkerName 'keep-WinDivert64.sys'

Write-Host 'NoLag update preflight completed. Locked mismatched driver files are never overwritten or ignored.'
