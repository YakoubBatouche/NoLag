#requires -Version 5.1
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$DataDirectory = Join-Path $env:LOCALAPPDATA 'NoLag\LocalRelay'
$PidPath = Join-Path $DataDirectory 'relay.pid'
$RelayExe = Join-Path $PSScriptRoot '..\..\target\release\nolag-relay.exe'
$RelayExe = [System.IO.Path]::GetFullPath($RelayExe)

if (-not (Test-Path $PidPath)) {
    Write-Host 'No local relay PID file exists; nothing to stop.'
    return
}

$relayPid = 0
if (-not [int]::TryParse((Get-Content -Raw $PidPath).Trim(), [ref]$relayPid)) {
    throw 'The local relay PID file is invalid. Inspect it before removing it.'
}

$process = Get-Process -Id $relayPid -ErrorAction SilentlyContinue
if ($process) {
    $actualPath = [System.IO.Path]::GetFullPath($process.Path)
    if ($actualPath -ne $RelayExe) {
        throw "PID $relayPid no longer belongs to the NoLag relay. Refusing to stop an unrelated process."
    }
    Stop-Process -Id $relayPid -ErrorAction Stop
    Wait-Process -Id $relayPid -Timeout 10 -ErrorAction SilentlyContinue
}

Remove-Item $PidPath -Force
Write-Host 'Local NoLag relay stopped.'
