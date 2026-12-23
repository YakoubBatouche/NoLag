#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$scExe = Join-Path $env:SystemRoot 'System32\sc.exe'
$serviceName = 'NoLagScArgsSmoke' + [Guid]::NewGuid().ToString('N').Substring(0, 12)
$testRoot = Join-Path $env:TEMP ('NoLag Sc Args ' + [Guid]::NewGuid().ToString('N'))
$testExe = Join-Path $testRoot 'NoLagService.exe'
$quotedTestExe = '"' + $testExe + '"'
$created = $false

function Invoke-TestSc {
    param([Parameter(Mandatory = $true)][string[]]$Arguments)
    $output = & $script:scExe @Arguments 2>&1
    $exitCode = $LASTEXITCODE
    $output | ForEach-Object { Write-Host $_ }
    if ($exitCode -ne 0) {
        throw "sc.exe $($Arguments[0]) failed with exit code $exitCode."
    }
}

try {
    New-Item -ItemType Directory -Path $testRoot -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\svchost.exe') -Destination $testExe

    # Use the same argument boundaries as Register-NoLagService.ps1. The executable
    # path deliberately contains spaces. The test service is created/configured but
    # never started, so this does not run svchost or alter network settings.
    Invoke-TestSc -Arguments @(
        'create', $serviceName,
        'binPath=', $quotedTestExe,
        'start=', 'demand',
        'obj=', 'LocalSystem',
        'DisplayName=', 'NoLag SC Argument Smoke Test'
    )
    $created = $true

    Invoke-TestSc -Arguments @(
        'config', $serviceName,
        'binPath=', $quotedTestExe,
        'start=', 'auto',
        'obj=', 'LocalSystem'
    )

    $record = Get-CimInstance Win32_Service -Filter ("Name='" + $serviceName + "'")
    if ($null -eq $record) { throw 'SCM did not return the smoke-test service.' }
    if ($record.PathName -notmatch [regex]::Escape($testExe)) {
        throw "SCM stored an unexpected binary path: $($record.PathName)"
    }
    if ($record.StartMode -ne 'Auto') {
        throw "SCM stored an unexpected start mode: $($record.StartMode)"
    }
    if ($record.StartName -ne 'LocalSystem') {
        throw "SCM stored an unexpected service account: $($record.StartName)"
    }

    Write-Host 'Windows service registration argument smoke test passed.'
}
finally {
    if ($created) {
        & $scExe delete $serviceName *> $null
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "Could not remove temporary smoke-test service $serviceName."
        }
    }
    if (Test-Path -LiteralPath $testRoot) {
        Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
