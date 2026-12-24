#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Repair', 'Uninstall')]
    [string]$Operation,

    [Parameter(Mandatory = $true)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$InstallerPath
)

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'The active tunnel lifecycle test must run on Windows.' }
$RepositoryRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$InstallerPath = (Resolve-Path -LiteralPath $InstallerPath).Path
$InstallRoot = Join-Path $env:ProgramFiles 'NoLag'
$ServiceName = 'NoLagNetworkService'
$DataDirectory = Join-Path $env:LOCALAPPDATA 'NoLag\LocalRelay'
$ProvisionerExe = Join-Path $RepositoryRoot 'target\release\nolag-provisioner.exe'
$PrivateKeyPath = Join-Path $DataDirectory 'coordinator-private.hex'
$PublicKeyPath = Join-Path $DataDirectory 'coordinator-public.hex'
$TokenPath = Join-Path $DataDirectory 'admin-token.hex'
$PolicyPath = Join-Path $DataDirectory 'relay-policy.json'
$ProvisionPath = Join-Path $DataDirectory 'active-session-provision.json'
$ImportScript = Join-Path $RepositoryRoot 'tools\provision\Import-NoLagProvision.ps1'
$InitializeScript = Join-Path $RepositoryRoot 'tools\local-relay\Initialize-NoLagLocalRelay.ps1'
$StartRelayScript = Join-Path $RepositoryRoot 'tools\local-relay\Start-NoLagLocalRelay.ps1'
$StopRelayScript = Join-Path $RepositoryRoot 'tools\local-relay\Stop-NoLagLocalRelay.ps1'
$GameRoot = Join-Path $env:RUNNER_TEMP 'NoLag-ActiveTunnelGame'
$GameSource = Join-Path $GameRoot 'Program.cs'
$GameExe = Join-Path $GameRoot 'League of Legends.exe'
$GameLog = Join-Path $GameRoot 'sent-packets.log'
$LogDirectory = if (-not [string]::IsNullOrWhiteSpace($env:RUNNER_TEMP)) {
    Join-Path $env:RUNNER_TEMP 'NoLag-MSI-Logs'
} else {
    Join-Path $env:TEMP 'NoLag-MSI-Logs'
}
New-Item -ItemType Directory -Path $LogDirectory -Force | Out-Null
New-Item -ItemType Directory -Path $GameRoot -Force | Out-Null

function Get-MsiProductCode {
    $installer = $null
    $database = $null
    $view = $null
    $record = $null
    try {
        $installer = New-Object -ComObject WindowsInstaller.Installer
        $database = $installer.OpenDatabase($InstallerPath, 0)
        $quote = [string][char]96
        $query = "SELECT $quote" + "Value" + "$quote FROM $quote" + "Property" + "$quote WHERE $quote" + "Property" + "$quote='ProductCode'"
        $view = $database.OpenView($query)
        $view.Execute()
        $record = $view.Fetch()
        if ($null -eq $record) { throw 'The MSI ProductCode could not be read.' }
        return [string]$record.StringData(1)
    }
    finally {
        foreach ($obj in @($record, $view, $database, $installer)) {
            if ($null -ne $obj -and [System.Runtime.InteropServices.Marshal]::IsComObject($obj)) {
                [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($obj)
            }
        }
    }
}

function Send-ServiceCommand {
    param(
        [Parameter(Mandatory = $true)][hashtable]$Command,
        [int]$ReadTimeoutMilliseconds = 30000
    )
    $pipe = [System.IO.Pipes.NamedPipeClientStream]::new('.', 'NoLag.Control.v1', [System.IO.Pipes.PipeDirection]::InOut)
    $writer = $null
    $reader = $null
    try {
        $pipe.Connect(10000)
        $pipe.ReadTimeout = $ReadTimeoutMilliseconds
        $encoding = [System.Text.UTF8Encoding]::new($false)
        $writer = [System.IO.StreamWriter]::new($pipe, $encoding, 1024, $true)
        $reader = [System.IO.StreamReader]::new($pipe, $encoding, $false, 1024, $true)
        $writer.AutoFlush = $true
        $request = @{
            protocolVersion = 1
            requestId = [Guid]::NewGuid().ToString('N')
            command = $Command
        } | ConvertTo-Json -Depth 8 -Compress
        $writer.WriteLine($request)
        $line = $reader.ReadLine()
        if ([string]::IsNullOrWhiteSpace($line)) { throw 'NoLag service returned an empty IPC response.' }
        return ($line | ConvertFrom-Json -ErrorAction Stop)
    }
    finally {
        if ($null -ne $reader) { $reader.Dispose() }
        if ($null -ne $writer) { $writer.Dispose() }
        $pipe.Dispose()
    }
}

function Wait-ForObservedGameFlow {
    $deadline = [DateTime]::UtcNow.AddSeconds(60)
    do {
        $response = Send-ServiceCommand -Command @{ type = 'get_status' }
        if (-not $response.ok) { throw "NoLag status request failed: $($response.error.message)" }
        if (-not $response.status.captureAvailable -or -not $response.status.flowObserverActive) {
            throw "WinDivert FLOW observer is unavailable: $($response.status.flowObserverMessage)"
        }
        $flows = @($response.status.observedGameDestinations | Where-Object {
            $_.gameId -eq 'league-of-legends' -and $_.address -eq '1.1.1.1' -and [int]$_.port -eq 53 -and $_.active
        })
        if ($flows.Count -gt 0) {
            Write-Host 'Synthetic League process produced an observed public UDP flow to 1.1.1.1:53.'
            return
        }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)
    throw 'The NoLag service did not observe the synthetic League UDP flow within 60 seconds.'
}

function Start-SyntheticGame {
    if (Test-Path -LiteralPath $GameLog) { Remove-Item -LiteralPath $GameLog -Force }
    $process = Start-Process -FilePath $GameExe -ArgumentList ('"' + $GameLog + '"') -PassThru
    Start-Sleep -Seconds 2
    $process.Refresh()
    if ($process.HasExited) { throw "Synthetic League process exited during startup (code $($process.ExitCode))." }
    return $process
}

function Stop-SyntheticGame($process) {
    if ($null -ne $process) {
        $process.Refresh()
        if (-not $process.HasExited) {
            Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
            Wait-Process -Id $process.Id -Timeout 10 -ErrorAction SilentlyContinue
        }
        $process.Dispose()
    }
}

function Wait-ServiceRunning {
    $deadline = [DateTime]::UtcNow.AddSeconds(60)
    do {
        $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
        if ($null -ne $service -and $service.State -eq 'Running') { return $service }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)
    throw 'NoLagNetworkService did not return to Running after the MSI operation.'
}

function Invoke-MsiWhileConnected {
    param([Parameter(Mandatory = $true)][string]$Action)
    $safeName = $Action -replace '[^A-Za-z0-9-]', '-'
    $logPath = Join-Path $LogDirectory "NoLag-MSI-active-$safeName.log"
    if (Test-Path -LiteralPath $logPath) { Remove-Item -LiteralPath $logPath -Force }
    $quotedLog = '"' + $logPath + '"'
    if ($Action -eq 'Repair') {
        $arguments = '/i "' + $InstallerPath + '" /qn /norestart REINSTALL=ALL REINSTALLMODE=amus INSTALLDIR="' + $InstallRoot + '" /l*v ' + $quotedLog
    } else {
        $productCode = Get-MsiProductCode
        $arguments = '/x ' + $productCode + ' /qn /norestart /l*v ' + $quotedLog
    }

    Write-Host "[$Action-active-tunnel] Starting msiexec while NoLag reports trafficRedirected=true."
    $msiexec = Join-Path $env:SystemRoot 'System32\msiexec.exe'
    $process = Start-Process -FilePath $msiexec -ArgumentList $arguments -PassThru
    try {
        if (-not $process.WaitForExit(600000)) {
            try { $process.Kill() } catch {}
            throw "[$Action-active-tunnel] Windows Installer exceeded 600 seconds."
        }
        $process.Refresh()
        if ($process.ExitCode -eq 3010) { throw "[$Action-active-tunnel] Windows Installer requested a reboot (3010)." }
        if ($process.ExitCode -ne 0) { throw "[$Action-active-tunnel] msiexec returned exit code $($process.ExitCode)." }
        if (-not (Test-Path -LiteralPath $logPath -PathType Leaf)) { throw "[$Action-active-tunnel] MSI verbose log is missing." }
        $logText = Get-Content -LiteralPath $logPath -Raw
        if ($logText -match '(?im)Property\(S\):\s*ReplacedInUseFiles\s*=\s*[1-9][0-9]*') {
            throw "[$Action-active-tunnel] Windows Installer reported ReplacedInUseFiles."
        }
        if ($logText -match '(?im)Windows Installer requires a system restart|MainEngineThread is returning 3010|Restart required\.') {
            throw "[$Action-active-tunnel] Windows Installer log contains a reboot request."
        }
        Write-Host "[$Action-active-tunnel] MSI completed with exit code 0 and no in-use-file or reboot indication."
    }
    finally { $process.Dispose() }
}

$gameProcess = $null
$relayStarted = $false
try {
    if (-not (Test-Path -LiteralPath $InstallRoot -PathType Container)) {
        throw "NoLag is not installed at the expected test path: $InstallRoot"
    }

    # This is a synthetic process with the supported game's executable name.
    # It sends small DNS UDP queries to one public resolver, not real League traffic.
    & $InitializeScript -RepositoryRoot $RepositoryRoot
    foreach ($required in @($ProvisionerExe, (Join-Path $RepositoryRoot 'target\release\nolag-relay.exe'))) {
        if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
            throw "Local relay initialization did not produce the required binary: $required"
        }
    }
    $policyJson = '{"allowedDestinations":["1.1.1.1/32"],"allowedUdpPorts":[{"start":53,"end":53}]}' + [Environment]::NewLine
    [System.IO.File]::WriteAllText($PolicyPath, $policyJson, [System.Text.UTF8Encoding]::new($false))

    $env:NOLAG_RELAY_ADMIN_TOKEN = (Get-Content -LiteralPath $TokenPath -Raw).Trim()
    $env:NOLAG_COORDINATOR_PUBLIC_KEY = (Get-Content -LiteralPath $PublicKeyPath -Raw).Trim()
    & $StartRelayScript -RepositoryRoot $RepositoryRoot
    $health = Invoke-RestMethod -Uri 'http://127.0.0.1:8088/healthz' -TimeoutSec 5
    if ($null -eq $health) { throw 'The loopback relay health endpoint returned no response.' }
    $relayStarted = $true

    if (Test-Path -LiteralPath $ProvisionPath) { Remove-Item -LiteralPath $ProvisionPath -Force }
    $issueArgs = @(
        'issue-session',
        '--signing-key', $PrivateKeyPath,
        '--admin-url', 'http://127.0.0.1:8090',
        '--relay-address', '127.0.0.1:4434',
        '--game-id', 'league-of-legends',
        '--region-id', 'stockholm',
        '--lifetime-secs', '3600',
        '--udp-destination', '1.1.1.1:53',
        '--output', $ProvisionPath
    )
    & $ProvisionerExe @issueArgs
    if ($LASTEXITCODE -ne 0) { throw 'The signed local session could not be issued.' }
    $publicKey = (Get-Content -LiteralPath $PublicKeyPath -Raw).Trim()
    & $ImportScript -ProvisionPath $ProvisionPath -CoordinatorPublicKey $publicKey
    if (Test-Path -LiteralPath $ProvisionPath) { Remove-Item -LiteralPath $ProvisionPath -Force }

    $compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    if (-not (Test-Path -LiteralPath $compiler -PathType Leaf)) {
        throw 'The Windows .NET Framework C# compiler is unavailable for the synthetic process test.'
    }
    $source = @'
using System;
using System.IO;
using System.Net.Sockets;
using System.Threading;
internal static class Program
{
    private static int Main(string[] args)
    {
        if (args.Length != 1) return 2;
        using (var writer = new StreamWriter(args[0], true))
        using (var udp = new UdpClient())
        {
            writer.AutoFlush = true;
            udp.Connect("1.1.1.1", 53);
            byte[] query = new byte[] { 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x01, 0x00, 0x01 };
            while (true)
            {
                try { udp.Send(query, query.Length); writer.WriteLine(DateTime.UtcNow.Ticks); }
                catch (SocketException) { writer.WriteLine("send-failed"); }
                Thread.Sleep(100);
            }
        }
    }
}
'@
    [System.IO.File]::WriteAllText($GameSource, $source, [System.Text.UTF8Encoding]::new($false))
    & $compiler /nologo /target:exe ('/out:"' + $GameExe + '"') $GameSource
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $GameExe -PathType Leaf)) {
        throw 'Could not compile the synthetic League UDP process.'
    }

    $gameProcess = Start-SyntheticGame
    Wait-ForObservedGameFlow
    $connect = Send-ServiceCommand -Command @{
        type = 'connect'
        gameId = 'league-of-legends'
        regionId = 'stockholm'
        routingMode = 'smart'
    } -ReadTimeoutMilliseconds 120000
    if (-not $connect.ok -or -not $connect.status.trafficRedirected) {
        $detail = if ($connect.error) { $connect.error.message } else { $connect.status.message }
        throw "NoLag could not establish an active loopback tunnel: $detail"
    }
    Write-Host 'Active tunnel verified: NoLag status reports trafficRedirected=true.'

    $beforeCount = if (Test-Path -LiteralPath $GameLog) { @(Get-Content -LiteralPath $GameLog).Count } else { 0 }
    Invoke-MsiWhileConnected -Action $Operation
    Start-Sleep -Seconds 2
    $gameProcess.Refresh()
    if ($gameProcess.HasExited) { throw "Synthetic game process exited during active-tunnel $Operation." }
    $afterCount = if (Test-Path -LiteralPath $GameLog) { @(Get-Content -LiteralPath $GameLog).Count } else { 0 }
    if ($afterCount -le $beforeCount) {
        throw "The synthetic game process did not continue sending UDP after active-tunnel $Operation."
    }

    if ($Operation -eq 'Repair') {
        $null = Wait-ServiceRunning
        $status = Send-ServiceCommand -Command @{ type = 'get_status' }
        if (-not $status.ok -or -not $status.status.captureAvailable) {
            throw 'The NoLag service did not restore its capture observer after active-tunnel repair.'
        }
        # The old UDP socket cannot generate a new FLOW-established event after
        # observer restart, so deliberately recreate the synthetic socket.
        Stop-SyntheticGame $gameProcess
        $gameProcess = Start-SyntheticGame
        Wait-ForObservedGameFlow
        $reconnect = Send-ServiceCommand -Command @{
            type = 'connect'
            gameId = 'league-of-legends'
            regionId = 'stockholm'
            routingMode = 'smart'
        } -ReadTimeoutMilliseconds 120000
        if (-not $reconnect.ok -or -not $reconnect.status.trafficRedirected) {
            throw 'NoLag could not establish a new tunnel after repair.'
        }
        $null = Send-ServiceCommand -Command @{ type = 'disconnect' }
        Write-Host 'PASS: MSI repair completed while the local UDP tunnel was active; service restarted and a fresh session reconnected.'
    } else {
        $deadline = [DateTime]::UtcNow.AddSeconds(30)
        do {
            $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
            if ($null -eq $service) { break }
            Start-Sleep -Milliseconds 500
        } while ([DateTime]::UtcNow -lt $deadline)
        if ($null -ne $service) { throw 'NoLagNetworkService remained registered after active-tunnel uninstall.' }
        foreach ($file in @(
            (Join-Path $InstallRoot 'nolag-service.exe'),
            (Join-Path $InstallRoot 'drivers\WinDivert.dll'),
            (Join-Path $InstallRoot 'drivers\WinDivert64.sys')
        )) {
            if (Test-Path -LiteralPath $file) { throw "Active-tunnel uninstall left a NoLag file: $file" }
        }
        $registry = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
            [Microsoft.Win32.RegistryHive]::LocalMachine,
            [Microsoft.Win32.RegistryView]::Registry64
        )
        try {
            $key = $registry.OpenSubKey('SOFTWARE\NoLag', $false)
            if ($null -ne $key) { $key.Dispose(); throw 'Active-tunnel uninstall left HKLM\SOFTWARE\NoLag.' }
        }
        finally { $registry.Dispose() }
        Write-Host 'PASS: MSI uninstall completed while the local UDP tunnel was active; the synthetic process continued sending after service removal.'
    }
}
finally {
    Stop-SyntheticGame $gameProcess
    if ($relayStarted -or (Test-Path -LiteralPath (Join-Path $DataDirectory 'relay.pid'))) {
        & $StopRelayScript
    }
    Remove-Item -LiteralPath $DataDirectory -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $GameRoot -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item Env:NOLAG_RELAY_ADMIN_TOKEN -ErrorAction SilentlyContinue
    Remove-Item Env:NOLAG_COORDINATOR_PUBLIC_KEY -ErrorAction SilentlyContinue
}
