#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('valorant', 'league-of-legends', 'counter-strike-2')]
    [string]$GameId,
    [string]$OutputPath = (Join-Path $env:LOCALAPPDATA 'NoLag\LocalRelay\relay-policy.json')
)

$ErrorActionPreference = 'Stop'

function Test-PublicGameAddress {
    param([string]$Address)

    $ip = $null
    if (-not [System.Net.IPAddress]::TryParse($Address, [ref]$ip)) {
        return $false
    }

    if ($ip.IsIPv4MappedToIPv6) {
        return Test-PublicGameAddress -Address $ip.MapToIPv4().ToString()
    }

    if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
        $b = $ip.GetAddressBytes()
        if ($b[0] -eq 0 -or $b[0] -eq 10 -or $b[0] -eq 127 -or $b[0] -ge 224) { return $false }
        if ($b[0] -eq 169 -and $b[1] -eq 254) { return $false }
        if ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) { return $false }
        if ($b[0] -eq 192 -and $b[1] -eq 168) { return $false }
        if ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) { return $false }
        if ($b[0] -eq 192 -and $b[1] -eq 0 -and ($b[2] -eq 0 -or $b[2] -eq 2)) { return $false }
        if ($b[0] -eq 192 -and $b[1] -eq 88 -and $b[2] -eq 99) { return $false }
        if ($b[0] -eq 198 -and ($b[1] -eq 18 -or $b[1] -eq 19)) { return $false }
        if ($b[0] -eq 198 -and $b[1] -eq 51 -and $b[2] -eq 100) { return $false }
        if ($b[0] -eq 203 -and $b[1] -eq 0 -and $b[2] -eq 113) { return $false }
        return $true
    }

    if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
        if ($ip.IsIPv6Loopback -or $ip.IsIPv6LinkLocal -or $ip.IsIPv6Multicast -or $ip.IsIPv6SiteLocal) {
            return $false
        }
        $b = $ip.GetAddressBytes()
        if (($b[0] -band 0xE0) -ne 0x20) { return $false }
        if ($b[0] -eq 0x20 -and $b[1] -eq 0x01 -and $b[2] -eq 0x0D -and $b[3] -eq 0xB8) {
            return $false
        }
        return $true
    }

    return $false
}

$pipe = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'NoLag.Control.v1', [System.IO.Pipes.PipeDirection]::InOut)
$writer = $null
$reader = $null
$gameDestinations = @()
try {
    $pipe.Connect(5000)
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $writer = New-Object System.IO.StreamWriter($pipe, $utf8, 1024, $true)
    $reader = New-Object System.IO.StreamReader($pipe, [System.Text.Encoding]::UTF8, $false, 1024, $true)
    $writer.AutoFlush = $true

    $request = @{
        protocolVersion = 1
        requestId = ('local-policy-' + [guid]::NewGuid().ToString('N'))
        command = @{ type = 'get_status' }
    } | ConvertTo-Json -Compress -Depth 5

    $writer.WriteLine($request)
    $line = $reader.ReadLine()
    if ([string]::IsNullOrWhiteSpace($line)) {
        throw 'The NoLag service returned an empty status response.'
    }

    $response = $line | ConvertFrom-Json
    if (-not $response.ok) {
        $message = if ($response.error) { $response.error.message } else { 'unknown service error' }
        throw "NoLag service status request failed: $message"
    }
    if (-not $response.status.captureAvailable) {
        throw 'WinDivert FLOW observation is not active. Install the verified driver and start the NoLag service before exporting destinations.'
    }

    $allDestinations = @($response.status.observedGameDestinations)
    $gameDestinations = @($allDestinations | Where-Object { $_.gameId -eq $GameId })
}
finally {
    if ($reader) { $reader.Dispose() }
    if ($writer) { $writer.Dispose() }
    $pipe.Dispose()
}

if ($gameDestinations.Count -eq 0) {
    throw "No UDP destinations have been observed for $GameId. Start the game and wait until it reaches a live lobby, then run this script again."
}

$validDestinations = @()
$validPorts = @()
foreach ($entry in $gameDestinations) {
    $port = [int]$entry.port
    if ($port -lt 1 -or $port -gt 65535) { continue }
    if (-not (Test-PublicGameAddress -Address ([string]$entry.address))) { continue }

    $ip = [System.Net.IPAddress]::Parse([string]$entry.address)
    $prefix = if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) { 32 } else { 128 }
    $validDestinations += ($ip.ToString() + '/' + $prefix)
    $validPorts += $port
}

$destinationList = @($validDestinations | Sort-Object -Unique)
$portList = @($validPorts | Sort-Object -Unique)
if ($destinationList.Count -eq 0 -or $portList.Count -eq 0) {
    throw "No public UDP destinations were observed for $GameId. Nothing was written; the relay remains fail-closed."
}

$policy = @{
    allowedDestinations = $destinationList
    allowedUdpPorts = @($portList | ForEach-Object { @{ start = [int]$_; end = [int]$_ } })
}
$json = $policy | ConvertTo-Json -Depth 6
$outputDirectory = Split-Path -Parent $OutputPath
New-Item -ItemType Directory -Path $outputDirectory -Force | Out-Null
[System.IO.File]::WriteAllText($OutputPath, $json + [Environment]::NewLine, (New-Object System.Text.UTF8Encoding($false)))

Write-Host "Wrote an exact-observation policy for $GameId."
Write-Host ("Unique public destination IPs: {0}" -f $destinationList.Count)
Write-Host ("Unique UDP destination ports: {0}" -f $portList.Count)
Write-Host "Policy: $OutputPath"
Write-Host 'This snapshot may expire when the game changes region, session or server. Re-export it when endpoints rotate.'
