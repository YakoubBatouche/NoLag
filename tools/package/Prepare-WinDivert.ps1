#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$ArchivePath,

    [Parameter(Mandatory = $true)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$SourceArchivePath,

    [Parameter(Mandatory = $true)]
    [string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'

# Archive hashes confirmed by the upstream WinDivert project owner in issue #411.
$expectedArchiveSha256 = '63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15'
$expectedSourceSha256 = '8e904fbeef2a6180ffc533e9b636afd14282af7510e421a9cb381d978302acd9'
$expectedDllSha256 = 'c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2'
$expectedSysSha256 = '8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2'
$expectedSignerThumbprint = '043589F75FCE2795E7F2CC3E526D46784D5DDAB3'

$archive = (Resolve-Path -LiteralPath $ArchivePath).Path
$sourceArchive = (Resolve-Path -LiteralPath $SourceArchivePath).Path
$archiveHash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
$sourceHash = (Get-FileHash -LiteralPath $sourceArchive -Algorithm SHA256).Hash.ToLowerInvariant()

if ($archiveHash -ne $expectedArchiveSha256) {
    throw "WinDivert binary archive SHA-256 mismatch: $archiveHash"
}
if ($sourceHash -ne $expectedSourceSha256) {
    throw "WinDivert source archive SHA-256 mismatch: $sourceHash"
}

$tempDirectory = Join-Path ([System.IO.Path]::GetTempPath()) ('NoLag-WinDivert-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempDirectory | Out-Null
$stagingStarted = $false

try {
    Expand-Archive -LiteralPath $archive -DestinationPath $tempDirectory -Force
    $dllMatches = @(Get-ChildItem -LiteralPath $tempDirectory -Filter 'WinDivert.dll' -File -Recurse |
        Where-Object { $_.Directory.Name -ieq 'x64' })
    $sysMatches = @(Get-ChildItem -LiteralPath $tempDirectory -Filter 'WinDivert64.sys' -File -Recurse |
        Where-Object { $_.Directory.Name -ieq 'x64' })

    if ($dllMatches.Count -ne 1 -or $sysMatches.Count -ne 1) {
        throw "Expected exactly one x64 DLL and SYS file; found DLL=$($dllMatches.Count), SYS=$($sysMatches.Count)."
    }

    $dllHash = (Get-FileHash -LiteralPath $dllMatches[0].FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $sysHash = (Get-FileHash -LiteralPath $sysMatches[0].FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($dllHash -ne $expectedDllSha256) { throw "WinDivert.dll hash mismatch: $dllHash" }
    if ($sysHash -ne $expectedSysSha256) { throw "WinDivert64.sys hash mismatch: $sysHash" }

    $signature = Get-AuthenticodeSignature -FilePath $sysMatches[0].FullName
    if ($signature.Status -ne [System.Management.Automation.SignatureStatus]::Valid) {
        throw "WinDivert64.sys Authenticode verification failed: $($signature.Status) $($signature.StatusMessage)"
    }
    if ($null -eq $signature.SignerCertificate -or
        $signature.SignerCertificate.Thumbprint -ne $expectedSignerThumbprint) {
        throw 'WinDivert64.sys signer thumbprint does not match the pinned release signer.'
    }

    $licenseMatches = @(Get-ChildItem -LiteralPath $tempDirectory -File -Recurse |
        Where-Object { $_.Name -match '^(LICENSE|LICENSE\.txt|LICENSE\.md)$' })
    if ($licenseMatches.Count -lt 1) {
        throw 'The upstream licence text was not found in the binary archive.'
    }

    $driversDirectory = Join-Path $OutputDirectory 'drivers'
    $thirdPartyDirectory = Join-Path $OutputDirectory 'third_party'
    $manifestPath = Join-Path $OutputDirectory 'windivert-manifest.json'
    if ((Test-Path -LiteralPath $driversDirectory) -or
        (Test-Path -LiteralPath $thirdPartyDirectory) -or
        (Test-Path -LiteralPath $manifestPath)) {
        throw 'Output staging files already exist. Back them up or choose a new output directory.'
    }

    $stagingStarted = $true
    New-Item -ItemType Directory -Path $driversDirectory -Force | Out-Null
    New-Item -ItemType Directory -Path $thirdPartyDirectory -Force | Out-Null
    Copy-Item -LiteralPath $dllMatches[0].FullName -Destination (Join-Path $driversDirectory 'WinDivert.dll')
    Copy-Item -LiteralPath $sysMatches[0].FullName -Destination (Join-Path $driversDirectory 'WinDivert64.sys')
    Copy-Item -LiteralPath $licenseMatches[0].FullName -Destination (Join-Path $thirdPartyDirectory 'WinDivert-LICENSE.txt')
    Copy-Item -LiteralPath $sourceArchive -Destination (Join-Path $thirdPartyDirectory 'WinDivert-2.2.2-Source.zip')

    $manifest = [ordered]@{
        product = 'WinDivert'
        version = '2.2.2-A'
        architecture = 'x64'
        sourceRelease = 'https://github.com/basil00/WinDivert/releases/tag/v2.2.2'
        binaryArchiveSha256 = $archiveHash
        sourceArchiveSha256 = $sourceHash
        dllSha256 = $dllHash
        driverSha256 = $sysHash
        driverSignerThumbprint = $signature.SignerCertificate.Thumbprint
        driverSignerSubject = $signature.SignerCertificate.Subject
        signatureStatus = $signature.Status.ToString()
        stagedAtUtc = [DateTime]::UtcNow.ToString('o')
    }
    $manifestJson = $manifest | ConvertTo-Json -Depth 4
    [System.IO.File]::WriteAllText(
        $manifestPath,
        $manifestJson,
        (New-Object System.Text.UTF8Encoding($false))
    )

    Write-Host 'WinDivert 2.2.2-A x64 files staged and verified.'
    Write-Host "Drivers: $driversDirectory"
    Write-Host "Licence/source: $thirdPartyDirectory"
    Write-Host 'No antivirus settings were changed.'
}
catch {
    if ($stagingStarted) {
        Remove-Item -LiteralPath (Join-Path $OutputDirectory 'drivers') -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath (Join-Path $OutputDirectory 'third_party') -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath (Join-Path $OutputDirectory 'windivert-manifest.json') -Force -ErrorAction SilentlyContinue
    }
    throw
}
finally {
    Remove-Item -LiteralPath $tempDirectory -Recurse -Force -ErrorAction SilentlyContinue
}
