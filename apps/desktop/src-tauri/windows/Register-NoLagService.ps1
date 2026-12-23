#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Container })]
    [string]$InstallRoot
)
$ErrorActionPreference = 'Stop'
$serviceName = 'NoLagNetworkService'
$installPath = (Resolve-Path -LiteralPath $InstallRoot).Path
$serviceExe = Join-Path $installPath 'nolag-service.exe'
$dllPath = Join-Path $installPath 'drivers\WinDivert.dll'
$sysPath = Join-Path $installPath 'drivers\WinDivert64.sys'
$manifestPath = Join-Path $installPath 'windivert-manifest.json'
$expectedDllSha256 = 'c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2'
$expectedSysSha256 = '8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2'
$expectedSignerThumbprint = '043589F75FCE2795E7F2CC3E526D46784D5DDAB3'

foreach ($path in @($serviceExe, $dllPath, $sysPath, $manifestPath)) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Required NoLag release file is missing: $path" }
}
$dllHash = (Get-FileHash -LiteralPath $dllPath -Algorithm SHA256).Hash.ToLowerInvariant()
$sysHash = (Get-FileHash -LiteralPath $sysPath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($dllHash -ne $expectedDllSha256) { throw "WinDivert DLL hash mismatch: $dllHash" }
if ($sysHash -ne $expectedSysSha256) { throw "WinDivert kernel driver hash mismatch: $sysHash" }
$signature = Get-AuthenticodeSignature -FilePath $sysPath
if ($signature.Status -ne [System.Management.Automation.SignatureStatus]::Valid) {
    throw "WinDivert kernel driver signature is invalid: $($signature.Status) $($signature.StatusMessage)"
}
if ($null -eq $signature.SignerCertificate -or $signature.SignerCertificate.Thumbprint -ne $expectedSignerThumbprint) {
    throw 'WinDivert kernel driver signer thumbprint is not the pinned release signer.'
}
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json -ErrorAction Stop
if ($manifest.product -ne 'WinDivert' -or $manifest.version -ne '2.2.2-A' -or
    $manifest.architecture -ne 'x64' -or $manifest.dllSha256 -ne $expectedDllSha256 -or
    $manifest.driverSha256 -ne $expectedSysSha256) {
    throw 'WinDivert staging manifest does not match the pinned NoLag driver package.'
}

$currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
if ($null -eq $currentSid) { throw 'Could not determine the installer user SID. Elevate as the same Windows user who will run NoLag.' }
$sidValue = $currentSid.Value
if ($sidValue -notmatch '^S-1-\d+(-\d+)+$') { throw 'The elevated installer user SID is malformed.' }

$hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
$key = $null
$createdService = $false
try {
    $key = $hklm.CreateSubKey('SOFTWARE\NoLag')
    if ($null -eq $key) { throw 'Could not create HKLM\SOFTWARE\NoLag.' }

    # Registry contains the relay PSK and is readable/writable only by LocalSystem and local Administrators.
    $security = New-Object System.Security.AccessControl.RegistrySecurity
    $security.SetAccessRuleProtection($true, $false)
    $systemSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
    $adminsSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
    $fullControl = [System.Security.AccessControl.RegistryRights]::FullControl
    $allow = [System.Security.AccessControl.AccessControlType]::Allow
    foreach ($sid in @($systemSid, $adminsSid)) {
        $rule = [System.Security.AccessControl.RegistryAccessRule]::new($sid, $fullControl, $allow)
        [void]$security.AddAccessRule($rule)
    }
    $key.SetAccessControl($security)
    $key.SetValue('InstallerUserSid', $sidValue, [Microsoft.Win32.RegistryValueKind]::String)
    $key.Flush()
    $key.Dispose()
    $key = $null

    $existing = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    $quotedServiceExe = '"' + $serviceExe + '"'
    $scExe = Join-Path $env:SystemRoot 'System32\sc.exe'
    if ($null -ne $existing) {
        if ($existing.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
            Stop-Service -Name $serviceName -Force -ErrorAction Stop
            (Get-Service -Name $serviceName).WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(20))
        }
        # sc.exe expects each option name and value as separate command-line arguments.
        # Keeping "binPath= <path>" or "start= auto" in one PowerShell string makes
        # sc.exe parse the option incorrectly, especially for Program Files paths.
        $scOutput = & $scExe config $serviceName 'binPath=' $quotedServiceExe 'start=' 'auto' 'obj=' 'LocalSystem' 2>&1
        $scExitCode = $LASTEXITCODE
        $scOutput | ForEach-Object { Write-Host $_ }
        if ($scExitCode -ne 0) { throw "sc.exe config failed with exit code $scExitCode." }
    }
    else {
        $scOutput = & $scExe create $serviceName 'binPath=' $quotedServiceExe 'start=' 'auto' 'obj=' 'LocalSystem' 'DisplayName=' 'NoLag Network Service' 2>&1
        $scExitCode = $LASTEXITCODE
        $scOutput | ForEach-Object { Write-Host $_ }
        if ($scExitCode -ne 0) { throw "sc.exe create failed with exit code $scExitCode." }
        $createdService = $true
    }
    $scOutput = & $scExe description $serviceName 'NoLag per-game UDP network routing service' 2>&1
    $scExitCode = $LASTEXITCODE
    $scOutput | ForEach-Object { Write-Host $_ }
    if ($scExitCode -ne 0) { throw "sc.exe description failed with exit code $scExitCode." }

    Start-Service -Name $serviceName -ErrorAction Stop
    (Get-Service -Name $serviceName).WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(20))
    Write-Host 'NoLag Windows service installed and started as LocalSystem.'
    Write-Host 'A signed session and configured relay are still required before Connect can redirect game traffic.'
}
catch {
    if ($createdService) {
        & "$env:SystemRoot\System32\sc.exe" stop $serviceName *> $null
        & "$env:SystemRoot\System32\sc.exe" delete $serviceName *> $null
    }
    throw
}
finally {
    if ($null -ne $key) { $key.Dispose() }
    $hklm.Dispose()
}
