#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$ProvisionPath,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[0-9a-fA-F]{64}$')]
    [string]$CoordinatorPublicKey
)

$ErrorActionPreference = 'Stop'
$maxProvisionBytes = 16KB
$registrySubKey = 'SOFTWARE\NoLag'
$provisionFullPath = (Resolve-Path -LiteralPath $ProvisionPath).Path
$provisionInfo = Get-Item -LiteralPath $provisionFullPath

if ($provisionInfo.Length -gt $maxProvisionBytes) {
    throw "Provision file exceeds the NoLag service limit of $maxProvisionBytes bytes."
}

$provisionJson = Get-Content -LiteralPath $provisionFullPath -Raw -Encoding UTF8
try {
    $provision = $provisionJson | ConvertFrom-Json -ErrorAction Stop
} catch {
    throw 'Provision file is not valid JSON.'
}

if ($null -eq $provision.claims -or $null -eq $provision.psk -or $null -eq $provision.signature) {
    throw 'Provision JSON is missing claims, PSK, or signature.'
}
if ($provision.psk.Count -ne 32 -or $provision.signature.Count -ne 64) {
    throw 'Provision JSON has an invalid PSK or Ed25519 signature length.'
}
if ($provision.claims.maxPaths -ne 1) {
    throw 'This NoLag build supports one local path only. Import a provision with maxPaths=1.'
}

$currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
if ($null -eq $currentSid) {
    throw 'Could not determine the interactive installer user SID.'
}

$hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
    [Microsoft.Win32.RegistryHive]::LocalMachine,
    [Microsoft.Win32.RegistryView]::Registry64
)
$key = $null
try {
    $key = $hklm.CreateSubKey($registrySubKey)
    if ($null -eq $key) {
        throw "Could not open HKLM:\$registrySubKey."
    }

    # The provision contains a relay PSK. Disable inherited access. Only the
    # LocalSystem service and local Administrators can read or change this key.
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
    $key.SetValue('InstallerUserSid', $currentSid.Value, [Microsoft.Win32.RegistryValueKind]::String)
    $key.SetValue('CoordinatorPublicKey', $CoordinatorPublicKey.ToLowerInvariant(), [Microsoft.Win32.RegistryValueKind]::String)
    $key.SetValue('SignedSessionProvisionJson', $provisionJson, [Microsoft.Win32.RegistryValueKind]::String)
    $key.Flush()
}
finally {
    if ($null -ne $key) { $key.Dispose() }
    $hklm.Dispose()
}

Write-Host 'Signed NoLag session imported into the protected machine registry.'
Write-Host ("Game: {0} | Region: {1} | Session: {2}" -f $provision.claims.gameId, $provision.claims.regionId, $provision.claims.sessionId)
Write-Host 'The LocalSystem service will verify the Ed25519 signature and expiry before connecting.'
Write-Warning 'The provision file contains the relay PSK. Store it securely and securely delete it after confirming the import.'
