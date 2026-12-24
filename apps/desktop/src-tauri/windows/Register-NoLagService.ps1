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
$registrationLog = Join-Path $env:TEMP 'NoLagServiceRegistration.log'
try { Remove-Item -LiteralPath $registrationLog -Force -ErrorAction SilentlyContinue } catch { }

function Write-RegistrationLog {
    param([Parameter(Mandatory = $true)][string]$Message)
    $timestamp = [DateTime]::UtcNow.ToString('o')
    try { Add-Content -LiteralPath $registrationLog -Value "[$timestamp] $Message" -Encoding UTF8 -ErrorAction Stop }
    catch { Write-Warning "Could not write NoLag service-registration log: $($_.Exception.Message)" }
    Write-Host $Message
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

$installPath = $null
$hklm = $null
$key = $null
$createdService = $false
try {
        Write-RegistrationLog "PowerShell version: $($PSVersionTable.PSVersion); edition: $($PSVersionTable.PSEdition)."
    Write-RegistrationLog 'Checking Windows PowerShell manifest and Authenticode commands.'
    # These commands are supplied by inbox PowerShell modules. Query first and
    # only import a module when its command is not already available: forced
    # duplicate imports can fail on hosts where security type data is preloaded.
    if ($null -eq (Get-Command ConvertFrom-Json -ErrorAction SilentlyContinue)) {
        Import-Module Microsoft.PowerShell.Utility -ErrorAction Stop
    }
    if ($null -eq (Get-Command ConvertFrom-Json -ErrorAction SilentlyContinue)) {
        throw 'The Windows PowerShell JSON manifest parser is unavailable.'
    }
    if ($null -eq (Get-Command Get-AuthenticodeSignature -ErrorAction SilentlyContinue)) {
        Import-Module Microsoft.PowerShell.Security -ErrorAction Stop
    }
    if ($null -eq (Get-Command Get-AuthenticodeSignature -ErrorAction SilentlyContinue)) {
        throw 'The Windows PowerShell Authenticode verification cmdlet is unavailable.'
    }
    $installPath = (Resolve-Path -LiteralPath $InstallRoot).Path
$serviceExe = Join-Path $installPath 'nolag-service.exe'
$dllPath = Join-Path $installPath 'drivers\WinDivert.dll'
$sysPath = Join-Path $installPath 'drivers\WinDivert64.sys'
$manifestPath = Join-Path $installPath 'windivert-manifest.json'
$expectedDllSha256 = 'c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2'
$expectedSysSha256 = '8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2'
$expectedSignerThumbprint = '043589F75FCE2795E7F2CC3E526D46784D5DDAB3'

    Write-RegistrationLog "Starting NoLag service registration. InstallRoot=$installPath"
foreach ($path in @($serviceExe, $dllPath, $sysPath, $manifestPath)) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Required NoLag release file is missing: $path" }
}
Write-RegistrationLog 'Required service and driver files are present.'
    Write-RegistrationLog 'Checking WinDivert DLL SHA-256.'
        $dllHash = Get-Sha256Hex -Path $dllPath
    Write-RegistrationLog 'WinDivert DLL SHA-256 calculated.'
    Write-RegistrationLog 'Checking WinDivert kernel driver SHA-256.'
        $sysHash = Get-Sha256Hex -Path $sysPath
    Write-RegistrationLog 'WinDivert kernel driver SHA-256 calculated.'
if ($dllHash -ne $expectedDllSha256) { throw "WinDivert DLL hash mismatch: $dllHash" }
if ($sysHash -ne $expectedSysSha256) { throw "WinDivert kernel driver hash mismatch: $sysHash" }
    Write-RegistrationLog 'Checking WinDivert kernel driver Authenticode signature.'
    $signature = Get-AuthenticodeSignature -FilePath $sysPath
    Write-RegistrationLog "WinDivert Authenticode status: $($signature.Status)."
if ($signature.Status -ne [System.Management.Automation.SignatureStatus]::Valid) {
    throw "WinDivert kernel driver signature is invalid: $($signature.Status) $($signature.StatusMessage)"
}
if ($null -eq $signature.SignerCertificate -or $signature.SignerCertificate.Thumbprint -ne $expectedSignerThumbprint) {
    throw 'WinDivert kernel driver signer thumbprint is not the pinned release signer.'
}
    Write-RegistrationLog 'Reading and validating the WinDivert staging manifest.'
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json -ErrorAction Stop
if ($manifest.product -ne 'WinDivert' -or $manifest.version -ne '2.2.2-A' -or
    $manifest.architecture -ne 'x64' -or $manifest.dllSha256 -ne $expectedDllSha256 -or
    $manifest.driverSha256 -ne $expectedSysSha256) {
    throw 'WinDivert staging manifest does not match the pinned NoLag driver package.'
}
Write-RegistrationLog 'WinDivert hashes, Authenticode signature, and staging manifest passed.'

    Write-RegistrationLog 'Reading the elevated installer user SID.'
    $currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
if ($null -eq $currentSid) { throw 'Could not determine the installer user SID. Elevate as the same Windows user who will run NoLag.' }
$sidValue = $currentSid.Value
if ($sidValue -notmatch '^S-1-\d+(-\d+)+$') { throw 'The elevated installer user SID is malformed.' }

    Write-RegistrationLog 'Opening the 64-bit HKLM registry view.'
    $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
$key = $null
$createdService = $false
    Write-RegistrationLog 'Creating protected HKLM service configuration.'
    $createdKey = $hklm.CreateSubKey('SOFTWARE\NoLag')
    if ($null -eq $createdKey) { throw 'Could not create HKLM\SOFTWARE\NoLag.' }
    $createdKey.Dispose()

    # SetAccessControl requires WRITE_DAC. Reopen the key with explicit
    # FullControl rights instead of reusing CreateSubKey's ordinary write handle.
    $key = $hklm.OpenSubKey(
        'SOFTWARE\NoLag',
        [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
        [System.Security.AccessControl.RegistryRights]::FullControl
    )
    if ($null -eq $key) { throw 'Could not reopen HKLM\SOFTWARE\NoLag with FullControl rights for ACL configuration.' }

    $security = New-Object System.Security.AccessControl.RegistrySecurity
    $security.SetAccessRuleProtection($true, $false)
    $systemSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
    $adminsSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
    $security.SetOwner($adminsSid)
    $fullControl = [System.Security.AccessControl.RegistryRights]::FullControl
    $allow = [System.Security.AccessControl.AccessControlType]::Allow
    foreach ($sid in @($systemSid, $adminsSid)) {
        $rule = [System.Security.AccessControl.RegistryAccessRule]::new($sid, $fullControl, $allow)
        [void]$security.AddAccessRule($rule)
    }
    Write-RegistrationLog 'Applying protected service-configuration registry permissions.'
    $key.SetAccessControl($security)
    Write-RegistrationLog 'Protected service-configuration registry permissions applied.'
    $key.SetValue('InstallerUserSid', $sidValue, [Microsoft.Win32.RegistryValueKind]::String)
    $key.Flush()
    $key.Dispose()
    $key = $null
    Write-RegistrationLog "Installer user SID saved: $sidValue"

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
        Write-RegistrationLog 'Updating the existing NoLag service registration.'
        $scOutput = & $scExe config $serviceName 'binPath=' $quotedServiceExe 'start=' 'auto' 'obj=' 'LocalSystem' 2>&1
        $scExitCode = $LASTEXITCODE
        $scOutput | ForEach-Object { Write-RegistrationLog ([string]$_) }
        if ($scExitCode -ne 0) { throw "sc.exe config failed with exit code $scExitCode." }
    }
    else {
        Write-RegistrationLog 'Creating the NoLag Windows service as LocalSystem.'
        $scOutput = & $scExe create $serviceName 'binPath=' $quotedServiceExe 'start=' 'auto' 'obj=' 'LocalSystem' 'DisplayName=' 'NoLag Network Service' 2>&1
        $scExitCode = $LASTEXITCODE
        $scOutput | ForEach-Object { Write-RegistrationLog ([string]$_) }
        if ($scExitCode -ne 0) { throw "sc.exe create failed with exit code $scExitCode." }
        $createdService = $true
    }
    Write-RegistrationLog 'Setting the NoLag service description.'
    $scOutput = & $scExe description $serviceName 'NoLag per-game UDP network routing service' 2>&1
    $scExitCode = $LASTEXITCODE
    $scOutput | ForEach-Object { Write-RegistrationLog ([string]$_) }
    if ($scExitCode -ne 0) { throw "sc.exe description failed with exit code $scExitCode." }

    Write-RegistrationLog 'Starting NoLagNetworkService.'
    Start-Service -Name $serviceName -ErrorAction Stop
    (Get-Service -Name $serviceName).WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(20))
    Write-RegistrationLog 'NoLagNetworkService is running as LocalSystem.'
    Write-Host 'A signed session and configured relay are still required before Connect can redirect game traffic.'
}
catch {
    $registrationError = $_
    Write-RegistrationLog "FAILED: $($registrationError.Exception.GetType().FullName): $($registrationError.Exception.Message)"
    if ($registrationError.ScriptStackTrace) { Write-RegistrationLog "PowerShell stack: $($registrationError.ScriptStackTrace)" }
    if ($registrationError.Exception.InnerException) { Write-RegistrationLog "Inner exception: $($registrationError.Exception.InnerException.Message)" }
    if ($createdService) {
        Write-RegistrationLog 'Rolling back the newly created service after registration failure.'
        $stopOutput = & "$env:SystemRoot\System32\sc.exe" stop $serviceName 2>&1
        $stopCode = $LASTEXITCODE
        $stopOutput | ForEach-Object { Write-RegistrationLog ([string]$_) }
        Write-RegistrationLog "Service stop rollback exit code: $stopCode"
        $deleteOutput = & "$env:SystemRoot\System32\sc.exe" delete $serviceName 2>&1
        $deleteCode = $LASTEXITCODE
        $deleteOutput | ForEach-Object { Write-RegistrationLog ([string]$_) }
        Write-RegistrationLog "Service delete rollback exit code: $deleteCode"
    }
    throw $registrationError
}
finally {
    if ($null -ne $key) { $key.Dispose() }
    if ($null -ne $hklm) { $hklm.Dispose() }
}
