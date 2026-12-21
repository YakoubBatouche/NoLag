#requires -Version 5.1
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$RelayA,
    [Parameter(Mandatory)][string]$RelayB,
    [switch]$InspectOnly,
    [switch]$Replace
)

$ErrorActionPreference = 'Stop'
if (-not [Environment]::Is64BitProcess) { throw 'Use 64-bit PowerShell.' }

function Read-LocalProvision([string]$Path) {
    # Never resolve a network path from an elevated session.
    if ($Path -notmatch '^[a-zA-Z]:[\\/]') { throw 'Use absolute local paths.' }
    $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($Path))
    if ($drive.DriveType -ne [IO.DriveType]::Fixed) { throw 'Expected a local fixed drive.' }
    $item = Get-Item -LiteralPath $Path
    if ($item -isnot [IO.FileInfo] -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Expected a regular provision file.'
    }
    $stream = [IO.File]::OpenRead($item.FullName)
    try {
        if ($stream.Length -lt 1 -or $stream.Length -gt 16384) { throw 'Invalid provision length.' }
        $bytes = [byte[]]::new([int]$stream.Length)
        $offset = 0
        while ($offset -lt $bytes.Length) {
            $count = $stream.Read($bytes, $offset, $bytes.Length - $offset)
            if ($count -eq 0) { throw 'Short provision read.' }
            $offset += $count
        }
        $raw = [Text.UTF8Encoding]::new($false, $true).GetString($bytes)
        try { $entry = ConvertFrom-Json -InputObject $raw -ErrorAction Stop }
        catch { throw 'Invalid provision JSON.' }
        $c = $entry.claims
        if ($c.gameId -cne 'league-of-legends' -or $c.maxPaths -ne 1 -or
            $c.relayAddr -cnotmatch '^127\.0\.0\.1:[1-9][0-9]{0,4}$' -or
            $entry.signature.Count -ne 64 -or $entry.psk.Count -ne 32) {
            throw 'A one-path signed League loopback provision is required.'
        }
        # Retain the original text. JSON reserialization can round u64 IDs.
        return [pscustomobject]@{ Text = $raw; Region = $c.regionId; Endpoint = $c.relayAddr }
    } finally { $stream.Dispose() }
}

$a = Read-LocalProvision $RelayA
$b = Read-LocalProvision $RelayB
if ($a.Endpoint -eq $b.Endpoint -or $a.Region -cne $b.Region) {
    throw 'Use separate relay endpoints for the same region.'
}
$pair = '[' + $a.Text + ',' + $b.Text + ']'
$payload = [Text.Encoding]::UTF8.GetBytes($pair)
if ($payload.Length -gt 16384) { throw 'Pair exceeds the service size limit.' }
if ($InspectOnly) {
    Write-Output 'Structural checks passed only. Signatures unverified. Nothing imported.'
    return
}
if (-not $PSCmdlet.ShouldProcess('NoLag local League diagnostic pair', 'Verify and store one protected value')) { return }
$user = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $user.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Import requires an administrator session.'
}
$exe = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'NoLag\nolag-service.exe'
if (-not [IO.File]::Exists($exe)) { throw 'Installed NoLag service verifier unavailable.' }
$key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\NoLag', $true)
if ($null -eq $key) { throw 'Protected service key unavailable.' }
try {
    $acl = $key.GetAccessControl()
    $trusted = @('S-1-5-18','S-1-5-32-544')
    $sid = [Security.Principal.SecurityIdentifier]
    if (-not $acl.AreAccessRulesProtected -or $acl.GetOwner($sid).Value -notin $trusted) {
        throw 'Expected a protected system or administrator-owned registry key.'
    }
    foreach ($rule in $acl.GetAccessRules($true,$true,$sid)) {
        if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $trusted) {
            throw 'Unexpected registry reader. No pair stored.'
        }
    }
    $name = 'LocalProbePairJson'
    if (-not $Replace -and $key.GetValueNames() -contains $name) { throw 'Pair exists. Explicit replacement required.' }
    $pin = $key.GetValue('CoordinatorPublicKey')
    if ($pin -notmatch '^[a-fA-F0-9]{64}$') { throw 'Coordinator pin missing.' }
    $info = [Diagnostics.ProcessStartInfo]::new($exe, '--check-local-pair')
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.WorkingDirectory = [IO.Path]::GetDirectoryName($exe)
    $process = [Diagnostics.Process]::Start($info)
    try {
        $process.StandardInput.BaseStream.Write($payload,0,$payload.Length)
        $process.StandardInput.BaseStream.Close()
        if (-not $process.WaitForExit(5000)) {
            $process.Kill()
            throw 'Verification timed out.'
        }
        $hash = [Security.Cryptography.SHA256]::Create()
        try { $digest = [BitConverter]::ToString($hash.ComputeHash($payload)).Replace('-','') }
        finally { $hash.Dispose() }
        if ($process.ExitCode -ne 0 -or $process.StandardOutput.ReadToEnd().Trim() -ne "VERIFIED $digest" -or
            $key.GetValue('CoordinatorPublicKey') -cne $pin) { throw 'Pair verification failed.' }
    } finally { $process.Dispose() }
    $key.SetValue($name, $pair, [Microsoft.Win32.RegistryValueKind]::String)
    $key.Flush()
    Write-Output 'Verified local League diagnostic pair imported. Game routing unchanged.'
} finally { $key.Dispose() }
