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

function Assert-LocalFile([string]$Path, [switch]$Verifier) {
    if ($Path -notmatch '^[A-Za-z]:[\\/]') { throw 'Use absolute local paths.' }
    $root = [IO.Path]::GetPathRoot($Path)
    if ([IO.DriveInfo]::new($root).DriveType -ne [IO.DriveType]::Fixed) {
        throw 'Expected a local fixed drive.'
    }
    $parts = $Path.Substring(3) -split '[\\/]'
    $current = $root
    for ($i = 0; $i -lt $parts.Count; $i++) {
        $part = $parts[$i]
        if (!$part -or $part -match '[:. ]$|:|^(CON|PRN|AUX|NUL|COM\d|LPT\d)(\.|$)') {
            throw 'Invalid local path component.'
        }
        $current = [IO.Path]::Combine($current, $part)
        $attr = [IO.File]::GetAttributes($current)
        $leaf = $i -eq ($parts.Count - 1)
        if (($attr -band [IO.FileAttributes]::ReparsePoint) -or
            ([bool]($attr -band [IO.FileAttributes]::Directory) -eq $leaf)) {
            throw 'Expected regular files and directories without reparse points.'
        }
        if ($Verifier -or $leaf) {
            $sid = [Security.Principal.SecurityIdentifier]
            $trusted = @('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
            if (!$Verifier) { $trusted += [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }
            $acl = Get-Acl -LiteralPath $current
            if ($acl.GetOwner($sid).Value -notin $trusted) { throw 'Unexpected file or directory owner.' }
            # OWNER RIGHTS applies only to the already validated owner.
            $trusted += 'S-1-3-4'
            foreach ($rule in $acl.GetAccessRules($true,$true,$sid)) {
                if ($rule.AccessControlType -ne 'Allow' -or $rule.IdentityReference.Value -in $trusted -or
                    ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) { continue }
                # Generic all/write, change owner/ACL, delete, write data, attributes or children.
                if (!$Verifier -or ([int64]$rule.FileSystemRights -band 0x500D0156)) {
                    throw 'Untrusted access to provision or verifier path.'
                }
            }
        }
    }
}

function Open-PairImportGate {
    # Use object lifetime for exclusion. Never trust an existing named object.
    $created = $false
    $gate = [Threading.Mutex]::new($false, 'Global\NoLag.LocalProbePair.Import.v1', [ref]$created)
    if (!$created) { $gate.Dispose(); throw 'Another import is active or the gate is unavailable.' }
    return $gate
}

function Write-VerifiedPair($Key, [string]$Pair, $Previous, [string]$ExpectedPin) {
    $name = 'LocalProbePairJson'
    if ($Key.GetValue('CoordinatorPublicKey') -cne $ExpectedPin -or
        ![object]::Equals($Key.GetValue($name), $Previous)) {
        throw 'Provision settings changed during verification. Import cancelled.'
    }
    try {
        $Key.SetValue($name, $Pair, [Microsoft.Win32.RegistryValueKind]::String)
        $Key.Flush()
        if ($Key.GetValue($name) -cne $Pair -or $Key.GetValue('CoordinatorPublicKey') -cne $ExpectedPin) {
            throw 'Readback mismatch.'
        }
    } catch {
        throw 'Registry write, flush or readback failed. The pair may have changed. Inspect before retrying.'
    }
}

function Read-LocalProvision([string]$Path) {
    Assert-LocalFile $Path
    $stream = [IO.File]::OpenRead($Path)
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
Assert-LocalFile $exe -Verifier
$gate = Open-PairImportGate
try {
    $guard = [IO.File]::OpenRead($exe)
    try {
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
            $previous = $key.GetValue($name)
            if (-not $Replace -and ($null -ne $previous -or $key.GetValueNames() -contains $name)) {
                throw 'Pair exists. Explicit replacement required.'
            }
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
            Write-VerifiedPair $key $pair $previous $pin
            Write-Output 'Verified diagnostic pair written and read back. Game routing unchanged.'
        } finally { $key.Dispose() }
    } finally { $guard.Dispose() }
} finally { $gate.Dispose() }
