#requires -Version 5.1
# Assemble only. Does not install, start services, request elevation or upload.
[CmdletBinding(DefaultParameterSetName='Private')]
param(
    [Parameter(Mandatory,ParameterSetName='Private')][string]$Manifest,
    [Parameter(ParameterSetName='Private')][switch]$LeaguePractice,
    [Parameter(Mandatory,ParameterSetName='Private')][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$ExpectedManifestSha256,
    [Parameter(Mandatory,ParameterSetName='Smoke')][switch]$HostedAssemblyOnly,
    [Parameter(Mandatory)][string]$OutputDirectory
)
$ErrorActionPreference='Stop'
if($env:NOLAG_PRIVATE_MANIFEST_SHA256 -or $env:NOLAG_LEAGUE_PROFILE_SHA256){throw 'Unexpected inherited service pin.'}
if($env:CARGO_TARGET_DIR){throw 'A custom target directory is not supported.'}
$repo=(Resolve-Path -LiteralPath "$PSScriptRoot\..\..").Path
if(![IO.Path]::IsPathRooted($OutputDirectory) -or (Test-Path -LiteralPath $OutputDirectory)){throw 'Provide a new absolute output path.'}
$dest=[IO.Path]::GetFullPath($OutputDirectory)
if($dest.StartsWith($repo+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Keep private packages outside the repository.'}
$installer="$PSScriptRoot\Install-NoLagPrivateTrial.ps1"
[void][scriptblock]::Create((Get-Content $installer -Raw))
Push-Location $repo
try {
    if($HostedAssemblyOnly){
        if($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted'){throw 'Hosted fixture only.'}
        # Deliberately invalid fixture; the default service has no release pin.
        $bytes=[Text.Encoding]::ASCII.GetBytes('{}')
        $profile='debug'
        & cargo build -p nolag-service --bin nolag-service
        if($LASTEXITCODE){throw 'Service build failed.'}
    }else{
        if($env:CI){throw 'Private operator manifests must not enter CI.'}
        $bytes=[IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $Manifest).Path)
        $sha=[Security.Cryptography.SHA256]::Create()
        try{$pin=[BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','')}finally{$sha.Dispose()}
        if($bytes.Length -gt 4096 -or $pin -ne $ExpectedManifestSha256){throw 'Manifest mismatch.'}
        & pnpm --filter @nolag/desktop build
        if($LASTEXITCODE){throw 'Frontend build failed.'}
        & cargo build --release --manifest-path apps/desktop/src-tauri/Cargo.toml --features tauri/custom-protocol
        if($LASTEXITCODE){throw 'Desktop build failed.'}
        $profile='release'
        if($LeaguePractice){$env:NOLAG_LEAGUE_PROFILE_SHA256=$pin.ToLowerInvariant()}
        else{$env:NOLAG_PRIVATE_MANIFEST_SHA256=$pin}
        try{
            & cargo build --release -p nolag-service --bin nolag-service
            if($LASTEXITCODE){throw 'Private service build failed.'}
        }finally{
            if($LeaguePractice){Remove-Item Env:NOLAG_LEAGUE_PROFILE_SHA256}
            else{Remove-Item Env:NOLAG_PRIVATE_MANIFEST_SHA256}
        }
    }
    $payload=@("$repo\target\$profile\nolag-service.exe","$repo\apps\desktop\src-tauri\target\$profile\nolag-desktop.exe")
    foreach($exe in $payload){
        if(!(Test-Path -LiteralPath $exe -PathType Leaf)){throw 'Missing native executable.'}
    }
    $checkMode=if($LeaguePractice){'--check-league-profile'}else{'--check-private-manifest'}
    $check=[Diagnostics.ProcessStartInfo]::new($payload[0],$checkMode)
    $check.UseShellExecute=$false
    $check.CreateNoWindow=$true
    $check.RedirectStandardInput=$true
    $check.RedirectStandardError=$true
    $proc=[Diagnostics.Process]::Start($check)
    try{
        $proc.StandardInput.BaseStream.Write($bytes,0,$bytes.Length)
        $proc.StandardInput.Close()
        if(!$proc.WaitForExit(15000)){$proc.Kill();throw 'Preflight timed out.'}
        if($HostedAssemblyOnly){
            if($proc.ExitCode -ne 1){throw 'Fixture must fail closed.'}
        }elseif($proc.ExitCode){throw 'Approved service preflight failed.'}
    }finally{$proc.Dispose()}
    New-Item -ItemType Directory -Path $dest -ErrorAction Stop | Out-Null
    foreach($exe in $payload){[IO.File]::Copy($exe,(Join-Path $dest ([IO.Path]::GetFileName($exe))),$false)}
    $manifestPath=Join-Path $dest 'approved.json'
    $stream=[IO.File]::Open($manifestPath,'CreateNew','Write','None')
    try{$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
    [IO.File]::Copy($installer,"$dest\Install-NoLagPrivateTrial.ps1",$false)
    $hashes=foreach($leaf in 'nolag-service.exe','nolag-desktop.exe','approved.json'){
        (Get-FileHash -LiteralPath (Join-Path $dest $leaf) -Algorithm SHA256).Hash
    }
    $sha=[Security.Cryptography.SHA256]::Create()
    try{$id=[BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::ASCII.GetBytes(($hashes -join '')))).Replace('-','')}
    finally{$sha.Dispose()}
    if($HostedAssemblyOnly){
        Write-Output 'PASS isolated package assembly and rejection of unapproved manifest'
    }else{
        Write-Output "Independent payload digest $id"
        Write-Output "Installer SHA256 $((Get-FileHash -LiteralPath $installer).Hash)"
    }
}finally{Pop-Location}
