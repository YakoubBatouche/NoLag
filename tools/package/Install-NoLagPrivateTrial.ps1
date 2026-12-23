#requires -Version 5.1
# Private owner-present installer. Default invocation is read-only.
[CmdletBinding()]
param(
    [ValidateSet('Check','Install','Remove')][string]$Mode='Check',
    [switch]$LeaguePractice,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$ExpectedPackage
)
$ErrorActionPreference='Stop'
if(-not [Environment]::Is64BitProcess -or $PSVersionTable.PSEdition -ne 'Desktop'){throw 'Use 64-bit Windows PowerShell.'}
$root='C:\Program Files\NoLag Private Trial'
$private="$root\Private"
$service='NoLagNetworkService'
$tunnel='WireGuardTunnel$NoLagPrivateTrial'
$wg='C:\Program Files\WireGuard\wireguard.exe'
$tool='C:\Program Files\WireGuard\wg.exe'
$commands=[ordered]@{
    $service=('"'+$root+'\nolag-service.exe"')
    $tunnel=('"'+$wg+'" /tunnelservice "'+$private+'\NoLagPrivateTrial.conf.dpapi"')
}
$system=[Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$admins=[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$me=[Security.Principal.WindowsIdentity]::GetCurrent()
$reg='SOFTWARE\NoLag'
$hklm=[Microsoft.Win32.Registry]::LocalMachine
$files=@('nolag-service.exe','nolag-desktop.exe','approved.json')
$held=@()
function Assert-Path([string]$Path) {
    $item=Get-Item -Force -LiteralPath $Path
    while($item){
        if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Reparse point in path.'}
        if($item.PSIsContainer){$item=$item.Parent}else{$item=$item.Directory}
    }
}
function Assert-Identity([string]$Name) {
    $record=Get-CimInstance Win32_Service -Filter ("Name='"+$Name+"'")
    if(!$record -or $record.StartName -ne 'LocalSystem' -or $record.StartMode -ne 'Manual' -or
        $record.PathName -cne $commands[$Name]){throw 'Unrecognized service. Operation stopped.'}
}
# Match the official WireGuard manager/install.go tunnel service token and dependencies.
# SERVICE_SID_TYPE_UNRESTRICTED adds the service SID to the service process token.
function Register-TrialServices {
    foreach($n in $commands.Keys){
        $params=@{Name=$n;BinaryPathName=$commands[$n];StartupType='Manual'}
        if($n -ceq $tunnel){$params.DependsOn=@('Nsi','TcpIp')}
        New-Service @params | Out-Null
        [void]$created.Add($n)
        Assert-Identity $n
        if($n -ceq $tunnel){
            Set-TrialTunnelSid
            $key="HKLM:\SYSTEM\CurrentControlSet\Services\$tunnel"
            $cfg=Get-ItemProperty -LiteralPath $key -Name ServiceSidType,DependOnService
            if($cfg.ServiceSidType -ne 1 -or @($cfg.DependOnService).Count -ne 2 -or
                $cfg.DependOnService -notcontains 'Nsi' -or $cfg.DependOnService -notcontains 'TcpIp'){
                throw 'WireGuard tunnel registration mismatch.'
            }
        }
    }
}
function Set-TrialTunnelSid {
    & "$env:SystemRoot\System32\sc.exe" sidtype $tunnel unrestricted | Out-Null
    if($LASTEXITCODE){throw 'WireGuard service SID setup failed.'}
}

function Remove-Owned([string]$Name) {
    Assert-Identity $Name
    $s=Get-Service -Name $Name
    try {
        if($s.Status -ne 'Stopped'){
            $s.Stop()
            $s.WaitForStatus('Stopped',[TimeSpan]::FromSeconds(45))
        }
    } finally {$s.Dispose()}
    Assert-Identity $Name
    & "$env:SystemRoot\System32\sc.exe" delete $Name | Out-Null
    if($LASTEXITCODE){throw 'Service deletion failed. Preserve trial files.'}
}
function New-PrivateDirectory([string]$Path,[bool]$Desktop) {
    if(Test-Path -LiteralPath $Path){throw 'Directory already exists.'}
    $acl=[Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true,$false)
    $acl.SetOwner($admins)
    foreach($sid in $system,$admins){
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
    }
    if($Desktop){
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($me.User,'ReadAndExecute','ContainerInherit,ObjectInherit','None','Allow'))
    }
    [IO.Directory]::CreateDirectory($Path,$acl) | Out-Null
    Assert-Path $Path
    $actual=Get-Acl -LiteralPath $Path
    if(!$actual.AreAccessRulesProtected -or $actual.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $admins.Value){throw 'Unsafe directory owner.'}
    foreach($rule in $actual.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
        if($rule.IdentityReference.Value -in $system.Value,$admins.Value){continue}
        if(!$Desktop -or $rule.IdentityReference.Value -ne $me.User.Value -or ([int]$rule.FileSystemRights -band 0xD0156)){throw 'Unsafe directory rights.'}
    }
}
function Remove-Files {
    if(Test-Path -LiteralPath $private){
        Assert-Path $private
        foreach($leaf in 'recovery.ready','approved.json','trial.json','claimed','client.pub','NoLagPrivateTrial.conf.dpapi'){
            $p=Join-Path $private $leaf
            if(Test-Path -LiteralPath $p){Assert-Path $p;[IO.File]::Delete($p)}
        }
        [IO.Directory]::Delete($private)
    }
    foreach($leaf in 'nolag-desktop.exe','nolag-service.exe','NoLag-service-startup.log'){
        $p=Join-Path $root $leaf
        if(Test-Path -LiteralPath $p){Assert-Path $p;[IO.File]::Delete($p)}
    }
    [IO.Directory]::Delete($root)
}
if($Mode -ne 'Check' -and !([Security.Principal.WindowsPrincipal]::new($me)).IsInRole($admins)){
    throw 'Local administrator approval required from the same desktop account.'
}
if($Mode -eq 'Remove'){
    Assert-Path $root
    $k=$hklm.OpenSubKey($reg)
    if(!$k){throw 'Installer receipt missing.'}
    try{
        if($k.GetValue('TrialReceipt') -ne $ExpectedPackage -or $k.GetValue('InstallerUserSid') -ne $me.User.Value -or
            $k.SubKeyCount -or $k.ValueCount -ne 2){throw 'Unexpected receipt or shared registry state.'}
    }finally{$k.Dispose()}
    foreach($n in $commands.Keys){Assert-Identity $n}
    # Synchronize with the worker before removing recovery material.
    $svc=Get-Service -Name $service
    if($svc.Status -ne 'Stopped'){$svc.Stop();$svc.WaitForStatus('Stopped',[TimeSpan]::FromSeconds(45))}
    if(Test-Path -LiteralPath "$private\guard.pending"){throw 'Guard pending. Restart NoLag for recovery before removal.'}
    foreach($n in $commands.Keys){Remove-Owned $n}
    if(Get-NetAdapter -IncludeHidden | Where-Object Name -eq 'NoLagPrivateTrial'){throw 'Tunnel still present.'}
    Remove-Files
    $hklm.DeleteSubKey($reg)
    return
}
Assert-Path 'C:\Program Files'
if((Test-Path -LiteralPath $root) -or $hklm.OpenSubKey($reg)){throw 'Existing NoLag installation. Refusing replacement.'}
foreach($n in $commands.Keys){if(Get-Service -Name $n -ErrorAction SilentlyContinue){throw 'Reserved service name occupied.'}}
try {
    $digests=foreach($leaf in $files){
        $source=Join-Path $PSScriptRoot $leaf
        Assert-Path $source
        $stream=[IO.File]::Open($source,'Open','Read','Read')
        $held+=$stream
        (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash
    }
    $sha=[Security.Cryptography.SHA256]::Create()
    try{$id=[BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::ASCII.GetBytes(($digests -join '')))).Replace('-','')}
    finally{$sha.Dispose()}
    if($id -ne $ExpectedPackage){throw 'Independent package digest mismatch.'}
    foreach($p in $wg,$tool){
        Assert-Path $p
        $held+=[IO.File]::Open($p,'Open','Read','Read')
        $sig=Get-AuthenticodeSignature -LiteralPath $p
        if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notlike 'CN=WireGuard LLC,*'){throw 'WireGuard verification failed.'}
    }
    if($Mode -eq 'Check'){Write-Output 'Payload digest and WireGuard signatures verified. No installation performed.';return}
    $ownRoot=$false
    $ownKey=$false
    $created=[Collections.Generic.List[string]]::new()
    try{
        New-PrivateDirectory $root $true
        $ownRoot=$true
        New-PrivateDirectory $private $false
        for($i=0;$i -lt $files.Count;$i++){
            $dest=if($i -eq 2){"$private\approved.json"}else{Join-Path $root $files[$i]}
            $out=[IO.File]::Open($dest,'CreateNew','Write','None')
            try{$held[$i].Position=0;$held[$i].CopyTo($out);$out.Flush($true)}finally{$out.Dispose()}
            if((Get-FileHash -LiteralPath $dest).Hash -ne $digests[$i]){throw 'Staged payload changed.'}
        }
        $checkMode=if($LeaguePractice){'--check-league-profile'}else{'--check-private-manifest'}
        $start=[Diagnostics.ProcessStartInfo]::new("$root\nolag-service.exe",$checkMode)
        $start.UseShellExecute=$false
        $start.CreateNoWindow=$true
        $start.WorkingDirectory=$root
        $start.RedirectStandardInput=$true
        $check=[Diagnostics.Process]::Start($start)
        try{
            $held[2].Position=0
            $held[2].CopyTo($check.StandardInput.BaseStream)
            $check.StandardInput.Close()
            if(!$check.WaitForExit(10000)){$check.Kill();throw 'Manifest validation timed out.'}
            if($check.ExitCode){throw 'This service cannot use the approved manifest.'}
        }finally{$check.Dispose()}
        $acl=[Security.AccessControl.RegistrySecurity]::new()
        $acl.SetAccessRuleProtection($true,$false)
        foreach($sid in $system,$admins){$acl.AddAccessRule([Security.AccessControl.RegistryAccessRule]::new($sid,'FullControl','Allow'))}
        if($hklm.OpenSubKey($reg)){throw 'Registry collision.'}
        $k=$hklm.CreateSubKey($reg,'ReadWriteSubTree',$acl)
        $ownKey=$true
        try{$k.SetValue('InstallerUserSid',$me.User.Value);$k.SetValue('TrialReceipt',$id);$k.Flush()}finally{$k.Dispose()}
        Register-TrialServices
        if($LeaguePractice){
            # SCM is independent of the UI and service worker. A consumed journal
            # can only recover on restart, never initiate another connection.
            & "$env:SystemRoot\System32\sc.exe" failure $service reset= 86400 actions= restart/2000/restart/5000/restart/15000 | Out-Null
            if($LASTEXITCODE){throw 'SCM recovery policy failed.'}
            & "$env:SystemRoot\System32\sc.exe" failureflag $service 1 | Out-Null
            if($LASTEXITCODE){throw 'SCM failure flag failed.'}
            [IO.File]::WriteAllText("$private\recovery.ready",$id)
        }
        try {
            Start-Service -Name $service -ErrorAction Stop
        }
        catch {
            Write-Host 'SCM startup diagnostics (disposable CI fixture):'
            try {
                $record = Get-CimInstance Win32_Service -Filter ("Name='" + $service + "'")
                if ($record) {
                    & "$env:SystemRoot\System32\sc.exe" queryex $service 2>&1 | ForEach-Object { Write-Host $_ }
                    Write-Host ("Service state={0}; Win32ExitCode={1}; ServiceSpecificExitCode={2}; ProcessId={3}; PathName={4}" -f
                        $record.State, $record.ExitCode, $record.ServiceSpecificExitCode, $record.ProcessId, $record.PathName)
                }
                else {
                    Write-Host 'No Service Control Manager record found; skipping query.'
                }
            }
            catch { Write-Host ("SCM service query failed: " + $_.Exception.Message) }
            try {
                $events = @(Get-WinEvent -FilterHashtable @{
                    LogName = 'System'
                    ProviderName = 'Service Control Manager'
                    StartTime = (Get-Date).AddMinutes(-5)
                } -ErrorAction Stop | Where-Object { $_.Message -match [regex]::Escape($service) } | Select-Object -First 8)
                foreach ($event in $events) {
                    Write-Host ("SCM event {0} at {1}: {2}" -f $event.Id, $event.TimeCreated, $event.Message)
                }
                if ($events.Count -eq 0) { Write-Host 'No matching Service Control Manager events were found.' }
            }
            catch { Write-Host ("SCM event query failed: " + $_.Exception.Message) }
            $serviceLog = Join-Path $root 'NoLag-service-startup.log'
            if (Test-Path -LiteralPath $serviceLog -PathType Leaf) {
                Write-Host 'NoLag secret-free startup log (last 80 lines):'
                Get-Content -LiteralPath $serviceLog -Tail 80 | ForEach-Object { Write-Host $_ }
            } else {
                Write-Host 'NoLag startup log was not created; service_main may not have been entered.'
            }
            try {
                $applicationEvents = @(Get-WinEvent -FilterHashtable @{
                    LogName = 'Application'
                    StartTime = (Get-Date).AddMinutes(-5)
                } -ErrorAction Stop | Where-Object {
                    $_.Message -match 'nolag-service\.exe|NoLagNetworkService'
                } | Select-Object -First 8)
                foreach ($event in $applicationEvents) {
                    Write-Host ("Application event {0} ({1}) at {2}: {3}" -f $event.Id, $event.ProviderName, $event.TimeCreated, $event.Message)
                }
                if ($applicationEvents.Count -eq 0) { Write-Host 'No matching Application events were found.' }
            }
            catch { Write-Host ("Application event query failed: " + $_.Exception.Message) }
            throw
        }
        Write-Output 'NoLag service registered. Open the desktop as a standard user after operator peer confirmation.'
    } catch {
        foreach($n in $created){Remove-Owned $n}
        if($ownKey){$hklm.DeleteSubKey($reg)}
        if($ownRoot){Remove-Files}
        throw
    }
} finally {foreach($stream in $held){$stream.Dispose()}}
