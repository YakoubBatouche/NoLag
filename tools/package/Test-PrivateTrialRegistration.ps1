#requires -Version 5.1
# Offline only. Load just the registration function with stubbed OS operations.
$ErrorActionPreference='Stop'
$src=Get-Content (Join-Path $PSScriptRoot 'Install-NoLagPrivateTrial.ps1') -Raw
$ast=[scriptblock]::Create($src).Ast
$fn=$ast.Find({param($a) $a -is [Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -eq 'Register-TrialServices'},$true)
if(!$fn -or !$src.Contains('sidtype $tunnel unrestricted') -or
    $src -notmatch '(?s)Register-TrialServices\s+if\(\$LeaguePractice\)\{.*?failure \$service reset= 86400 actions= restart/2000/restart/5000/restart/15000.*?failureflag \$service 1.*?recovery\.ready.*?\}\s+try\s*\{\s*Start-Service -Name \$service -ErrorAction Stop\s*\}\s*catch\s*\{.*?SCM startup diagnostics \(disposable CI fixture\):.*?\$serviceLog = Join-Path \$root ''NoLag-service-startup\.log''.*?throw\s*\}' -or
    !$src.Contains('foreach($n in $created){Remove-Owned $n}') -or
    !$src.Contains('Application event') -or
    !$src.Contains("foreach(`$leaf in 'nolag-desktop.exe','nolag-service.exe','NoLag-service-startup.log')")){throw 'Unexpected installer wiring'}
. ([scriptblock]::Create($fn.Extent.Text))
$service='FixtureService'
$tunnel='WireGuardTunnel$Fixture'
$commands=[ordered]@{$service='fixture1';$tunnel='fixture2'}
function New-Service($Name,$BinaryPathName,$StartupType,$DependsOn){
    if($BinaryPathName -cne $commands[$Name] -or $StartupType -ne 'Manual'){throw 'Unexpected identity'}
    if($Name -eq $service -and $DependsOn){throw 'Modified ordinary service'}
    if($Name -eq $tunnel){
        if(($DependsOn -join ',') -ne 'Nsi,TcpIp'){throw 'Unexpected dependencies'}
        if($case -eq 'collision'){throw 'collision'}
    }
}
function Assert-Identity($Name){
    if($created[-1] -ne $Name){throw 'Missing rollback tracking'}
    if($Name -eq $tunnel -and $case -eq 'identity'){throw 'identity'}
}
function Set-TrialTunnelSid {
    if($created[-1] -ne $tunnel){throw 'Wrong SID target'}
    $calls.Add('sid')
    if($case -eq 'sid-error'){throw 'sid-error'}
}
function Get-ItemProperty($LiteralPath,$Name){
    if($LiteralPath -cne "HKLM:\SYSTEM\CurrentControlSet\Services\$tunnel"){throw 'Wrong key'}
    $calls.Add('readback')
    $deps=switch($case){
        'missing' {'Nsi'}
        'extra' {'Nsi','TcpIp','Other'}
        'wrong' {'Nsi','Other'}
        'duplicate' {'TcpIp','TcpIp'}
        default {'TcpIp','Nsi'}
    }
    @{ServiceSidType=[int]($case -ne 'none');DependOnService=$deps}
}
foreach($case in 'correct','none','missing','extra','wrong','duplicate','sid-error','collision','identity'){
    $created=[Collections.Generic.List[string]]::new()
    $calls=[Collections.Generic.List[string]]::new()
    $failure=$null
    try{Register-TrialServices}catch{$failure=$_.Exception.Message}
    $expected=switch($case){
        'correct' {$null}
        'collision' {'collision'}
        'identity' {'identity'}
        'sid-error' {'sid-error'}
        default {'WireGuard tunnel registration mismatch.'}
    }
    $owned=if($case -eq 'collision'){$service}else{"$service,$tunnel"}
    $sequence=if($case -in 'identity','collision'){''}elseif($case -eq 'sid-error'){'sid'}else{'sid,readback'}
    if($failure -ne $expected -or ($created -join ',') -ne $owned -or ($calls -join ',') -ne $sequence){
        throw "Unexpected result for $case $failure"
    }
    "PASS $case"
}

# Exercise the installer's actual registration/start and catch blocks in isolation.
# The mock never owns a real key, directory or service.
$start=$src.IndexOf('        Register-TrialServices')
$end=$src.IndexOf('} finally {foreach($stream in $held)', $start)
if($start -lt 0 -or $end -le $start){throw 'Missing cleanup boundary'}
$body=$src.Substring($start,$end-$start)
# Replace only the exact OS writes. Never invoke SCM or create a marker in this test.
$body=$body.Replace('& "$env:SystemRoot\System32\sc.exe" failure $service reset= 86400 actions= restart/2000/restart/5000/restart/15000 | Out-Null','$calls.Add("restart");$LASTEXITCODE=[int]($case -eq "restart-error")')
$body=$body.Replace('& "$env:SystemRoot\System32\sc.exe" failureflag $service 1 | Out-Null','$calls.Add("flag");$LASTEXITCODE=[int]($case -eq "flag-error")')
$body=$body.Replace('[IO.File]::WriteAllText("$private\recovery.ready",$id)','$calls.Add("ready")')
if($body -match 'sc\.exe.*(?:failure|failureflag)|WriteAllText'){throw 'Unmocked recovery write'}
function Get-CimInstance { return $null }
function Get-WinEvent { return @() }
$LeaguePractice=$true
$transaction=[scriptblock]::Create("try {"+$body)
function Start-Service($Name){
    if($Name -ne $service -or ($calls -join ',') -ne 'sid,readback,restart,flag,ready'){throw 'Premature start'}
    $calls.Add('start')
    throw 'simulated start failure'
}
function Remove-Owned($Name){$removed.Add($Name)}
function Remove-Files {$removed.Add('files')}
$ownRoot=$true
$ownKey=$true
$reg='Fixture'
$hklm=[pscustomobject]@{}
$hklm | Add-Member ScriptMethod DeleteSubKey {param($key) $removed.Add($key)}
foreach($case in 'collision','none','sid-error','restart-error','flag-error','correct'){
    $created=[Collections.Generic.List[string]]::new()
    $calls=[Collections.Generic.List[string]]::new()
    $removed=[Collections.Generic.List[string]]::new()
    $failure=$null
    try{& $transaction}catch{$failure=$_.Exception.Message}
    $expected=if($case -eq 'collision'){"$service,Fixture,files"}else{"$service,$tunnel,Fixture,files"}
    if(!$failure -or ($removed -join ',') -ne $expected -or
        (($calls -contains 'start') -ne ($case -eq 'correct'))){throw "Rollback failed for $case $failure"}
    "PASS rollback $case"
}
