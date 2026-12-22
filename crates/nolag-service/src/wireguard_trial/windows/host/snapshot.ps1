$ErrorActionPreference='Stop'
$alias='NoLagPrivateTrial'
$endpoint=[ipaddress]$env:NOLAG_PUBLIC
$target=[ipaddress]$env:NOLAG_TARGET
$local=[ipaddress]$env:NOLAG_LOCAL
$routes=@(Get-NetRoute)
$dns=@(Get-DnsClientServerAddress)
$base=@(
 $routes | Where-Object DestinationPrefix -in '0.0.0.0/0','::/0' | ForEach-Object {"default $($_.InterfaceIndex) $($_.DestinationPrefix) $($_.NextHop) $($_.RouteMetric) $($_.InterfaceMetric)"}
 $dns | Where-Object InterfaceAlias -ne $alias | ForEach-Object {"dns $($_.InterfaceIndex) $($_.AddressFamily) $($_.ServerAddresses -join ',')"}
 Find-NetRoute -RemoteIPAddress $endpoint.IPAddressToString | Where-Object DestinationPrefix | ForEach-Object {"path $($_.InterfaceIndex) $($_.DestinationPrefix) $($_.NextHop)"}
) | Sort-Object
if(!($base -like 'default *') -or !($base -like 'path *') -or !($base -like 'dns *')){throw 'baseline'}
$chosen=@(Find-NetRoute -RemoteIPAddress $target.IPAddressToString | Where-Object DestinationPrefix)
$adapter=@(Get-NetAdapter -IncludeHidden | Where-Object Name -eq $alias)
$result=@{baseline=@($base); active=$null}
if(!$adapter.Count){
 if(($routes | Where-Object InterfaceAlias -eq $alias) -or ($dns | Where-Object InterfaceAlias -eq $alias)){throw 'residue'}
 foreach($ip in $target,$local){
  $best=@(Find-NetRoute -RemoteIPAddress $ip.IPAddressToString | Where-Object DestinationPrefix)
  if($best.Count -ne 1 -or $best[0].DestinationPrefix -ne '0.0.0.0/0'){throw 'overlap'}
 }
}else{
 if($adapter.Count -ne 1){throw 'alias'}
 $idx=$adapter[0].ifIndex
 $r=@($routes | Where-Object InterfaceIndex -eq $idx)
 $v4=@($r | Where-Object AddressFamily -eq IPv4 | ForEach-Object DestinationPrefix)
 $v6=@($r | Where-Object AddressFamily -eq IPv6 | ForEach-Object DestinationPrefix)
 $only="$target/32"
 $assigned=@(Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4)
 $families=@($dns | Where-Object InterfaceIndex -eq $idx)
 $d4=@($families | Where-Object AddressFamily -eq 2)
 $d6=@($families | Where-Object AddressFamily -eq 23)
 if($families.Count -ne 2 -or $d4.Count -ne 1 -or $d6.Count -ne 1){throw 'family'}
 $configured=$false
 foreach($stack in 'Tcpip','Tcpip6'){
  $p=Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$stack\Parameters\Interfaces\$($adapter[0].InterfaceGuid)"
  if($p.NameServer -or $p.DhcpNameServer){$configured=$true}
 }
 $interfaces=@(Get-NetIPInterface -InterfaceIndex $idx)
 $safe=$interfaces.Count -gt 0 -and !($interfaces | Where-Object Forwarding -ne Disabled) -and
  $assigned.Count -eq 1 -and $assigned[0].IPAddress -eq $local.IPAddressToString -and $assigned[0].PrefixLength -eq 32 -and
  $chosen.Count -eq 1 -and $chosen[0].InterfaceIndex -eq $idx -and $chosen[0].DestinationPrefix -eq $only -and
  ($v4 -contains $only) -and !($v4 | Where-Object {$_ -notin $only,"$local/32",'224.0.0.0/4','255.255.255.255/32'})
 $result.active=@{index=$idx;dns_index=$d4[0].InterfaceIndex;dns_v4=@($d4[0].ServerAddresses);dns_v6=@($d6[0].ServerAddresses);configured=$configured;routes=@($v6);selected_host_only=$safe}
}
$result | ConvertTo-Json -Depth 5 -Compress
