#requires -Version 5.1
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$tauriRoot = Join-Path $repoRoot 'apps\desktop\src-tauri'
$configPath = Join-Path $tauriRoot 'tauri.conf.json'
$fragmentPath = Join-Path $tauriRoot 'windows\fragments\nolag-service.wxs'
$serviceSourcePath = Join-Path $repoRoot 'crates\nolag-service\src\windows_service.rs'

$config = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json -ErrorAction Stop
if (@($config.bundle.targets) -notcontains 'msi' -or @($config.bundle.targets) -contains 'nsis') {
    throw 'NoLag must ship the native Windows MSI, not the custom NSIS installer.'
}
if ($null -ne $config.bundle.windows.nsis) {
    throw 'Legacy custom NSIS configuration must not be active.'
}
$wix = $config.bundle.windows.wix
if ($null -eq $wix) { throw 'Tauri WiX MSI configuration is missing.' }
if ([string]$wix.upgradeCode -notmatch '^\{?[0-9A-Fa-f-]{36}\}?$') {
    throw 'A stable WiX UpgradeCode GUID is required for in-place MSI upgrades.'
}
$expectedComponents = @(
    'NoLagNetworkServiceComponent',
    'NoLagMachineSettingsComponent',
    'NoLagWinDivertDllComponent',
    'NoLagWinDivertDriverComponent',
    'NoLagWinDivertLicenseComponent',
    'NoLagWinDivertManifestComponent'
)
foreach ($componentId in $expectedComponents) {
    if (@($wix.componentRefs) -notcontains $componentId) {
        throw "WiX component is not referenced by the MSI feature: $componentId"
    }
}
$fragmentRelativePath = [string]$wix.fragmentPaths[0]
$expectedFragment = './src-tauri/windows/fragments/nolag-service.wxs'
if ($fragmentRelativePath -ne $expectedFragment) {
    throw "The MSI must load $expectedFragment."
}
if (-not (Test-Path -LiteralPath $fragmentPath -PathType Leaf)) {
    throw "The native WiX service fragment is missing: $fragmentPath"
}

[xml]$document = Get-Content -LiteralPath $fragmentPath -Raw
$namespace = New-Object System.Xml.XmlNamespaceManager($document.NameTable)
$namespace.AddNamespace('w', 'http://schemas.microsoft.com/wix/2006/wi')
$components = @($document.SelectNodes('//w:Component', $namespace))
$serviceInstall = $document.SelectSingleNode('//w:ServiceInstall', $namespace)
$serviceControl = $document.SelectSingleNode('//w:ServiceControl', $namespace)
if ($null -eq $serviceInstall -or $null -eq $serviceControl) {
    throw 'WiX must use native ServiceInstall and ServiceControl elements.'
}
if ($serviceInstall.GetAttribute('Name') -ne 'NoLagNetworkService' -or
    $serviceInstall.GetAttribute('Type') -ne 'ownProcess' -or
    $serviceInstall.GetAttribute('Start') -ne 'auto' -or
    $serviceInstall.GetAttribute('Account') -ne 'LocalSystem') {
    throw 'The MSI service must be an automatic LocalSystem own-process service.'
}
if ($serviceControl.GetAttribute('Name') -ne 'NoLagNetworkService' -or
    $serviceControl.GetAttribute('Start') -ne 'install' -or
    $serviceControl.GetAttribute('Stop') -ne 'both' -or
    $serviceControl.GetAttribute('Remove') -ne 'uninstall' -or
    $serviceControl.GetAttribute('Wait') -ne 'yes') {
    throw 'The MSI must start the service after installation and stop/remove it during uninstall and upgrade.'
}

$componentIds = @($components | ForEach-Object { $_.GetAttribute('Id') })
if ($componentIds.Count -ne $expectedComponents.Count -or
    @($componentIds | Select-Object -Unique).Count -ne $expectedComponents.Count) {
    throw 'WiX component IDs must be unique and match the referenced NoLag components.'
}
$componentGuids = @($components | ForEach-Object { $_.GetAttribute('Guid').ToUpperInvariant() })
foreach ($guid in $componentGuids) {
    if ($guid -notmatch '^\{?[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}?$' -or $guid -eq '*') {
        throw "Every MSI component must have a stable explicit GUID. Invalid component GUID: $guid"
    }
}
if (@($componentGuids | Select-Object -Unique).Count -ne $componentGuids.Count) {
    throw 'WiX component GUIDs must be unique and stable across installer versions.'
}

$registryKey = $document.SelectSingleNode('//w:RegistryKey[@Key="SOFTWARE\NoLag"]', $namespace)
$installSource = $document.SelectSingleNode('//w:RegistryValue[@Name="InstallSource" and @Value="WindowsInstaller"]', $namespace)
$removeRegistryKey = $document.SelectSingleNode('//w:RemoveRegistryKey[@Key="SOFTWARE\NoLag"]', $namespace)
if ($null -eq $registryKey -or $null -eq $installSource -or $null -ne $removeRegistryKey) {
    throw 'MSI must own only its InstallSource marker and preserve coordinator/session settings on upgrade or uninstall.'
}

$requiredFiles = @(
    '../../../../../windows/package-resources/nolag-service.exe',
    '../../../../../windows/package-resources/drivers/WinDivert.dll',
    '../../../../../windows/package-resources/drivers/WinDivert64.sys',
    '../../../../../windows/package-resources/third_party/WinDivert-LICENSE.txt',
    '../../../../../windows/package-resources/windivert-manifest.json'
)
$sourceFiles = @($document.SelectNodes('//w:File', $namespace) | ForEach-Object { $_.GetAttribute('Source').Replace('\', '/') })
foreach ($requiredFile in $requiredFiles) {
    if ($sourceFiles -notcontains $requiredFile) {
        throw "The WiX MSI is missing a required package file: $requiredFile"
    }
}
$serviceFile = $serviceInstall.ParentNode.SelectSingleNode('w:File', $namespace)
if ($null -eq $serviceFile -or $serviceFile.GetAttribute('Id') -ne 'NoLagNetworkServiceExecutable') {
    throw 'ServiceInstall must be in the same component as the service executable file.'
}

$serviceSource = Get-Content -LiteralPath $serviceSourcePath -Raw
if (-not $serviceSource.Contains('const PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GRGW;;;IU)";') -or
    -not $serviceSource.Contains('.reject_remote_clients(true)')) {
    throw 'The service IPC pipe must be limited to local interactive users and reject remote clients.'
}
if ($serviceSource.Contains('InstallerUserSid')) {
    throw 'The service must not depend on the legacy installer-created SID registry value.'
}

Write-Host 'NoLag MSI architecture checks passed: stable WiX components, native service lifecycle, standard registry cleanup, and local-only IPC.'
