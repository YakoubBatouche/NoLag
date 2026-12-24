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
$expectedFragment = './windows/fragments/nolag-service.wxs'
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
$installLocationValue = $document.SelectSingleNode('//w:RegistryValue[@Name="InstallLocation" and @Value="[INSTALLDIR]"]', $namespace)
$removeRegistryKey = $document.SelectSingleNode('//w:RemoveRegistryKey[@Key="SOFTWARE\NoLag"]', $namespace)
if ($null -eq $registryKey -or $null -eq $installSource -or $null -eq $installLocationValue -or $null -ne $removeRegistryKey) {
    throw 'MSI must own its InstallSource and InstallLocation markers while preserving coordinator/session settings across upgrades.'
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

$previousInstallLocation = $document.SelectSingleNode('//w:Property[@Id="NOLAG_PREVIOUS_INSTALLDIR"]/w:RegistrySearch[@Id="NoLagPreviousInstallLocation"]', $namespace)
$restoreInstallDir = $document.SelectSingleNode('//w:CustomAction[@Id="NoLagRestoreInstallDir"]', $namespace)
$appSearchExecute = $document.SelectSingleNode('//w:InstallExecuteSequence/w:AppSearch', $namespace)
$findRelatedExecute = $document.SelectSingleNode('//w:InstallExecuteSequence/w:FindRelatedProducts', $namespace)
$appSearchUi = $document.SelectSingleNode('//w:InstallUISequence/w:AppSearch', $namespace)
$findRelatedUi = $document.SelectSingleNode('//w:InstallUISequence/w:FindRelatedProducts', $namespace)
$restoreExecute = $document.SelectSingleNode('//w:InstallExecuteSequence/w:Custom[@Action="NoLagRestoreInstallDir"]', $namespace)
$restoreUi = $document.SelectSingleNode('//w:InstallUISequence/w:Custom[@Action="NoLagRestoreInstallDir"]', $namespace)
if ($null -eq $previousInstallLocation -or $previousInstallLocation.GetAttribute('Root') -ne 'HKLM' -or
    $previousInstallLocation.GetAttribute('Key') -ne 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\[WIX_UPGRADE_DETECTED]' -or
    $previousInstallLocation.GetAttribute('Name') -ne 'InstallLocation' -or
    $previousInstallLocation.GetAttribute('Type') -ne 'raw' -or
    $previousInstallLocation.GetAttribute('Win64') -ne 'yes') {
    throw 'The MSI must discover the existing product InstallLocation from its detected upgrade ProductCode.'
}
if ($null -eq $restoreInstallDir -or $restoreInstallDir.GetAttribute('Property') -ne 'INSTALLDIR' -or
    $restoreInstallDir.GetAttribute('Value') -ne '[NOLAG_PREVIOUS_INSTALLDIR]' -or
    $null -eq $appSearchExecute -or $appSearchExecute.GetAttribute('After') -ne 'FindRelatedProducts' -or
    $null -eq $findRelatedExecute -or
    $null -eq $appSearchUi -or $appSearchUi.GetAttribute('After') -ne 'FindRelatedProducts' -or
    $null -eq $findRelatedUi -or
    $null -eq $restoreExecute -or $restoreExecute.GetAttribute('Before') -ne 'CostFinalize' -or
    $restoreExecute.InnerText.Trim() -ne 'WIX_UPGRADE_DETECTED AND NOLAG_PREVIOUS_INSTALLDIR' -or
    $null -eq $restoreUi -or $restoreUi.GetAttribute('Before') -ne 'CostFinalize') {
    throw 'The MSI must run AppSearch after related-product detection and restore the old install folder before costing in both UI and execute sequences.'
}

$binary = $document.SelectSingleNode('//w:Binary[@Id="NoLagHelper"]', $namespace)
$release = $document.SelectSingleNode('//w:CustomAction[@Id="NoLagReleaseDriver"]', $namespace)
$rollback = $document.SelectSingleNode('//w:CustomAction[@Id="NoLagRollbackStart"]', $namespace)
$purge = $document.SelectSingleNode('//w:CustomAction[@Id="NoLagPurge"]', $namespace)
$releaseSequence = $document.SelectSingleNode('//w:InstallExecuteSequence/w:Custom[@Action="NoLagReleaseDriver"]', $namespace)
$rollbackSequence = $document.SelectSingleNode('//w:InstallExecuteSequence/w:Custom[@Action="NoLagRollbackStart"]', $namespace)
$purgeSequence = $document.SelectSingleNode('//w:InstallExecuteSequence/w:Custom[@Action="NoLagPurge"]', $namespace)
if ($null -eq $binary -or $binary.GetAttribute('SourceFile') -ne '../../../../../windows/package-resources/nolag-service.exe') {
    throw 'The MSI must embed the exact service executable as the NoLagHelper binary.'
}
if ($null -eq $release -or $release.GetAttribute('BinaryKey') -ne 'NoLagHelper' -or
    $release.GetAttribute('ExeCommand') -ne '--release-driver "[INSTALLDIR]."' -or
    $release.GetAttribute('Execute') -ne 'deferred' -or $release.GetAttribute('Impersonate') -ne 'no' -or
    $release.GetAttribute('Return') -ne 'check') {
    throw 'The driver-release custom action must execute deferred as SYSTEM and fail the MSI if release fails.'
}
if ($null -eq $rollback -or $rollback.GetAttribute('BinaryKey') -ne 'NoLagHelper' -or
    $rollback.GetAttribute('ExeCommand') -ne '--start-service' -or
    $rollback.GetAttribute('Execute') -ne 'rollback' -or $rollback.GetAttribute('Impersonate') -ne 'no') {
    throw 'The MSI rollback action must restart the previous NoLag service as SYSTEM.'
}
if ($null -eq $purge -or $purge.GetAttribute('BinaryKey') -ne 'NoLagHelper' -or
    $purge.GetAttribute('ExeCommand') -ne '--purge-config "[INSTALLDIR]."' -or
    $purge.GetAttribute('Execute') -ne 'deferred' -or $purge.GetAttribute('Impersonate') -ne 'no' -or
    $purge.GetAttribute('Return') -ne 'check') {
    throw 'The machine configuration purge must be a checked deferred SYSTEM custom action.'
}
if ($null -eq $releaseSequence -or $releaseSequence.GetAttribute('Before') -ne 'RemoveExistingProducts' -or
    $releaseSequence.InnerText.Trim() -ne 'Installed OR WIX_UPGRADE_DETECTED') {
    throw 'The driver release action must run before RemoveExistingProducts for repair and major upgrade.'
}
if ($null -eq $rollbackSequence -or $rollbackSequence.GetAttribute('Before') -ne 'NoLagReleaseDriver' -or
    $rollbackSequence.InnerText.Trim() -ne 'Installed OR WIX_UPGRADE_DETECTED') {
    throw 'The rollback service-start action must be scheduled before the driver release action.'
}
if ($null -eq $purgeSequence -or $purgeSequence.GetAttribute('After') -ne 'RemoveRegistryValues' -or
    $purgeSequence.InnerText.Trim() -ne 'REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE') {
    throw 'Machine configuration must be purged only after a full uninstall, never during major upgrade.'
}

$mainSourcePath = Join-Path $repoRoot 'crates\nolag-service\src\main.rs'
$mainSource = Get-Content -LiteralPath $mainSourcePath -Raw
foreach ($helperMode in @('--release-driver', '--start-service', '--purge-config')) {
    if (-not $mainSource.Contains($helperMode)) {
        throw "The service executable is missing its MSI helper mode: $helperMode"
    }
}
foreach ($helperFunction in @('release_driver', 'start_service_for_rollback', 'purge_machine_config')) {
    if (-not $serviceSource.Contains($helperFunction)) {
        throw "The Windows service module is missing the MSI helper implementation: $helperFunction"
    }
}

Write-Host 'NoLag MSI architecture checks passed: stable WiX components, safe driver release, rollback recovery, uninstall config purge, native service lifecycle, and local-only IPC.'
