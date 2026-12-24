#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$InstallerPath,

    [Parameter(Mandatory = $true)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$PreviousInstallerPath
)

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') {
    throw 'The NoLag MSI lifecycle test must run on Windows.'
}

$script:InstallerPath = (Resolve-Path -LiteralPath $InstallerPath).Path
$script:PreviousInstallerPath = (Resolve-Path -LiteralPath $PreviousInstallerPath).Path
foreach ($path in @($script:InstallerPath, $script:PreviousInstallerPath)) {
    if ([System.IO.Path]::GetExtension($path) -ne '.msi') {
        throw "Expected a standard Windows Installer package (.msi): $path"
    }
}
$script:LogDirectory = if (-not [string]::IsNullOrWhiteSpace($env:RUNNER_TEMP)) {
    Join-Path $env:RUNNER_TEMP 'NoLag-MSI-Logs'
} else {
    Join-Path $env:TEMP 'NoLag-MSI-Logs'
}
New-Item -ItemType Directory -Path $script:LogDirectory -Force | Out-Null

$script:ServiceName = 'NoLagNetworkService'
function Set-NoLagInstallRoot {
    param([Parameter(Mandatory = $true)][string]$Path)
    $script:InstallRoot = [System.IO.Path]::GetFullPath($Path)
    $script:DesktopExe = Join-Path $script:InstallRoot 'nolag-desktop.exe'
    $script:ServiceExe = Join-Path $script:InstallRoot 'nolag-service.exe'
    $script:DriverDll = Join-Path $script:InstallRoot 'drivers\WinDivert.dll'
    $script:DriverSys = Join-Path $script:InstallRoot 'drivers\WinDivert64.sys'
    $script:Manifest = Join-Path $script:InstallRoot 'windivert-manifest.json'
    $script:License = Join-Path $script:InstallRoot 'third_party\WinDivert-LICENSE.txt'
}
$script:DefaultInstallRoot = Join-Path $env:ProgramFiles 'NoLag'
$script:UpgradeInstallRoot = Join-Path $env:ProgramFiles 'NoLag Upgrade Fixture'
Set-NoLagInstallRoot -Path $script:DefaultInstallRoot
$script:MsiExec = Join-Path $env:SystemRoot 'System32\msiexec.exe'
$script:RegistryBase = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
    [Microsoft.Win32.RegistryHive]::LocalMachine,
    [Microsoft.Win32.RegistryView]::Registry64
)

function Get-MsiProductCode {
    param([Parameter(Mandatory = $true)][string]$Path)
    $installerCom = $null
    $database = $null
    $view = $null
    $record = $null
    try {
        $installerCom = New-Object -ComObject WindowsInstaller.Installer
        $database = $installerCom.OpenDatabase($Path, 0)
        $query = 'SELECT `Value` FROM `Property` WHERE `Property`=''ProductCode'''
        $view = $database.OpenView($query)
        $view.Execute()
        $record = $view.Fetch()
        if ($null -eq $record) {
            throw 'The MSI Property table does not contain ProductCode.'
        }

        $code = [string]$record.StringData(1)
        if ($code -notmatch '^\{[0-9A-Fa-f-]{36}\}$') {
            throw "The MSI ProductCode is invalid: '$code'."
        }
        return $code
    }
    finally {
        foreach ($comObject in @($record, $view, $database, $installerCom)) {
            if ($null -ne $comObject -and [System.Runtime.InteropServices.Marshal]::IsComObject($comObject)) {
                [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($comObject)
            }
        }
    }
}

$script:ProductCode = Get-MsiProductCode -Path $script:InstallerPath
$script:PreviousProductCode = Get-MsiProductCode -Path $script:PreviousInstallerPath
if ([string]::IsNullOrWhiteSpace($script:ProductCode) -or [string]::IsNullOrWhiteSpace($script:PreviousProductCode)) {
    throw 'Could not read the current and previous MSI ProductCodes.'
}
if ($script:ProductCode -eq $script:PreviousProductCode) {
    throw 'The current and previous MSI ProductCodes must be different for a major-upgrade test.'
}
Write-Host "Current MSI ProductCode: $script:ProductCode"
Write-Host "Previous MSI ProductCode: $script:PreviousProductCode"

function Get-MsiTableRows {
    param(
        [Parameter(Mandatory = $true)][string]$MsiPath,
        [Parameter(Mandatory = $true)][string]$Query,
        [Parameter(Mandatory = $true)][string[]]$Columns,
        [int[]]$IntegerColumns = @()
    )
    $installerCom = $null
    $database = $null
    $view = $null
    $rows = New-Object System.Collections.Generic.List[object]
    try {
        $installerCom = New-Object -ComObject WindowsInstaller.Installer
        $database = $installerCom.OpenDatabase($MsiPath, 0)
        $view = $database.OpenView($Query)
        $view.Execute()
        while ($true) {
            $record = $view.Fetch()
            if ($null -eq $record) { break }
            try {
                $row = [ordered]@{}
                for ($index = 0; $index -lt $Columns.Count; $index++) {
                    $columnNumber = $index + 1
                    if ($IntegerColumns -contains $columnNumber) {
                        $row[$Columns[$index]] = [int]$record.IntegerData($columnNumber)
                    } else {
                        $row[$Columns[$index]] = [string]$record.StringData($columnNumber)
                    }
                }
                $rows.Add([pscustomobject]$row)
            }
            finally {
                if ([System.Runtime.InteropServices.Marshal]::IsComObject($record)) {
                    [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($record)
                }
            }
        }
        return @($rows.ToArray())
    }
    finally {
        foreach ($comObject in @($view, $database, $installerCom)) {
            if ($null -ne $comObject -and [System.Runtime.InteropServices.Marshal]::IsComObject($comObject)) {
                [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($comObject)
            }
        }
    }
}

function Test-BuiltMsiTables {
    $q = [string][char]96
    $binaryQuery = "SELECT $q" + "Name" + "$q FROM $q" + "Binary" + "$q WHERE $q" + "Name" + "$q='NoLagHelper'"
    $binary = @(Get-MsiTableRows -MsiPath $script:InstallerPath -Query $binaryQuery -Columns @('Name'))
    if ($binary.Count -ne 1 -or $binary[0].Name -ne 'NoLagHelper') {
        throw 'The built MSI Binary table does not contain the embedded NoLagHelper executable.'
    }

    $actions = @{}
    foreach ($actionName in @('NoLagRestoreInstallDir', 'NoLagReleaseDriver', 'NoLagRollbackStart', 'NoLagPurge')) {
        $query = "SELECT $q" + "Action" + "$q, $q" + "Type" + "$q, $q" + "Source" + "$q, $q" + "Target" + "$q FROM $q" + "CustomAction" + "$q WHERE $q" + "Action" + "$q='" + $actionName + "'"
        $rows = @(Get-MsiTableRows -MsiPath $script:InstallerPath -Query $query -Columns @('Action','Type','Source','Target') -IntegerColumns @(2))
        if ($rows.Count -ne 1) {
            throw "The built MSI CustomAction table has an invalid $actionName row."
        }
        if ($actionName -eq 'NoLagRestoreInstallDir') {
            if ($rows[0].Source -ne 'INSTALLDIR' -or $rows[0].Target -ne '[NOLAG_PREVIOUS_INSTALLDIR]') {
                throw 'The built MSI install-directory restore action is invalid.'
            }
        } elseif ($rows[0].Source -ne 'NoLagHelper') {
            throw "$actionName does not execute from the embedded NoLagHelper binary."
        }
        $actions[$actionName] = $rows[0]
    }
    if ($actions['NoLagReleaseDriver'].Target -ne '--release-driver "[INSTALLDIR]."' -or
        $actions['NoLagRollbackStart'].Target -ne '--start-service' -or
        $actions['NoLagPurge'].Target -ne '--purge-config "[INSTALLDIR]."') {
        throw 'The built MSI custom-action command lines do not match the NoLag helper contract.'
    }

    $sequence = @{}
    foreach ($actionName in @('AppSearch','NoLagRestoreInstallDir','NoLagRollbackStart','NoLagReleaseDriver','NoLagPurge','RemoveExistingProducts','RemoveRegistryValues','RemoveFiles','CostFinalize')) {
        $query = "SELECT $q" + "Action" + "$q, $q" + "Condition" + "$q, $q" + "Sequence" + "$q FROM $q" + "InstallExecuteSequence" + "$q WHERE $q" + "Action" + "$q='" + $actionName + "'"
        $rows = @(Get-MsiTableRows -MsiPath $script:InstallerPath -Query $query -Columns @('Action','Condition','Sequence') -IntegerColumns @(3))
        if ($rows.Count -ne 1) {
            throw "The built MSI InstallExecuteSequence table does not contain exactly one $actionName row."
        }
        $sequence[$actionName] = $rows[0]
    }
    if ($sequence['NoLagRestoreInstallDir'].Sequence -le $sequence['AppSearch'].Sequence -or
        $sequence['NoLagRestoreInstallDir'].Sequence -ge $sequence['CostFinalize'].Sequence -or
        $sequence['NoLagRollbackStart'].Sequence -ge $sequence['NoLagReleaseDriver'].Sequence -or
        $sequence['NoLagReleaseDriver'].Sequence -ge $sequence['RemoveExistingProducts'].Sequence -or
        $sequence['NoLagPurge'].Sequence -le $sequence['RemoveRegistryValues'].Sequence -or
        $sequence['NoLagPurge'].Sequence -ge $sequence['RemoveFiles'].Sequence) {
        throw 'The built MSI sequence order is unsafe: verify install-folder restore, rollback, driver release, RemoveExistingProducts, and config purge.'
    }
    if ($sequence['NoLagRestoreInstallDir'].Condition -ne 'WIX_UPGRADE_DETECTED AND NOLAG_PREVIOUS_INSTALLDIR' -or
        $sequence['NoLagRollbackStart'].Condition -ne 'Installed OR WIX_UPGRADE_DETECTED' -or
        $sequence['NoLagReleaseDriver'].Condition -ne 'Installed OR WIX_UPGRADE_DETECTED' -or
        $sequence['NoLagPurge'].Condition -ne 'REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE') {
        throw 'The built MSI custom-action conditions do not match the safe repair/upgrade/uninstall policy.'
    }

    $uiAppSearchQuery = "SELECT $q" + "Action" + "$q, $q" + "Sequence" + "$q FROM $q" + "InstallUISequence" + "$q WHERE $q" + "Action" + "$q='AppSearch'"
    $uiFindRelatedQuery = "SELECT $q" + "Action" + "$q, $q" + "Sequence" + "$q FROM $q" + "InstallUISequence" + "$q WHERE $q" + "Action" + "$q='FindRelatedProducts'"
    $uiAppSearch = @(Get-MsiTableRows -MsiPath $script:InstallerPath -Query $uiAppSearchQuery -Columns @('Action','Sequence') -IntegerColumns @(2))
    $uiFindRelated = @(Get-MsiTableRows -MsiPath $script:InstallerPath -Query $uiFindRelatedQuery -Columns @('Action','Sequence') -IntegerColumns @(2))
    if ($uiAppSearch.Count -ne 1 -or $uiFindRelated.Count -ne 1 -or
        $uiAppSearch[0].Sequence -le $uiFindRelated[0].Sequence) {
        throw 'The built MSI UI sequence must run AppSearch after FindRelatedProducts so the existing ProductCode is available.'
    }

    $uiRestoreQuery = "SELECT $q" + "Action" + "$q, $q" + "Condition" + "$q, $q" + "Sequence" + "$q FROM $q" + "InstallUISequence" + "$q WHERE $q" + "Action" + "$q='NoLagRestoreInstallDir'"
    $uiRestoreRows = @(Get-MsiTableRows -MsiPath $script:InstallerPath -Query $uiRestoreQuery -Columns @('Action','Condition','Sequence') -IntegerColumns @(3))
    $uiCostFinalizeQuery = "SELECT $q" + "Action" + "$q, $q" + "Sequence" + "$q FROM $q" + "InstallUISequence" + "$q WHERE $q" + "Action" + "$q='CostFinalize'"
    $uiCostFinalizeRows = @(Get-MsiTableRows -MsiPath $script:InstallerPath -Query $uiCostFinalizeQuery -Columns @('Action','Sequence') -IntegerColumns @(2))
    if ($uiRestoreRows.Count -ne 1 -or $uiCostFinalizeRows.Count -ne 1 -or
        $uiRestoreRows[0].Sequence -le $uiAppSearch[0].Sequence -or
        $uiRestoreRows[0].Sequence -ge $uiCostFinalizeRows[0].Sequence -or
        $uiRestoreRows[0].Condition -ne 'WIX_UPGRADE_DETECTED AND NOLAG_PREVIOUS_INSTALLDIR') {
        throw 'The built MSI UI sequence does not restore the previous installation directory before costing.'
    }

    $executeAppSearchQuery = "SELECT $q" + "Action" + "$q, $q" + "Sequence" + "$q FROM $q" + "InstallExecuteSequence" + "$q WHERE $q" + "Action" + "$q='AppSearch'"
    $executeFindRelatedQuery = "SELECT $q" + "Action" + "$q, $q" + "Sequence" + "$q FROM $q" + "InstallExecuteSequence" + "$q WHERE $q" + "Action" + "$q='FindRelatedProducts'"
    $executeAppSearch = @(Get-MsiTableRows -MsiPath $script:InstallerPath -Query $executeAppSearchQuery -Columns @('Action','Sequence') -IntegerColumns @(2))
    $executeFindRelated = @(Get-MsiTableRows -MsiPath $script:InstallerPath -Query $executeFindRelatedQuery -Columns @('Action','Sequence') -IntegerColumns @(2))
    if ($executeAppSearch.Count -ne 1 -or $executeFindRelated.Count -ne 1 -or
        $executeAppSearch[0].Sequence -le $executeFindRelated[0].Sequence) {
        throw 'The built MSI execute sequence must run AppSearch after FindRelatedProducts so the existing ProductCode is available.'
    }

    $directoryQuery = "SELECT $q" + "Directory_Parent" + "$q, $q" + "DefaultDir" + "$q FROM $q" + "Directory" + "$q WHERE $q" + "Directory" + "$q='INSTALLDIR'"
    $directory = @(Get-MsiTableRows -MsiPath $script:InstallerPath -Query $directoryQuery -Columns @('Parent','DefaultDir'))
    if ($directory.Count -ne 1 -or $directory[0].Parent -notin @('ProgramFiles64Folder','ProgramFilesFolder')) {
        throw 'The built MSI INSTALLDIR is not rooted under Program Files.'
    }
    Write-Host "Built MSI tables verified: rollback=$($sequence['NoLagRollbackStart'].Sequence), release=$($sequence['NoLagReleaseDriver'].Sequence), RemoveExistingProducts=$($sequence['RemoveExistingProducts'].Sequence), RemoveRegistryValues=$($sequence['RemoveRegistryValues'].Sequence), purge=$($sequence['NoLagPurge'].Sequence)."
    Write-Host "INSTALLDIR table: parent=$($directory[0].Parent), default=$($directory[0].DefaultDir)."
}

function Get-NoLagArpEntries {
    $paths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    $entries = @()
    foreach ($path in $paths) {
        foreach ($item in @(Get-ItemProperty -Path $path -ErrorAction SilentlyContinue)) {
            $displayName = [string]$item.DisplayName
            $uninstallString = [string]$item.UninstallString
            $matchesName = $displayName.IndexOf('NoLag', [System.StringComparison]::OrdinalIgnoreCase) -ge 0
            $matchesCode = $uninstallString.IndexOf($script:ProductCode, [System.StringComparison]::OrdinalIgnoreCase) -ge 0
            if ($matchesName -or $matchesCode) {
                $entries += [pscustomobject]@{
                    RegistryPath = [string]$item.PSPath
                    DisplayName = $displayName
                    UninstallString = $uninstallString
                    InstallLocation = [string]$item.InstallLocation
                }
            }
        }
    }
    return $entries
}

function Test-RegistryKeyExists {
    param([Parameter(Mandatory = $true)][string]$Path)
    $key = $script:RegistryBase.OpenSubKey($Path, $false)
    if ($null -eq $key) {
        return $false
    }
    $key.Dispose()
    return $true
}

function Invoke-Msi {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('Install', 'Repair', 'Upgrade', 'Uninstall')]
        [string]$Operation,

        [Parameter(Mandatory = $true)]
        [string]$Phase,

        [string]$MsiPath = $script:InstallerPath,

        [string]$ProductCode = $script:ProductCode,

        [ValidateRange(60, 900)]
        [int]$TimeoutSeconds = 600
    )

    $safePhase = $Phase -replace '[^A-Za-z0-9-]', '-'
    $logPath = Join-Path $script:LogDirectory "NoLag-MSI-$safePhase.log"
    if (Test-Path -LiteralPath $logPath) {
        Remove-Item -LiteralPath $logPath -Force
    }
    $quotedLog = '"' + $logPath + '"'

    switch ($Operation) {
        'Install' {
            $arguments = '/i "' + $MsiPath + '" /qn /norestart INSTALLDIR="' + $script:InstallRoot + '" /l*v ' + $quotedLog
        }
        'Repair' {
            $arguments = '/i "' + $MsiPath + '" /qn /norestart REINSTALL=ALL REINSTALLMODE=amus INSTALLDIR="' + $script:InstallRoot + '" /l*v ' + $quotedLog
        }
        'Upgrade' {
            # Deliberately omit INSTALLDIR: the MSI must restore the previous custom folder via AppSearch.
            $arguments = '/i "' + $MsiPath + '" /qn /norestart /l*v ' + $quotedLog
        }
        'Uninstall' {
            $arguments = '/x ' + $ProductCode + ' /qn /norestart /l*v ' + $quotedLog
        }
    }

    Write-Host "[$Phase] msiexec.exe $arguments"
    $process = Start-Process -FilePath $script:MsiExec -ArgumentList $arguments -PassThru
    try {
        if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
            try {
                $process.Kill()
            } catch {
            }
            throw "[$Phase] Windows Installer exceeded $TimeoutSeconds seconds."
        }

        $process.Refresh()
        if ($process.ExitCode -notin @(0, 3010)) {
            if (Test-Path -LiteralPath $logPath) {
                Write-Host "---- MSI log: $logPath ----"
                Get-Content -LiteralPath $logPath -Tail 120 | ForEach-Object { Write-Host ([string]$_) }
                Write-Host '---- End MSI log ----'
            }
            throw "[$Phase] msiexec returned exit code $($process.ExitCode)."
        }
        if ($process.ExitCode -eq 3010) {
            throw "[$Phase] Windows Installer requires a reboot; the unattended lifecycle test cannot continue."
        }
        if (Test-Path -LiteralPath $logPath -PathType Leaf) {
            $logText = Get-Content -LiteralPath $logPath -Raw
            if ($logText -match '(?im)Property\(S\):\s*ReplacedInUseFiles\s*=\s*[1-9][0-9]*') {
                throw "[$Phase] Windows Installer reported ReplacedInUseFiles in $logPath."
            }
            if ($logText -match '(?im)Windows Installer requires a system restart|MainEngineThread is returning 3010|Restart required\.') {
                throw "[$Phase] Windows Installer log contains a reboot request: $logPath"
            }
        } else {
            throw "[$Phase] Windows Installer did not create its verbose log: $logPath"
        }
        Write-Host "[$Phase] Windows Installer completed successfully; no in-use file replacement or reboot request was logged."
    }
    finally {
        $process.Dispose()
    }
}

function Wait-NoLagServiceRunning {
    param([Parameter(Mandatory = $true)][string]$Phase)

    $deadline = [DateTime]::UtcNow.AddSeconds(60)
    $last = $null
    do {
        $last = Get-CimInstance -ClassName Win32_Service -Filter "Name='$script:ServiceName'" -ErrorAction SilentlyContinue
        if ($null -ne $last -and $last.State -eq 'Running') {
            Write-Host "[$Phase] Service is running as $($last.StartName)."
            return
        }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)

    if ($null -eq $last) {
        throw "[$Phase] $script:ServiceName was not registered."
    }
    throw "[$Phase] Service did not reach Running state. State=$($last.State), start=$($last.StartMode), exit=$($last.ExitCode), path=$($last.PathName)."
}

function Test-NoLagInstalled {
    param([Parameter(Mandatory = $true)][string]$Phase)

    foreach ($file in @(
        $script:DesktopExe,
        $script:ServiceExe,
        $script:DriverDll,
        $script:DriverSys,
        $script:Manifest,
        $script:License
    )) {
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
            throw "[$Phase] MSI-installed file is missing: $file"
        }
    }

    $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$script:ServiceName'" -ErrorAction Stop
    if ($null -eq $service) {
        throw "[$Phase] MSI did not register $script:ServiceName."
    }
    if ($service.State -ne 'Running' -or $service.StartMode -ne 'Auto' -or $service.StartName -ne 'LocalSystem') {
        throw "[$Phase] Unexpected service configuration: state=$($service.State), start=$($service.StartMode), account=$($service.StartName)."
    }
    if ($service.PathName -notmatch [regex]::Escape($script:ServiceExe)) {
        throw "[$Phase] Service executable path is incorrect: $($service.PathName)"
    }

    $settingsKey = $script:RegistryBase.OpenSubKey('SOFTWARE\NoLag', $false)
    if ($null -eq $settingsKey) {
        throw "[$Phase] MSI-created HKLM\SOFTWARE\NoLag marker key is missing."
    }
    try {
        if ([string]$settingsKey.GetValue('InstallSource') -ne 'WindowsInstaller') {
            throw "[$Phase] MSI InstallSource marker is missing."
        }
    }
    finally {
        $settingsKey.Dispose()
    }

    $arpEntries = @(Get-NoLagArpEntries)
    if ($arpEntries.Count -eq 0) {
        throw "[$Phase] MSI installed files and service but did not create a NoLag Apps & Features registration."
    }
    $arpEntries | Format-List | Out-String | Write-Host

    $dllHash = (Get-FileHash -LiteralPath $script:DriverDll -Algorithm SHA256).Hash.ToLowerInvariant()
    $sysHash = (Get-FileHash -LiteralPath $script:DriverSys -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($dllHash -ne 'c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2' -or
        $sysHash -ne '8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2') {
        throw "[$Phase] Installed WinDivert hashes do not match the pinned official package."
    }

    Write-Host "[$Phase] MSI files, hashes, LocalSystem service, machine marker, and Apps & Features registration verified."
    $app = Start-Process -FilePath $script:DesktopExe -PassThru
    try {
        Start-Sleep -Seconds 8
        $app.Refresh()
        if ($app.HasExited) {
            throw "[$Phase] Desktop exited during startup (exit code $($app.ExitCode))."
        }
        Write-Host "[$Phase] Desktop startup smoke passed (PID $($app.Id))."
    }
    finally {
        $app.Refresh()
        if (-not $app.HasExited) {
            Stop-Process -Id $app.Id -Force -ErrorAction SilentlyContinue
            Wait-Process -Id $app.Id -Timeout 10 -ErrorAction SilentlyContinue
        }
        $app.Dispose()
    }
}

function Test-NoLagUninstalled {
    param([Parameter(Mandatory = $true)][string]$Phase)

    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    $service = $null
    do {
        $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$script:ServiceName'" -ErrorAction SilentlyContinue
        if ($null -eq $service) {
            break
        }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)

    if ($null -ne $service) {
        throw "[$Phase] MSI left $script:ServiceName registered."
    }
    foreach ($file in @($script:DesktopExe, $script:ServiceExe, $script:DriverDll, $script:DriverSys, $script:Manifest, $script:License)) {
        if (Test-Path -LiteralPath $file) {
            throw "[$Phase] MSI left an installed file behind: $file"
        }
    }
    if (Test-Path -LiteralPath $script:InstallRoot) {
        throw "[$Phase] MSI left the installation directory behind: $script:InstallRoot"
    }
    $driverServiceKey = $script:RegistryBase.OpenSubKey('SYSTEM\CurrentControlSet\Services\WinDivert', $false)
    if ($null -ne $driverServiceKey) {
        try {
            $driverImage = [string]$driverServiceKey.GetValue('ImagePath')
            $driverImage = $driverImage.Trim().Trim('"')
            $ntPrefix = [string][char]92 + '??' + [char]92
            $extendedPrefix = [string][char]92 + [char]92 + '?' + [char]92
            if ($driverImage.StartsWith($ntPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
                $driverImage = $driverImage.Substring($ntPrefix.Length)
            } elseif ($driverImage.StartsWith($extendedPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
                $driverImage = $driverImage.Substring($extendedPrefix.Length)
            }
            if ($driverImage -and [System.IO.Path]::GetFullPath($driverImage).StartsWith(
                $script:InstallRoot.TrimEnd('\') + '\',
                [System.StringComparison]::OrdinalIgnoreCase
            )) {
                throw "[$Phase] WinDivert kernel service still points into the removed NoLag installation: $driverImage"
            }
        }
        finally {
            $driverServiceKey.Dispose()
        }
    }
    if (@(Get-NoLagArpEntries).Count -gt 0) {
        throw "[$Phase] MSI left a NoLag Apps & Features registration behind."
    }
    if (Test-RegistryKeyExists 'SOFTWARE\NoLag') {
        throw "[$Phase] MSI left the NoLag machine settings key behind."
    }
    Write-Host "[$Phase] Service, application files, MSI registration, and machine marker were removed."
}

try {
    if (Test-Path -LiteralPath $script:InstallRoot) {
        throw "Unexpected pre-existing install directory on the clean runner: $script:InstallRoot"
    }
    if ($null -ne (Get-Service -Name $script:ServiceName -ErrorAction SilentlyContinue)) {
        throw "Unexpected pre-existing service on the clean runner: $script:ServiceName"
    }
    if (@(Get-NoLagArpEntries).Count -gt 0) {
        throw 'Unexpected pre-existing NoLag Apps & Features registration.'
    }
    if (Test-RegistryKeyExists 'SOFTWARE\NoLag') {
        throw 'Unexpected pre-existing NoLag machine settings key.'
    }

    Test-BuiltMsiTables
    Write-Host "Testing current MSI ProductCode $script:ProductCode and previous MSI ProductCode $script:PreviousProductCode"
    Invoke-Msi -Operation Install -Phase 'fresh-install'
    Wait-NoLagServiceRunning -Phase 'fresh-install'
    Test-NoLagInstalled -Phase 'fresh-install'

    Invoke-Msi -Operation Repair -Phase 'in-place-repair'
    Wait-NoLagServiceRunning -Phase 'in-place-repair'
    Test-NoLagInstalled -Phase 'in-place-repair'

    $activeTunnelTest = Join-Path $PSScriptRoot 'Test-NoLagActiveTunnelLifecycle.ps1'
    & $activeTunnelTest -Operation Repair -InstallerPath $script:InstallerPath
    Wait-NoLagServiceRunning -Phase 'active-tunnel-repair'
    Test-NoLagInstalled -Phase 'active-tunnel-repair'

    & $activeTunnelTest -Operation Uninstall -InstallerPath $script:InstallerPath
    Test-NoLagUninstalled -Phase 'active-tunnel-uninstall'

    Set-NoLagInstallRoot -Path $script:UpgradeInstallRoot
    Invoke-Msi -Operation Install -Phase 'previous-version-install' -MsiPath $script:PreviousInstallerPath -ProductCode $script:PreviousProductCode
    Wait-NoLagServiceRunning -Phase 'previous-version-install'
    Test-NoLagInstalled -Phase 'previous-version-install'
    $previousArp = @(Get-NoLagArpEntries)
    if ($previousArp.Count -ne 1 -or [string]::IsNullOrWhiteSpace($previousArp[0].InstallLocation) -or
        $previousArp[0].InstallLocation.TrimEnd('\') -ine $script:UpgradeInstallRoot.TrimEnd('\')) {
        throw '[previous-version-install] Previous MSI did not register the custom INSTALLDIR in Apps & Features.'
    }

    Invoke-Msi -Operation Upgrade -Phase 'major-upgrade'
    Wait-NoLagServiceRunning -Phase 'major-upgrade'
    Test-NoLagInstalled -Phase 'major-upgrade'
    $upgradeArp = @(Get-NoLagArpEntries)
    if ($upgradeArp.Count -ne 1 -or [string]::IsNullOrWhiteSpace($upgradeArp[0].InstallLocation) -or
        $upgradeArp[0].InstallLocation.TrimEnd('\') -ine $script:UpgradeInstallRoot.TrimEnd('\')) {
        throw '[major-upgrade] New MSI did not preserve the previous non-default install directory and single Apps & Features entry.'
    }
    if (Test-Path -LiteralPath $script:PreviousInstallerPath) {
        Write-Host 'Previous MSI source remains available for test diagnostics.'
    }

    Invoke-Msi -Operation Repair -Phase 'post-upgrade-repair'
    Wait-NoLagServiceRunning -Phase 'post-upgrade-repair'
    Test-NoLagInstalled -Phase 'post-upgrade-repair'

    Invoke-Msi -Operation Uninstall -Phase 'post-upgrade-uninstall'
    Test-NoLagUninstalled -Phase 'post-upgrade-uninstall'

    Set-NoLagInstallRoot -Path $script:DefaultInstallRoot
    Invoke-Msi -Operation Install -Phase 'clean-reinstall'
    Wait-NoLagServiceRunning -Phase 'clean-reinstall'
    Test-NoLagInstalled -Phase 'clean-reinstall'

    Invoke-Msi -Operation Uninstall -Phase 'final-uninstall'
    Test-NoLagUninstalled -Phase 'final-uninstall'

    Write-Host 'PASS: Windows Installer fresh install, repair, major upgrade, uninstall, clean reinstall, and final removal all passed.'
}
catch {
    $failure = $_
    Write-Host ''
    Write-Host 'NO LAG MSI LIFECYCLE FAILURE'
    Write-Host "Phase error: $($failure.Exception.GetType().FullName): $($failure.Exception.Message)"
    if (-not [string]::IsNullOrWhiteSpace($failure.ScriptStackTrace)) {
        Write-Host "PowerShell stack: $($failure.ScriptStackTrace)"
    }

    try {
        Write-Host '---- Service Control Manager snapshot ----'
        & (Join-Path $env:SystemRoot 'System32\sc.exe') queryex $script:ServiceName 2>&1 |
            ForEach-Object { Write-Host ([string]$_) }
    }
    catch {
        Write-Host "Could not collect service diagnostics: $($_.Exception.Message)"
    }

    foreach ($log in @(Get-ChildItem -LiteralPath $script:LogDirectory -Filter 'NoLag-MSI-*.log' -File -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 3)) {
        Write-Host "---- Tail of MSI log: $($log.FullName) ----"
        Get-Content -LiteralPath $log.FullName -Tail 160 -ErrorAction SilentlyContinue |
            ForEach-Object { Write-Host ([string]$_) }
        Write-Host '---- End MSI log ----'
    }
    Write-Host "Full verbose MSI logs retained at: $script:LogDirectory"
    throw
}
finally {
    $script:RegistryBase.Dispose()
}
