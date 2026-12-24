#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$InstallerPath
)

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'The NoLag MSI lifecycle test must run on Windows.' }

$installer = (Resolve-Path -LiteralPath $InstallerPath).Path
if ([System.IO.Path]::GetExtension($installer) -ne '.msi') {
    throw "The Windows lifecycle now accepts a standard MSI only: $installer"
}
$installRoot = Join-Path $env:ProgramFiles 'NoLag'
$appExe = Join-Path $installRoot 'nolag-desktop.exe'
$serviceExe = Join-Path $installRoot 'nolag-service.exe'
$dllPath = Join-Path $installRoot 'drivers\WinDivert.dll'
$driverPath = Join-Path $installRoot 'drivers\WinDivert64.sys'
$manifestPath = Join-Path $installRoot 'windivert-manifest.json'
$licensePath = Join-Path $installRoot 'third_party\WinDivert-LICENSE.txt'
$serviceName = 'NoLagNetworkService'
$msiexec = Join-Path $env:SystemRoot 'System32\msiexec.exe'
$registryBase = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
    [Microsoft.Win32.RegistryHive]::LocalMachine,
    [Microsoft.Win32.RegistryView]::Registry64
)

function Get-MsiProductCode {
    $installerCom = $null
    $database = $null
    $view = $null
    $record = $null
    try {
        $installerCom = New-Object -ComObject WindowsInstaller.Installer
        $database = $installerCom.OpenDatabase($script:installer, 0)
        $query = 'SELECT `Value` FROM `Property` WHERE `Property`=''ProductCode'''
        $view = $database.OpenView($query)
        $view.Execute()
        $record = $view.Fetch()
        if ($null -eq $record) { throw 'MSI Property table does not contain ProductCode.' }
        $productCode = [string]$record.StringData(1)
        if ($productCode -notmatch '^\{[0-9A-Fa-f-]{36}\}$') {
            throw "MSI ProductCode is invalid: $productCode"
        }
        return $productCode
    }
    finally {
        foreach ($comObject in @($record, $view, $database, $installerCom)) {
            if ($null -ne $comObject -and [System.Runtime.InteropServices.Marshal]::IsComObject($comObject)) {
                [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($comObject)
            }
        }
    }
}

$productCode = Get-MsiProductCode
if ($null -eq $productCode -or [string]::IsNullOrWhiteSpace([string]$productCode)) {
    throw 'The MSI ProductCode helper returned an empty value.'
}
if ([string]$productCode -notmatch '^\{[0-9A-Fa-f-]{36}\}$') {
    throw "The MSI ProductCode helper returned an invalid value: '$productCode'."
}
Write-Host "Read MSI ProductCode: $productCode"
$uninstallSubkey = "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$productCode"

function Test-RegistryKeyExists {
    param([Parameter(Mandatory = $true)][string]$Path)
    $key = $script:registryBase.OpenSubKey($Path, $false)
    if ($null -eq $key) { return $false }
    $key.Dispose()
    return $true
}

function Get-NoLagUninstallRegistrations {
    $entries = New-Object System.Collections.ArrayList
    $hives = @(
        [Microsoft.Win32.RegistryHive]::LocalMachine,
        [Microsoft.Win32.RegistryHive]::CurrentUser
    )
    $views = @(
        [Microsoft.Win32.RegistryView]::Registry64,
        [Microsoft.Win32.RegistryView]::Registry32
    )

    foreach ($hive in $hives) {
        foreach ($view in $views) {
            $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive, $view)
            try {
                $uninstall = $base.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', $false)
                if ($null -eq $uninstall) { continue }
                try {
                    foreach ($subkeyName in $uninstall.GetSubKeyNames()) {
                        $key = $uninstall.OpenSubKey($subkeyName, $false)
                        if ($null -eq $key) { continue }
                        try {
                            $displayName = [string]$key.GetValue('DisplayName')
                            $uninstallString = [string]$key.GetValue('UninstallString')
                            $matchesProductCode = $subkeyName.Equals($script:productCode, [System.StringComparison]::OrdinalIgnoreCase) -or
                                $uninstallString.IndexOf($script:productCode, [System.StringComparison]::OrdinalIgnoreCase) -ge 0
                            $matchesProductName = $displayName.IndexOf('NoLag', [System.StringComparison]::OrdinalIgnoreCase) -ge 0
                            if ($matchesProductCode -or $matchesProductName) {
                                $entry = [pscustomobject]@{
                                    Hive = [string]$hive
                                    View = [string]$view
                                    Key = $subkeyName
                                    DisplayName = $displayName
                                    UninstallString = $uninstallString
                                }
                                [void]$entries.Add($entry)
                            }
                        }
                        finally { $key.Dispose() }
                    }
                }
                finally { $uninstall.Dispose() }
            }
            finally { $base.Dispose() }
        }
    }
    return ,$entries.ToArray()
}

function Invoke-Msi {
    param(
        [Parameter(Mandatory = $true)][ValidateSet('Install','Repair','Uninstall')][string]$Operation,
        [Parameter(Mandatory = $true)][string]$Phase,
        [ValidateRange(60, 900)][int]$TimeoutSeconds = 600
    )
    $logPath = Join-Path $env:TEMP ("NoLag-MSI-" + ($Phase -replace '[^A-Za-z0-9-]', '-') + '.log')
    if (Test-Path -LiteralPath $logPath) { Remove-Item -LiteralPath $logPath -Force }
    $quotedLog = '"' + $logPath + '"'
    switch ($Operation) {
        'Install' {
            $arguments = '/i "' + $script:installer + '" /qn /norestart INSTALLDIR="' + $script:installRoot + '" /l*v ' + $quotedLog
        }
        'Repair' {
            $arguments = '/i "' + $script:installer + '" /qn /norestart REINSTALL=ALL REINSTALLMODE=amus INSTALLDIR="' + $script:installRoot + '" /l*v ' + $quotedLog
        }
        'Uninstall' {
            $arguments = '/x ' + $script:productCode + ' /qn /norestart /l*v ' + $quotedLog
        }
    }
    Write-Host "[$Phase] msiexec.exe $arguments"
    $process = Start-Process -FilePath $script:msiexec -ArgumentList $arguments -PassThru
    try {
        if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
            try { $process.Kill() } catch { }
            throw "[$Phase] Windows Installer exceeded $TimeoutSeconds seconds."
        }
        $process.Refresh()
        if ($process.ExitCode -ne 0) {
            if (Test-Path -LiteralPath $logPath) {
                Write-Host "---- MSI log: $logPath ----"
                Get-Content -LiteralPath $logPath -Tail 140 | ForEach-Object { Write-Host $_ }
                Write-Host '---- End MSI log ----'
            }
            throw "[$Phase] msiexec returned exit code $($process.ExitCode)."
        }
        Write-Host "[$Phase] Windows Installer completed successfully."
    }
    finally { $process.Dispose() }
}

function Wait-NoLagServiceRunning {
    param([string]$Phase)

    # Query the Service Control Manager through CIM rather than retaining a
    # ServiceController handle across polling iterations.
    $deadline = [DateTime]::UtcNow.AddSeconds(60)
    $lastSnapshot = $null
    do {
        $lastSnapshot = Get-CimInstance -ClassName Win32_Service -Filter "Name='$serviceName'" -ErrorAction SilentlyContinue

        if ($null -ne $lastSnapshot -and $lastSnapshot.State -eq 'Running') {
            Write-Host "[$Phase] NoLagNetworkService is Running as $($lastSnapshot.StartName)."
            return
        }

        if ($null -ne $lastSnapshot) {
            Write-Host "[$Phase] Waiting for service: state=$($lastSnapshot.State), start=$($lastSnapshot.StartMode), exit=$($lastSnapshot.ExitCode)."
        }

        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)

    if ($null -eq $lastSnapshot) {
        throw "[$Phase] NoLagNetworkService was not registered after MSI installation."
    }

    throw "[$Phase] NoLagNetworkService did not reach Running state within 60 seconds. Last state=$($lastSnapshot.State), start=$($lastSnapshot.StartMode), exit=$($lastSnapshot.ExitCode), path=$($lastSnapshot.PathName)."
}

function Test-NoLagInstalled {
    param([string]$Phase)
    foreach ($path in @($appExe, $serviceExe, $dllPath, $driverPath, $manifestPath, $licensePath)) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "[$Phase] Required MSI-installed file is missing: $path"
        }
    }

    $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$serviceName'" -ErrorAction Stop
    if ($null -eq $service) { throw "[$Phase] MSI did not register NoLagNetworkService." }
    if ($service.State -ne 'Running' -or $service.StartMode -ne 'Auto' -or $service.StartName -ne 'LocalSystem') {
        throw "[$Phase] Unexpected Windows service configuration: state=$($service.State), start=$($service.StartMode), account=$($service.StartName)."
    }
    if ($service.PathName -notmatch [regex]::Escape($serviceExe)) {
        throw "[$Phase] The service executable path is incorrect: $($service.PathName)"
    }

    $uninstallRegistrations = @(Get-NoLagUninstallRegistrations)
    Write-Host "[$Phase] Found $($uninstallRegistrations.Count) NoLag uninstall registration(s) across 64-bit and 32-bit machine views."
    if ($uninstallRegistrations.Count -eq 0) {
        foreach ($view in @([Microsoft.Win32.RegistryView]::Registry64, [Microsoft.Win32.RegistryView]::Registry32)) {
            $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $view)
            try {
                $uninstall = $base.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', $false)
                if ($null -ne $uninstall) {
                    try {
                        Write-Host "[$Phase] Uninstall entries in $view view: $($uninstall.GetSubKeyNames() -join ', ')"
                    } finally { $uninstall.Dispose() }
                }
            } finally { $base.Dispose() }
        }
        throw "[$Phase] NoLag is installed, but no NoLag Apps & Features registration was found."
    }
    $uninstallRegistrations | Format-List | Out-String | Write-Host

    $settingsKey = $registryBase.OpenSubKey('SOFTWARE\NoLag', $false)
    if ($null -eq $settingsKey) { throw "[$Phase] The MSI-created machine settings key is missing." }
    try {
        if ([string]$settingsKey.GetValue('InstallSource') -ne 'WindowsInstaller') {
            throw "[$Phase] The MSI-created settings marker is missing."
        }
    } finally { $settingsKey.Dispose() }

    $dllHash = (Get-FileHash -LiteralPath $dllPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $driverHash = (Get-FileHash -LiteralPath $driverPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($dllHash -ne 'c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2' -or
        $driverHash -ne '8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2') {
        throw "[$Phase] Installed WinDivert runtime file hashes do not match the pinned package."
    }

    Write-Host "[$Phase] MSI files, hashes, LocalSystem service, and Apps & Features registration verified."
    $app = Start-Process -FilePath $appExe -PassThru
    try {
        Start-Sleep -Seconds 8
        $app.Refresh()
        if ($app.HasExited) { throw "[$Phase] Installed desktop exited during startup (exit code $($app.ExitCode))." }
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
    param([string]$Phase)
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    do {
        $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$serviceName'" -ErrorAction SilentlyContinue
        if ($null -eq $service) { break }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)
    if ($null -ne $service) { throw "[$Phase] MSI left NoLagNetworkService registered." }
    if (Test-Path -LiteralPath $appExe) { throw "[$Phase] MSI left nolag-desktop.exe behind." }
    if (Test-Path -LiteralPath $serviceExe) { throw "[$Phase] MSI left nolag-service.exe behind." }
    if (Test-Path -LiteralPath $driverPath) { throw "[$Phase] MSI left WinDivert64.sys behind." }
    $uninstallRegistrations = @(Get-NoLagUninstallRegistrations)
    if ($uninstallRegistrations.Count -gt 0) {
        $uninstallRegistrations | Format-List | Out-String | Write-Host
        throw "[$Phase] MSI left an Apps & Features registration behind."
    }
    if (Test-RegistryKeyExists 'SOFTWARE\NoLag') { throw "[$Phase] MSI left the NoLag machine settings registry key behind." }
    Write-Host "[$Phase] Service, application files, MSI registration, and machine settings were removed."
}

try {
    if (Test-Path -LiteralPath $installRoot) { throw "Unexpected pre-existing install directory on the clean runner: $installRoot" }
    if ($null -ne (Get-Service -Name $serviceName -ErrorAction SilentlyContinue)) { throw 'Unexpected pre-existing NoLag service on the clean runner.' }
    $preexistingRegistrations = @(Get-NoLagUninstallRegistrations)
    if ($preexistingRegistrations.Count -gt 0) {
        $preexistingRegistrations | Format-List | Out-String | Write-Host
        throw 'Unexpected pre-existing NoLag MSI product registration.'
    }
    if (Test-RegistryKeyExists 'SOFTWARE\NoLag') { throw 'Unexpected pre-existing NoLag machine settings key.' }

    Write-Host "Testing NoLag MSI ProductCode $productCode"
    Invoke-Msi -Operation Install -Phase 'fresh-install'
    Wait-NoLagServiceRunning -Phase 'fresh-install'
    Test-NoLagInstalled -Phase 'fresh-install'

    Invoke-Msi -Operation Repair -Phase 'in-place-repair'
    Wait-NoLagServiceRunning -Phase 'in-place-repair'
    Test-NoLagInstalled -Phase 'in-place-repair'

    Invoke-Msi -Operation Uninstall -Phase 'first-uninstall'
    Test-NoLagUninstalled -Phase 'first-uninstall'

    Invoke-Msi -Operation Install -Phase 'clean-reinstall'
    Wait-NoLagServiceRunning -Phase 'clean-reinstall'
    Test-NoLagInstalled -Phase 'clean-reinstall'

    Invoke-Msi -Operation Uninstall -Phase 'second-uninstall'
    Test-NoLagUninstalled -Phase 'second-uninstall'

    Write-Host 'PASS: native Windows Installer install, repair, uninstall, and clean reinstall lifecycle all passed.'
}
catch {
    $failure = $_
    Write-Host ""
    Write-Host "NO LAG MSI LIFECYCLE FAILURE"
    Write-Host "Phase error: $($failure.Exception.GetType().FullName): $($failure.Exception.Message)"
    if (-not [string]::IsNullOrWhiteSpace($failure.ScriptStackTrace)) {
        Write-Host "PowerShell stack: $($failure.ScriptStackTrace)"
    }

    try {
        Write-Host "---- Service Control Manager snapshot ----"
        & (Join-Path $env:SystemRoot 'System32\sc.exe') queryex $serviceName 2>&1 |
            ForEach-Object { Write-Host ([string]$_) }
        $serviceSnapshot = Get-CimInstance -ClassName Win32_Service -Filter "Name='$serviceName'" -ErrorAction SilentlyContinue
        if ($null -ne $serviceSnapshot) {
            $serviceSnapshot |
                Select-Object Name, State, StartMode, StartName, ExitCode, ServiceSpecificExitCode, ProcessId, PathName |
                Format-List | Out-String | Write-Host
        } else {
            Write-Host "Win32_Service has no $serviceName record."
        }
    } catch {
        Write-Host "Could not collect service diagnostics: $($_.Exception.Message)"
    }

    foreach ($log in @(Get-ChildItem -LiteralPath $env:TEMP -Filter 'NoLag-MSI-*.log' -File -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 2)) {
        Write-Host "---- Tail of MSI log: $($log.FullName) ----"
        Get-Content -LiteralPath $log.FullName -Tail 100 -ErrorAction SilentlyContinue |
            ForEach-Object { Write-Host ([string]$_) }
        Write-Host "---- End MSI log ----"
    }

    throw
}
finally {
    $registryBase.Dispose()
}
) {
    throw "The MSI ProductCode helper returned an invalid value: '$productCode'."
}
Write-Host "Read MSI ProductCode: $productCode"
$uninstallSubkey = "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$productCode"

function Test-RegistryKeyExists {
    param([Parameter(Mandatory = $true)][string]$Path)
    $key = $script:registryBase.OpenSubKey($Path, $false)
    if ($null -eq $key) { return $false }
    $key.Dispose()
    return $true
}

function Get-NoLagUninstallRegistrations {
    $entries = New-Object System.Collections.ArrayList
    $hives = @(
        [Microsoft.Win32.RegistryHive]::LocalMachine,
        [Microsoft.Win32.RegistryHive]::CurrentUser
    )
    $views = @(
        [Microsoft.Win32.RegistryView]::Registry64,
        [Microsoft.Win32.RegistryView]::Registry32
    )

    foreach ($hive in $hives) {
        foreach ($view in $views) {
            $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive, $view)
            try {
                $uninstall = $base.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', $false)
                if ($null -eq $uninstall) { continue }
                try {
                    foreach ($subkeyName in $uninstall.GetSubKeyNames()) {
                        $key = $uninstall.OpenSubKey($subkeyName, $false)
                        if ($null -eq $key) { continue }
                        try {
                            $displayName = [string]$key.GetValue('DisplayName')
                            $uninstallString = [string]$key.GetValue('UninstallString')
                            $matchesProductCode = $subkeyName.Equals($script:productCode, [System.StringComparison]::OrdinalIgnoreCase) -or
                                $uninstallString.IndexOf($script:productCode, [System.StringComparison]::OrdinalIgnoreCase) -ge 0
                            $matchesProductName = $displayName.IndexOf('NoLag', [System.StringComparison]::OrdinalIgnoreCase) -ge 0
                            if ($matchesProductCode -or $matchesProductName) {
                                $entry = [pscustomobject]@{
                                    Hive = [string]$hive
                                    View = [string]$view
                                    Key = $subkeyName
                                    DisplayName = $displayName
                                    UninstallString = $uninstallString
                                }
                                [void]$entries.Add($entry)
                            }
                        }
                        finally { $key.Dispose() }
                    }
                }
                finally { $uninstall.Dispose() }
            }
            finally { $base.Dispose() }
        }
    }
    return ,$entries.ToArray()
}

function Invoke-Msi {
    param(
        [Parameter(Mandatory = $true)][ValidateSet('Install','Repair','Uninstall')][string]$Operation,
        [Parameter(Mandatory = $true)][string]$Phase,
        [ValidateRange(60, 900)][int]$TimeoutSeconds = 600
    )
    $logPath = Join-Path $env:TEMP ("NoLag-MSI-" + ($Phase -replace '[^A-Za-z0-9-]', '-') + '.log')
    if (Test-Path -LiteralPath $logPath) { Remove-Item -LiteralPath $logPath -Force }
    $quotedLog = '"' + $logPath + '"'
    switch ($Operation) {
        'Install' {
            $arguments = '/i "' + $script:installer + '" /qn /norestart INSTALLDIR="' + $script:installRoot + '" /l*v ' + $quotedLog
        }
        'Repair' {
            $arguments = '/i "' + $script:installer + '" /qn /norestart REINSTALL=ALL REINSTALLMODE=amus INSTALLDIR="' + $script:installRoot + '" /l*v ' + $quotedLog
        }
        'Uninstall' {
            $arguments = '/x ' + $script:productCode + ' /qn /norestart /l*v ' + $quotedLog
        }
    }
    Write-Host "[$Phase] msiexec.exe $arguments"
    $process = Start-Process -FilePath $script:msiexec -ArgumentList $arguments -PassThru
    try {
        if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
            try { $process.Kill() } catch { }
            throw "[$Phase] Windows Installer exceeded $TimeoutSeconds seconds."
        }
        $process.Refresh()
        if ($process.ExitCode -ne 0) {
            if (Test-Path -LiteralPath $logPath) {
                Write-Host "---- MSI log: $logPath ----"
                Get-Content -LiteralPath $logPath -Tail 140 | ForEach-Object { Write-Host $_ }
                Write-Host '---- End MSI log ----'
            }
            throw "[$Phase] msiexec returned exit code $($process.ExitCode)."
        }
        Write-Host "[$Phase] Windows Installer completed successfully."
    }
    finally { $process.Dispose() }
}

function Wait-NoLagServiceRunning {
    param([string]$Phase)

    # Query the Service Control Manager through CIM rather than retaining a
    # ServiceController handle across polling iterations.
    $deadline = [DateTime]::UtcNow.AddSeconds(60)
    $lastSnapshot = $null
    do {
        $lastSnapshot = Get-CimInstance -ClassName Win32_Service -Filter "Name='$serviceName'" -ErrorAction SilentlyContinue

        if ($null -ne $lastSnapshot -and $lastSnapshot.State -eq 'Running') {
            Write-Host "[$Phase] NoLagNetworkService is Running as $($lastSnapshot.StartName)."
            return
        }

        if ($null -ne $lastSnapshot) {
            Write-Host "[$Phase] Waiting for service: state=$($lastSnapshot.State), start=$($lastSnapshot.StartMode), exit=$($lastSnapshot.ExitCode)."
        }

        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)

    if ($null -eq $lastSnapshot) {
        throw "[$Phase] NoLagNetworkService was not registered after MSI installation."
    }

    throw "[$Phase] NoLagNetworkService did not reach Running state within 60 seconds. Last state=$($lastSnapshot.State), start=$($lastSnapshot.StartMode), exit=$($lastSnapshot.ExitCode), path=$($lastSnapshot.PathName)."
}

function Test-NoLagInstalled {
    param([string]$Phase)
    foreach ($path in @($appExe, $serviceExe, $dllPath, $driverPath, $manifestPath, $licensePath)) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "[$Phase] Required MSI-installed file is missing: $path"
        }
    }

    $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$serviceName'" -ErrorAction Stop
    if ($null -eq $service) { throw "[$Phase] MSI did not register NoLagNetworkService." }
    if ($service.State -ne 'Running' -or $service.StartMode -ne 'Auto' -or $service.StartName -ne 'LocalSystem') {
        throw "[$Phase] Unexpected Windows service configuration: state=$($service.State), start=$($service.StartMode), account=$($service.StartName)."
    }
    if ($service.PathName -notmatch [regex]::Escape($serviceExe)) {
        throw "[$Phase] The service executable path is incorrect: $($service.PathName)"
    }

    $uninstallRegistrations = @(Get-NoLagUninstallRegistrations)
    Write-Host "[$Phase] Found $($uninstallRegistrations.Count) NoLag uninstall registration(s) across 64-bit and 32-bit machine views."
    if ($uninstallRegistrations.Count -eq 0) {
        foreach ($view in @([Microsoft.Win32.RegistryView]::Registry64, [Microsoft.Win32.RegistryView]::Registry32)) {
            $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $view)
            try {
                $uninstall = $base.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', $false)
                if ($null -ne $uninstall) {
                    try {
                        Write-Host "[$Phase] Uninstall entries in $view view: $($uninstall.GetSubKeyNames() -join ', ')"
                    } finally { $uninstall.Dispose() }
                }
            } finally { $base.Dispose() }
        }
        throw "[$Phase] NoLag is installed, but no NoLag Apps & Features registration was found."
    }
    $uninstallRegistrations | Format-List | Out-String | Write-Host

    $settingsKey = $registryBase.OpenSubKey('SOFTWARE\NoLag', $false)
    if ($null -eq $settingsKey) { throw "[$Phase] The MSI-created machine settings key is missing." }
    try {
        if ([string]$settingsKey.GetValue('InstallSource') -ne 'WindowsInstaller') {
            throw "[$Phase] The MSI-created settings marker is missing."
        }
    } finally { $settingsKey.Dispose() }

    $dllHash = (Get-FileHash -LiteralPath $dllPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $driverHash = (Get-FileHash -LiteralPath $driverPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($dllHash -ne 'c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2' -or
        $driverHash -ne '8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2') {
        throw "[$Phase] Installed WinDivert runtime file hashes do not match the pinned package."
    }

    Write-Host "[$Phase] MSI files, hashes, LocalSystem service, and Apps & Features registration verified."
    $app = Start-Process -FilePath $appExe -PassThru
    try {
        Start-Sleep -Seconds 8
        $app.Refresh()
        if ($app.HasExited) { throw "[$Phase] Installed desktop exited during startup (exit code $($app.ExitCode))." }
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
    param([string]$Phase)
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    do {
        $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$serviceName'" -ErrorAction SilentlyContinue
        if ($null -eq $service) { break }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)
    if ($null -ne $service) { throw "[$Phase] MSI left NoLagNetworkService registered." }
    if (Test-Path -LiteralPath $appExe) { throw "[$Phase] MSI left nolag-desktop.exe behind." }
    if (Test-Path -LiteralPath $serviceExe) { throw "[$Phase] MSI left nolag-service.exe behind." }
    if (Test-Path -LiteralPath $driverPath) { throw "[$Phase] MSI left WinDivert64.sys behind." }
    $uninstallRegistrations = @(Get-NoLagUninstallRegistrations)
    if ($uninstallRegistrations.Count -gt 0) {
        $uninstallRegistrations | Format-List | Out-String | Write-Host
        throw "[$Phase] MSI left an Apps & Features registration behind."
    }
    if (Test-RegistryKeyExists 'SOFTWARE\NoLag') { throw "[$Phase] MSI left the NoLag machine settings registry key behind." }
    Write-Host "[$Phase] Service, application files, MSI registration, and machine settings were removed."
}

try {
    if (Test-Path -LiteralPath $installRoot) { throw "Unexpected pre-existing install directory on the clean runner: $installRoot" }
    if ($null -ne (Get-Service -Name $serviceName -ErrorAction SilentlyContinue)) { throw 'Unexpected pre-existing NoLag service on the clean runner.' }
    $preexistingRegistrations = @(Get-NoLagUninstallRegistrations)
    if ($preexistingRegistrations.Count -gt 0) {
        $preexistingRegistrations | Format-List | Out-String | Write-Host
        throw 'Unexpected pre-existing NoLag MSI product registration.'
    }
    if (Test-RegistryKeyExists 'SOFTWARE\NoLag') { throw 'Unexpected pre-existing NoLag machine settings key.' }

    Write-Host "Testing NoLag MSI ProductCode $productCode"
    Invoke-Msi -Operation Install -Phase 'fresh-install'
    Wait-NoLagServiceRunning -Phase 'fresh-install'
    Test-NoLagInstalled -Phase 'fresh-install'

    Invoke-Msi -Operation Repair -Phase 'in-place-repair'
    Wait-NoLagServiceRunning -Phase 'in-place-repair'
    Test-NoLagInstalled -Phase 'in-place-repair'

    Invoke-Msi -Operation Uninstall -Phase 'first-uninstall'
    Test-NoLagUninstalled -Phase 'first-uninstall'

    Invoke-Msi -Operation Install -Phase 'clean-reinstall'
    Wait-NoLagServiceRunning -Phase 'clean-reinstall'
    Test-NoLagInstalled -Phase 'clean-reinstall'

    Invoke-Msi -Operation Uninstall -Phase 'second-uninstall'
    Test-NoLagUninstalled -Phase 'second-uninstall'

    Write-Host 'PASS: native Windows Installer install, repair, uninstall, and clean reinstall lifecycle all passed.'
}
catch {
    $failure = $_
    Write-Host ""
    Write-Host "NO LAG MSI LIFECYCLE FAILURE"
    Write-Host "Phase error: $($failure.Exception.GetType().FullName): $($failure.Exception.Message)"
    if (-not [string]::IsNullOrWhiteSpace($failure.ScriptStackTrace)) {
        Write-Host "PowerShell stack: $($failure.ScriptStackTrace)"
    }

    try {
        Write-Host "---- Service Control Manager snapshot ----"
        & (Join-Path $env:SystemRoot 'System32\sc.exe') queryex $serviceName 2>&1 |
            ForEach-Object { Write-Host ([string]$_) }
        $serviceSnapshot = Get-CimInstance -ClassName Win32_Service -Filter "Name='$serviceName'" -ErrorAction SilentlyContinue
        if ($null -ne $serviceSnapshot) {
            $serviceSnapshot |
                Select-Object Name, State, StartMode, StartName, ExitCode, ServiceSpecificExitCode, ProcessId, PathName |
                Format-List | Out-String | Write-Host
        } else {
            Write-Host "Win32_Service has no $serviceName record."
        }
    } catch {
        Write-Host "Could not collect service diagnostics: $($_.Exception.Message)"
    }

    foreach ($log in @(Get-ChildItem -LiteralPath $env:TEMP -Filter 'NoLag-MSI-*.log' -File -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 2)) {
        Write-Host "---- Tail of MSI log: $($log.FullName) ----"
        Get-Content -LiteralPath $log.FullName -Tail 100 -ErrorAction SilentlyContinue |
            ForEach-Object { Write-Host ([string]$_) }
        Write-Host "---- End MSI log ----"
    }

    throw
}
finally {
    $registryBase.Dispose()
}
) {
    throw "The MSI ProductCode helper returned an invalid value: '$productCode'."
}
Write-Host "Read MSI ProductCode: $productCode"
$uninstallSubkey = "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$productCode"

function Test-RegistryKeyExists {
    param([Parameter(Mandatory = $true)][string]$Path)
    $key = $script:registryBase.OpenSubKey($Path, $false)
    if ($null -eq $key) { return $false }
    $key.Dispose()
    return $true
}

function Get-NoLagUninstallRegistrations {
    $entries = New-Object System.Collections.ArrayList
    $hives = @(
        [Microsoft.Win32.RegistryHive]::LocalMachine,
        [Microsoft.Win32.RegistryHive]::CurrentUser
    )
    $views = @(
        [Microsoft.Win32.RegistryView]::Registry64,
        [Microsoft.Win32.RegistryView]::Registry32
    )

    foreach ($hive in $hives) {
        foreach ($view in $views) {
            $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive, $view)
            try {
                $uninstall = $base.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', $false)
                if ($null -eq $uninstall) { continue }
                try {
                    foreach ($subkeyName in $uninstall.GetSubKeyNames()) {
                        $key = $uninstall.OpenSubKey($subkeyName, $false)
                        if ($null -eq $key) { continue }
                        try {
                            $displayName = [string]$key.GetValue('DisplayName')
                            $uninstallString = [string]$key.GetValue('UninstallString')
                            $matchesProductCode = $subkeyName.Equals($script:productCode, [System.StringComparison]::OrdinalIgnoreCase) -or
                                $uninstallString.IndexOf($script:productCode, [System.StringComparison]::OrdinalIgnoreCase) -ge 0
                            $matchesProductName = $displayName.IndexOf('NoLag', [System.StringComparison]::OrdinalIgnoreCase) -ge 0
                            if ($matchesProductCode -or $matchesProductName) {
                                $entry = [pscustomobject]@{
                                    Hive = [string]$hive
                                    View = [string]$view
                                    Key = $subkeyName
                                    DisplayName = $displayName
                                    UninstallString = $uninstallString
                                }
                                [void]$entries.Add($entry)
                            }
                        }
                        finally { $key.Dispose() }
                    }
                }
                finally { $uninstall.Dispose() }
            }
            finally { $base.Dispose() }
        }
    }
    return ,$entries.ToArray()
}

function Invoke-Msi {
    param(
        [Parameter(Mandatory = $true)][ValidateSet('Install','Repair','Uninstall')][string]$Operation,
        [Parameter(Mandatory = $true)][string]$Phase,
        [ValidateRange(60, 900)][int]$TimeoutSeconds = 600
    )
    $logPath = Join-Path $env:TEMP ("NoLag-MSI-" + ($Phase -replace '[^A-Za-z0-9-]', '-') + '.log')
    if (Test-Path -LiteralPath $logPath) { Remove-Item -LiteralPath $logPath -Force }
    $quotedLog = '"' + $logPath + '"'
    switch ($Operation) {
        'Install' {
            $arguments = '/i "' + $script:installer + '" /qn /norestart INSTALLDIR="' + $script:installRoot + '" /l*v ' + $quotedLog
        }
        'Repair' {
            $arguments = '/i "' + $script:installer + '" /qn /norestart REINSTALL=ALL REINSTALLMODE=amus INSTALLDIR="' + $script:installRoot + '" /l*v ' + $quotedLog
        }
        'Uninstall' {
            $arguments = '/x ' + $script:productCode + ' /qn /norestart /l*v ' + $quotedLog
        }
    }
    Write-Host "[$Phase] msiexec.exe $arguments"
    $process = Start-Process -FilePath $script:msiexec -ArgumentList $arguments -PassThru
    try {
        if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
            try { $process.Kill() } catch { }
            throw "[$Phase] Windows Installer exceeded $TimeoutSeconds seconds."
        }
        $process.Refresh()
        if ($process.ExitCode -ne 0) {
            if (Test-Path -LiteralPath $logPath) {
                Write-Host "---- MSI log: $logPath ----"
                Get-Content -LiteralPath $logPath -Tail 140 | ForEach-Object { Write-Host $_ }
                Write-Host '---- End MSI log ----'
            }
            throw "[$Phase] msiexec returned exit code $($process.ExitCode)."
        }
        Write-Host "[$Phase] Windows Installer completed successfully."
    }
    finally { $process.Dispose() }
}

function Wait-NoLagServiceRunning {
    param([string]$Phase)

    # Query the Service Control Manager through CIM rather than retaining a
    # ServiceController handle across polling iterations.
    $deadline = [DateTime]::UtcNow.AddSeconds(60)
    $lastSnapshot = $null
    do {
        $lastSnapshot = Get-CimInstance -ClassName Win32_Service -Filter "Name='$serviceName'" -ErrorAction SilentlyContinue

        if ($null -ne $lastSnapshot -and $lastSnapshot.State -eq 'Running') {
            Write-Host "[$Phase] NoLagNetworkService is Running as $($lastSnapshot.StartName)."
            return
        }

        if ($null -ne $lastSnapshot) {
            Write-Host "[$Phase] Waiting for service: state=$($lastSnapshot.State), start=$($lastSnapshot.StartMode), exit=$($lastSnapshot.ExitCode)."
        }

        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)

    if ($null -eq $lastSnapshot) {
        throw "[$Phase] NoLagNetworkService was not registered after MSI installation."
    }

    throw "[$Phase] NoLagNetworkService did not reach Running state within 60 seconds. Last state=$($lastSnapshot.State), start=$($lastSnapshot.StartMode), exit=$($lastSnapshot.ExitCode), path=$($lastSnapshot.PathName)."
}

function Test-NoLagInstalled {
    param([string]$Phase)
    foreach ($path in @($appExe, $serviceExe, $dllPath, $driverPath, $manifestPath, $licensePath)) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "[$Phase] Required MSI-installed file is missing: $path"
        }
    }

    $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$serviceName'" -ErrorAction Stop
    if ($null -eq $service) { throw "[$Phase] MSI did not register NoLagNetworkService." }
    if ($service.State -ne 'Running' -or $service.StartMode -ne 'Auto' -or $service.StartName -ne 'LocalSystem') {
        throw "[$Phase] Unexpected Windows service configuration: state=$($service.State), start=$($service.StartMode), account=$($service.StartName)."
    }
    if ($service.PathName -notmatch [regex]::Escape($serviceExe)) {
        throw "[$Phase] The service executable path is incorrect: $($service.PathName)"
    }

    $uninstallRegistrations = @(Get-NoLagUninstallRegistrations)
    Write-Host "[$Phase] Found $($uninstallRegistrations.Count) NoLag uninstall registration(s) across 64-bit and 32-bit machine views."
    if ($uninstallRegistrations.Count -eq 0) {
        foreach ($view in @([Microsoft.Win32.RegistryView]::Registry64, [Microsoft.Win32.RegistryView]::Registry32)) {
            $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $view)
            try {
                $uninstall = $base.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', $false)
                if ($null -ne $uninstall) {
                    try {
                        Write-Host "[$Phase] Uninstall entries in $view view: $($uninstall.GetSubKeyNames() -join ', ')"
                    } finally { $uninstall.Dispose() }
                }
            } finally { $base.Dispose() }
        }
        throw "[$Phase] NoLag is installed, but no NoLag Apps & Features registration was found."
    }
    $uninstallRegistrations | Format-List | Out-String | Write-Host

    $settingsKey = $registryBase.OpenSubKey('SOFTWARE\NoLag', $false)
    if ($null -eq $settingsKey) { throw "[$Phase] The MSI-created machine settings key is missing." }
    try {
        if ([string]$settingsKey.GetValue('InstallSource') -ne 'WindowsInstaller') {
            throw "[$Phase] The MSI-created settings marker is missing."
        }
    } finally { $settingsKey.Dispose() }

    $dllHash = (Get-FileHash -LiteralPath $dllPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $driverHash = (Get-FileHash -LiteralPath $driverPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($dllHash -ne 'c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2' -or
        $driverHash -ne '8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2') {
        throw "[$Phase] Installed WinDivert runtime file hashes do not match the pinned package."
    }

    Write-Host "[$Phase] MSI files, hashes, LocalSystem service, and Apps & Features registration verified."
    $app = Start-Process -FilePath $appExe -PassThru
    try {
        Start-Sleep -Seconds 8
        $app.Refresh()
        if ($app.HasExited) { throw "[$Phase] Installed desktop exited during startup (exit code $($app.ExitCode))." }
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
    param([string]$Phase)
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    do {
        $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$serviceName'" -ErrorAction SilentlyContinue
        if ($null -eq $service) { break }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)
    if ($null -ne $service) { throw "[$Phase] MSI left NoLagNetworkService registered." }
    if (Test-Path -LiteralPath $appExe) { throw "[$Phase] MSI left nolag-desktop.exe behind." }
    if (Test-Path -LiteralPath $serviceExe) { throw "[$Phase] MSI left nolag-service.exe behind." }
    if (Test-Path -LiteralPath $driverPath) { throw "[$Phase] MSI left WinDivert64.sys behind." }
    $uninstallRegistrations = @(Get-NoLagUninstallRegistrations)
    if ($uninstallRegistrations.Count -gt 0) {
        $uninstallRegistrations | Format-List | Out-String | Write-Host
        throw "[$Phase] MSI left an Apps & Features registration behind."
    }
    if (Test-RegistryKeyExists 'SOFTWARE\NoLag') { throw "[$Phase] MSI left the NoLag machine settings registry key behind." }
    Write-Host "[$Phase] Service, application files, MSI registration, and machine settings were removed."
}

try {
    if (Test-Path -LiteralPath $installRoot) { throw "Unexpected pre-existing install directory on the clean runner: $installRoot" }
    if ($null -ne (Get-Service -Name $serviceName -ErrorAction SilentlyContinue)) { throw 'Unexpected pre-existing NoLag service on the clean runner.' }
    $preexistingRegistrations = @(Get-NoLagUninstallRegistrations)
    if ($preexistingRegistrations.Count -gt 0) {
        $preexistingRegistrations | Format-List | Out-String | Write-Host
        throw 'Unexpected pre-existing NoLag MSI product registration.'
    }
    if (Test-RegistryKeyExists 'SOFTWARE\NoLag') { throw 'Unexpected pre-existing NoLag machine settings key.' }

    Write-Host "Testing NoLag MSI ProductCode $productCode"
    Invoke-Msi -Operation Install -Phase 'fresh-install'
    Wait-NoLagServiceRunning -Phase 'fresh-install'
    Test-NoLagInstalled -Phase 'fresh-install'

    Invoke-Msi -Operation Repair -Phase 'in-place-repair'
    Wait-NoLagServiceRunning -Phase 'in-place-repair'
    Test-NoLagInstalled -Phase 'in-place-repair'

    Invoke-Msi -Operation Uninstall -Phase 'first-uninstall'
    Test-NoLagUninstalled -Phase 'first-uninstall'

    Invoke-Msi -Operation Install -Phase 'clean-reinstall'
    Wait-NoLagServiceRunning -Phase 'clean-reinstall'
    Test-NoLagInstalled -Phase 'clean-reinstall'

    Invoke-Msi -Operation Uninstall -Phase 'second-uninstall'
    Test-NoLagUninstalled -Phase 'second-uninstall'

    Write-Host 'PASS: native Windows Installer install, repair, uninstall, and clean reinstall lifecycle all passed.'
}
catch {
    $failure = $_
    Write-Host ""
    Write-Host "NO LAG MSI LIFECYCLE FAILURE"
    Write-Host "Phase error: $($failure.Exception.GetType().FullName): $($failure.Exception.Message)"
    if (-not [string]::IsNullOrWhiteSpace($failure.ScriptStackTrace)) {
        Write-Host "PowerShell stack: $($failure.ScriptStackTrace)"
    }

    try {
        Write-Host "---- Service Control Manager snapshot ----"
        & (Join-Path $env:SystemRoot 'System32\sc.exe') queryex $serviceName 2>&1 |
            ForEach-Object { Write-Host ([string]$_) }
        $serviceSnapshot = Get-CimInstance -ClassName Win32_Service -Filter "Name='$serviceName'" -ErrorAction SilentlyContinue
        if ($null -ne $serviceSnapshot) {
            $serviceSnapshot |
                Select-Object Name, State, StartMode, StartName, ExitCode, ServiceSpecificExitCode, ProcessId, PathName |
                Format-List | Out-String | Write-Host
        } else {
            Write-Host "Win32_Service has no $serviceName record."
        }
    } catch {
        Write-Host "Could not collect service diagnostics: $($_.Exception.Message)"
    }

    foreach ($log in @(Get-ChildItem -LiteralPath $env:TEMP -Filter 'NoLag-MSI-*.log' -File -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 2)) {
        Write-Host "---- Tail of MSI log: $($log.FullName) ----"
        Get-Content -LiteralPath $log.FullName -Tail 100 -ErrorAction SilentlyContinue |
            ForEach-Object { Write-Host ([string]$_) }
        Write-Host "---- End MSI log ----"
    }

    throw
}
finally {
    $registryBase.Dispose()
}
) {
    throw "The MSI ProductCode helper returned an invalid value: '$productCode'."
}
Write-Host "Read MSI ProductCode: $productCode"
$uninstallSubkey = "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$productCode"

function Test-RegistryKeyExists {
    param([Parameter(Mandatory = $true)][string]$Path)
    $key = $script:registryBase.OpenSubKey($Path, $false)
    if ($null -eq $key) { return $false }
    $key.Dispose()
    return $true
}

function Get-NoLagUninstallRegistrations {
    $entries = New-Object System.Collections.ArrayList
    $hives = @(
        [Microsoft.Win32.RegistryHive]::LocalMachine,
        [Microsoft.Win32.RegistryHive]::CurrentUser
    )
    $views = @(
        [Microsoft.Win32.RegistryView]::Registry64,
        [Microsoft.Win32.RegistryView]::Registry32
    )

    foreach ($hive in $hives) {
        foreach ($view in $views) {
            $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive, $view)
            try {
                $uninstall = $base.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', $false)
                if ($null -eq $uninstall) { continue }
                try {
                    foreach ($subkeyName in $uninstall.GetSubKeyNames()) {
                        $key = $uninstall.OpenSubKey($subkeyName, $false)
                        if ($null -eq $key) { continue }
                        try {
                            $displayName = [string]$key.GetValue('DisplayName')
                            $uninstallString = [string]$key.GetValue('UninstallString')
                            $matchesProductCode = $subkeyName.Equals($script:productCode, [System.StringComparison]::OrdinalIgnoreCase) -or
                                $uninstallString.IndexOf($script:productCode, [System.StringComparison]::OrdinalIgnoreCase) -ge 0
                            $matchesProductName = $displayName.IndexOf('NoLag', [System.StringComparison]::OrdinalIgnoreCase) -ge 0
                            if ($matchesProductCode -or $matchesProductName) {
                                $entry = [pscustomobject]@{
                                    Hive = [string]$hive
                                    View = [string]$view
                                    Key = $subkeyName
                                    DisplayName = $displayName
                                    UninstallString = $uninstallString
                                }
                                [void]$entries.Add($entry)
                            }
                        }
                        finally { $key.Dispose() }
                    }
                }
                finally { $uninstall.Dispose() }
            }
            finally { $base.Dispose() }
        }
    }
    return ,$entries.ToArray()
}

function Invoke-Msi {
    param(
        [Parameter(Mandatory = $true)][ValidateSet('Install','Repair','Uninstall')][string]$Operation,
        [Parameter(Mandatory = $true)][string]$Phase,
        [ValidateRange(60, 900)][int]$TimeoutSeconds = 600
    )
    $logPath = Join-Path $env:TEMP ("NoLag-MSI-" + ($Phase -replace '[^A-Za-z0-9-]', '-') + '.log')
    if (Test-Path -LiteralPath $logPath) { Remove-Item -LiteralPath $logPath -Force }
    $quotedLog = '"' + $logPath + '"'
    switch ($Operation) {
        'Install' {
            $arguments = '/i "' + $script:installer + '" /qn /norestart INSTALLDIR="' + $script:installRoot + '" /l*v ' + $quotedLog
        }
        'Repair' {
            $arguments = '/i "' + $script:installer + '" /qn /norestart REINSTALL=ALL REINSTALLMODE=amus INSTALLDIR="' + $script:installRoot + '" /l*v ' + $quotedLog
        }
        'Uninstall' {
            $arguments = '/x ' + $script:productCode + ' /qn /norestart /l*v ' + $quotedLog
        }
    }
    Write-Host "[$Phase] msiexec.exe $arguments"
    $process = Start-Process -FilePath $script:msiexec -ArgumentList $arguments -PassThru
    try {
        if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
            try { $process.Kill() } catch { }
            throw "[$Phase] Windows Installer exceeded $TimeoutSeconds seconds."
        }
        $process.Refresh()
        if ($process.ExitCode -ne 0) {
            if (Test-Path -LiteralPath $logPath) {
                Write-Host "---- MSI log: $logPath ----"
                Get-Content -LiteralPath $logPath -Tail 140 | ForEach-Object { Write-Host $_ }
                Write-Host '---- End MSI log ----'
            }
            throw "[$Phase] msiexec returned exit code $($process.ExitCode)."
        }
        Write-Host "[$Phase] Windows Installer completed successfully."
    }
    finally { $process.Dispose() }
}

function Wait-NoLagServiceRunning {
    param([string]$Phase)

    # Query the Service Control Manager through CIM rather than retaining a
    # ServiceController handle across polling iterations.
    $deadline = [DateTime]::UtcNow.AddSeconds(60)
    $lastSnapshot = $null
    do {
        $lastSnapshot = Get-CimInstance -ClassName Win32_Service -Filter "Name='$serviceName'" -ErrorAction SilentlyContinue

        if ($null -ne $lastSnapshot -and $lastSnapshot.State -eq 'Running') {
            Write-Host "[$Phase] NoLagNetworkService is Running as $($lastSnapshot.StartName)."
            return
        }

        if ($null -ne $lastSnapshot) {
            Write-Host "[$Phase] Waiting for service: state=$($lastSnapshot.State), start=$($lastSnapshot.StartMode), exit=$($lastSnapshot.ExitCode)."
        }

        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)

    if ($null -eq $lastSnapshot) {
        throw "[$Phase] NoLagNetworkService was not registered after MSI installation."
    }

    throw "[$Phase] NoLagNetworkService did not reach Running state within 60 seconds. Last state=$($lastSnapshot.State), start=$($lastSnapshot.StartMode), exit=$($lastSnapshot.ExitCode), path=$($lastSnapshot.PathName)."
}

function Test-NoLagInstalled {
    param([string]$Phase)
    foreach ($path in @($appExe, $serviceExe, $dllPath, $driverPath, $manifestPath, $licensePath)) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "[$Phase] Required MSI-installed file is missing: $path"
        }
    }

    $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$serviceName'" -ErrorAction Stop
    if ($null -eq $service) { throw "[$Phase] MSI did not register NoLagNetworkService." }
    if ($service.State -ne 'Running' -or $service.StartMode -ne 'Auto' -or $service.StartName -ne 'LocalSystem') {
        throw "[$Phase] Unexpected Windows service configuration: state=$($service.State), start=$($service.StartMode), account=$($service.StartName)."
    }
    if ($service.PathName -notmatch [regex]::Escape($serviceExe)) {
        throw "[$Phase] The service executable path is incorrect: $($service.PathName)"
    }

    $uninstallRegistrations = @(Get-NoLagUninstallRegistrations)
    Write-Host "[$Phase] Found $($uninstallRegistrations.Count) NoLag uninstall registration(s) across 64-bit and 32-bit machine views."
    if ($uninstallRegistrations.Count -eq 0) {
        foreach ($view in @([Microsoft.Win32.RegistryView]::Registry64, [Microsoft.Win32.RegistryView]::Registry32)) {
            $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $view)
            try {
                $uninstall = $base.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', $false)
                if ($null -ne $uninstall) {
                    try {
                        Write-Host "[$Phase] Uninstall entries in $view view: $($uninstall.GetSubKeyNames() -join ', ')"
                    } finally { $uninstall.Dispose() }
                }
            } finally { $base.Dispose() }
        }
        throw "[$Phase] NoLag is installed, but no NoLag Apps & Features registration was found."
    }
    $uninstallRegistrations | Format-List | Out-String | Write-Host

    $settingsKey = $registryBase.OpenSubKey('SOFTWARE\NoLag', $false)
    if ($null -eq $settingsKey) { throw "[$Phase] The MSI-created machine settings key is missing." }
    try {
        if ([string]$settingsKey.GetValue('InstallSource') -ne 'WindowsInstaller') {
            throw "[$Phase] The MSI-created settings marker is missing."
        }
    } finally { $settingsKey.Dispose() }

    $dllHash = (Get-FileHash -LiteralPath $dllPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $driverHash = (Get-FileHash -LiteralPath $driverPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($dllHash -ne 'c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2' -or
        $driverHash -ne '8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2') {
        throw "[$Phase] Installed WinDivert runtime file hashes do not match the pinned package."
    }

    Write-Host "[$Phase] MSI files, hashes, LocalSystem service, and Apps & Features registration verified."
    $app = Start-Process -FilePath $appExe -PassThru
    try {
        Start-Sleep -Seconds 8
        $app.Refresh()
        if ($app.HasExited) { throw "[$Phase] Installed desktop exited during startup (exit code $($app.ExitCode))." }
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
    param([string]$Phase)
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    do {
        $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$serviceName'" -ErrorAction SilentlyContinue
        if ($null -eq $service) { break }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)
    if ($null -ne $service) { throw "[$Phase] MSI left NoLagNetworkService registered." }
    if (Test-Path -LiteralPath $appExe) { throw "[$Phase] MSI left nolag-desktop.exe behind." }
    if (Test-Path -LiteralPath $serviceExe) { throw "[$Phase] MSI left nolag-service.exe behind." }
    if (Test-Path -LiteralPath $driverPath) { throw "[$Phase] MSI left WinDivert64.sys behind." }
    $uninstallRegistrations = @(Get-NoLagUninstallRegistrations)
    if ($uninstallRegistrations.Count -gt 0) {
        $uninstallRegistrations | Format-List | Out-String | Write-Host
        throw "[$Phase] MSI left an Apps & Features registration behind."
    }
    if (Test-RegistryKeyExists 'SOFTWARE\NoLag') { throw "[$Phase] MSI left the NoLag machine settings registry key behind." }
    Write-Host "[$Phase] Service, application files, MSI registration, and machine settings were removed."
}

try {
    if (Test-Path -LiteralPath $installRoot) { throw "Unexpected pre-existing install directory on the clean runner: $installRoot" }
    if ($null -ne (Get-Service -Name $serviceName -ErrorAction SilentlyContinue)) { throw 'Unexpected pre-existing NoLag service on the clean runner.' }
    $preexistingRegistrations = @(Get-NoLagUninstallRegistrations)
    if ($preexistingRegistrations.Count -gt 0) {
        $preexistingRegistrations | Format-List | Out-String | Write-Host
        throw 'Unexpected pre-existing NoLag MSI product registration.'
    }
    if (Test-RegistryKeyExists 'SOFTWARE\NoLag') { throw 'Unexpected pre-existing NoLag machine settings key.' }

    Write-Host "Testing NoLag MSI ProductCode $productCode"
    Invoke-Msi -Operation Install -Phase 'fresh-install'
    Wait-NoLagServiceRunning -Phase 'fresh-install'
    Test-NoLagInstalled -Phase 'fresh-install'

    Invoke-Msi -Operation Repair -Phase 'in-place-repair'
    Wait-NoLagServiceRunning -Phase 'in-place-repair'
    Test-NoLagInstalled -Phase 'in-place-repair'

    Invoke-Msi -Operation Uninstall -Phase 'first-uninstall'
    Test-NoLagUninstalled -Phase 'first-uninstall'

    Invoke-Msi -Operation Install -Phase 'clean-reinstall'
    Wait-NoLagServiceRunning -Phase 'clean-reinstall'
    Test-NoLagInstalled -Phase 'clean-reinstall'

    Invoke-Msi -Operation Uninstall -Phase 'second-uninstall'
    Test-NoLagUninstalled -Phase 'second-uninstall'

    Write-Host 'PASS: native Windows Installer install, repair, uninstall, and clean reinstall lifecycle all passed.'
}
catch {
    $failure = $_
    Write-Host ""
    Write-Host "NO LAG MSI LIFECYCLE FAILURE"
    Write-Host "Phase error: $($failure.Exception.GetType().FullName): $($failure.Exception.Message)"
    if (-not [string]::IsNullOrWhiteSpace($failure.ScriptStackTrace)) {
        Write-Host "PowerShell stack: $($failure.ScriptStackTrace)"
    }

    try {
        Write-Host "---- Service Control Manager snapshot ----"
        & (Join-Path $env:SystemRoot 'System32\sc.exe') queryex $serviceName 2>&1 |
            ForEach-Object { Write-Host ([string]$_) }
        $serviceSnapshot = Get-CimInstance -ClassName Win32_Service -Filter "Name='$serviceName'" -ErrorAction SilentlyContinue
        if ($null -ne $serviceSnapshot) {
            $serviceSnapshot |
                Select-Object Name, State, StartMode, StartName, ExitCode, ServiceSpecificExitCode, ProcessId, PathName |
                Format-List | Out-String | Write-Host
        } else {
            Write-Host "Win32_Service has no $serviceName record."
        }
    } catch {
        Write-Host "Could not collect service diagnostics: $($_.Exception.Message)"
    }

    foreach ($log in @(Get-ChildItem -LiteralPath $env:TEMP -Filter 'NoLag-MSI-*.log' -File -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 2)) {
        Write-Host "---- Tail of MSI log: $($log.FullName) ----"
        Get-Content -LiteralPath $log.FullName -Tail 100 -ErrorAction SilentlyContinue |
            ForEach-Object { Write-Host ([string]$_) }
        Write-Host "---- End MSI log ----"
    }

    throw
}
finally {
    $registryBase.Dispose()
}
