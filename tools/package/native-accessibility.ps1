# Read the Windows accessibility tree for this one CI child, never the desktop.
param([int]$DesktopPid)
$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_ACTIONS -ne 'true') { throw 'Hosted CI only.' }
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
$process = Get-Process -Id $DesktopPid
if ($process.ProcessName -ne 'nolag-desktop') { throw 'Unexpected executable.' }
function Wait-ForElement([string]$Label, [scriptblock]$Test) {
    $until = [DateTime]::UtcNow.AddSeconds(16)
    do {
        $result = & $Test
        if ($result) { return $result }
        Start-Sleep -Milliseconds 150
    } while ([DateTime]::UtcNow -lt $until)
    throw "Missing accessibility element: $Label"
}
$root = Wait-ForElement 'Tauri window' {
    $process.Refresh()
    if ($process.HasExited) { throw 'Desktop exited.' }
    if ($process.MainWindowHandle -ne [IntPtr]::Zero) {
        [Windows.Automation.AutomationElement]::FromHandle($process.MainWindowHandle)
    }
}
function Find-Label([string]$Name) {
    $condition = [Windows.Automation.PropertyCondition]::new(
        [Windows.Automation.AutomationElement]::NameProperty, $Name,
        [Windows.Automation.PropertyConditionFlags]::IgnoreCase)
    $root.FindFirst([Windows.Automation.TreeScope]::Descendants, $condition)
}
function Require-Label([string]$Name) {
    Wait-ForElement $Name { Find-Label $Name }
}
function Invoke-Button([string]$Name) {
    $button = Require-Label $Name
    if (!$button.Current.IsKeyboardFocusable) { throw "Not focusable: $Name" }
    $button.SetFocus()
    [void](Wait-ForElement "$Name keyboard focus" { $button.Current.HasKeyboardFocus })
    $button.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke()
}
[void](Require-Label 'QA fixture: service error')
[void](Require-Label 'League of Legends')
[void](Require-Label 'League only')
[void](Require-Label 'No relay sample')
if (Find-Label 'Median RTT') { throw 'Unexpected idle metric.' }
Write-Host 'PASS synthetic IPC error and empty League route'
$window = $root.Current.BoundingRectangle
$connect = Require-Label 'Connect'
if ($connect.Current.IsEnabled -or $connect.Current.BoundingRectangle.IsEmpty -or !$window.Contains($connect.Current.BoundingRectangle)) {
    throw 'League Connect must remain visible and disabled without capture.'
}
foreach ($name in 'League','Live','Test relay','Connect for private test') {
    $control = Require-Label $name
    $rect = $control.Current.BoundingRectangle
    if (!$control.Current.IsKeyboardFocusable -or $rect.IsEmpty -or !$window.Contains($rect)) {
        throw "Unreachable control: $name"
    }
}
Write-Host "PASS window layout and keyboard accessibility at $($window.Width)x$($window.Height)"
Invoke-Button 'Live'
[void](Require-Label 'No live route measurements')
Invoke-Button 'League'
[void](Require-Label 'No relay sample')
Write-Host 'PASS accessible Live navigation and empty graph'
Invoke-Button 'Test relay'
[void](Require-Label '4/5 replies')
[void](Require-Label 'Sample expired or provision changed. Test again.')
if (Find-Label 'Median RTT') { throw 'Stale metrics still displayed.' }
Write-Host 'PASS synthetic sample and stale provision clearing'
Invoke-Button 'Connect for private test'
Invoke-Button 'Cancel test'
[void](Require-Label 'Private test stopped. Network restored.')
Write-Host 'PASS private trial request and cancellation through the desktop pipe'
