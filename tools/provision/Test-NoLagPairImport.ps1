# Driver-free helper tests. Never run the importer body or touch the registry.
$ErrorActionPreference = 'Stop'
$source = Join-Path $PSScriptRoot 'Import-NoLagLocalPair.ps1'
$ast = [Management.Automation.Language.Parser]::ParseFile($source, [ref]$null, [ref]$null)
foreach ($fn in $ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst]}, $false)) {
    . ([scriptblock]::Create($fn.Extent.Text))
}
function Assert-Rejected([scriptblock]$Action, [string]$Pattern) {
    try { & $Action } catch {
        if ($_.Exception.Message -match $Pattern) { return }
        throw
    }
    throw "Missing rejection for $Pattern"
}
$gate = Open-PairImportGate
try { Assert-Rejected { Open-PairImportGate } 'gate is unavailable' }
finally { $gate.Dispose() }
(Open-PairImportGate).Dispose()
$key = [pscustomobject]@{ LocalProbePairJson = 'old'; CoordinatorPublicKey = 'pin'; Fault = '' }
$key | Add-Member ScriptMethod GetValue { param($n) $this.$n }
$key | Add-Member ScriptMethod SetValue {
    param($n,$v,$kind)
    if ($this.Fault -eq 'write') { throw 'write' }
    if ($this.Fault -ne 'mismatch') { $this.$n = $v }
}
$key | Add-Member ScriptMethod Flush { if ($this.Fault -eq 'flush') { throw 'flush' } }
Assert-Rejected { Write-VerifiedPair $key 'new' 'changed' 'pin' } 'changed during'
Assert-Rejected { Write-VerifiedPair $key 'new' 'old' 'changed' } 'changed during'
foreach ($fault in 'write','mismatch','flush') {
    $key.Fault = $fault
    Assert-Rejected { Write-VerifiedPair $key 'new' 'old' 'pin' } 'may have changed'
}
if ($key.LocalProbePairJson -ne 'new') { throw 'Flush failure must not imply rollback.' }
$key.Fault = ''
Write-VerifiedPair $key 'final' 'new' 'pin'
if ($key.LocalProbePairJson -ne 'final') { throw 'Readback failed.' }
$dir = [IO.Directory]::CreateDirectory([IO.Path]::Combine([IO.Path]::GetTempPath(), [guid]::NewGuid().ToString()))
$link = Join-Path $dir.FullName 'link'
$target = Join-Path $dir.FullName 'target'
try {
    [void][IO.Directory]::CreateDirectory($target)
    [void](New-Item -ItemType Junction -Path $link -Target $target)
    $file = Join-Path $link 'unused'
    Assert-Rejected { Assert-LocalFile $file } 'reparse'
    Assert-Rejected { Assert-LocalFile $file -Verifier } 'owner|Untrusted|reparse'
    Assert-Rejected { Assert-LocalFile ($dir.FullName + '\..\unused') } 'component'
} finally {
    if ([IO.Directory]::Exists($link)) { [IO.Directory]::Delete($link) }
    if ([IO.Directory]::Exists($target)) { [IO.Directory]::Delete($target) }
    $dir.Delete()
}
Write-Output 'PASS gate, replacement, write/flush/readback, junction and traversal checks'
