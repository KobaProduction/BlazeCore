#requires -Version 7.0
[CmdletBinding()]
param()
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot 'complexity-support.ps1')
Push-Location $script:RepositoryRoot
$oldConfig = $env:CLIPPY_CONF_DIR
try {
    $env:CLIPPY_CONF_DIR = Join-Path $script:RepositoryRoot 'downstream/quality'
    $metrics = @('clippy::cognitive_complexity', 'clippy::type_complexity', 'clippy::too_many_lines',
        'clippy::too_many_arguments', 'clippy::fn_params_excessive_bools')
    $forceMetrics = @($metrics | ForEach-Object { "--force-warn=$_" })
    Invoke-CargoChecked (@('clippy', '--locked', '--manifest-path', 'downstream/quality/metrics/Cargo.toml',
        '--all-targets', '--', '-D', 'warnings') + @($metrics | ForEach-Object { "-D$_" }))
    $target = Get-HostTarget
    $sourceFailure = $null
    try { & (Join-Path $PSScriptRoot 'source-metrics.ps1') }
    catch {
        $sourceFailure = $_
        Write-Warning $_.Exception.Message
    }
    $logPath = Join-Path (Get-ArtifactDirectory) "clippy-$target.jsonl"
    $baselinePath = Join-Path $script:RepositoryRoot 'downstream/quality/complexity-baseline.json'
    $arguments = @('clippy', '--workspace', '--all-targets', '--all-features', '--locked', '--target', $target,
        '--message-format=json', '--') + @(Get-WorkspaceWarningFlags) + $forceMetrics
    Invoke-BlazeCoreCargo $arguments 2>&1 |
        ForEach-Object { $_.ToString() } | Set-Content -LiteralPath $logPath -Encoding utf8NoBOM
    if ($LASTEXITCODE -ne 0) { throw "Clippy failed. See $logPath" }
    $diagnostics = @(Read-ComplexityDiagnostics -LogPath $logPath)
    if (-not (Test-Path -LiteralPath $baselinePath)) { throw 'An independently reviewed upstream complexity baseline is required.' }
    $baseline = Get-Content -LiteralPath $baselinePath -Raw | ConvertFrom-Json
    $complexity = @($diagnostics | Where-Object code -in $metrics)
    $warnings = @($diagnostics | Where-Object code -notin $metrics)
    ConvertTo-Json -InputObject $diagnostics -Depth 10 | Set-Content -LiteralPath (Join-Path (Get-ArtifactDirectory) "complexity-$target.json") -Encoding utf8NoBOM
    $ownedReport = Join-Path (Get-ArtifactDirectory) "complexity-owned-$target.json"
    Assert-ComplexityBaseline -Diagnostics $complexity -Baseline $baseline -Root $script:RepositoryRoot -Report $ownedReport
    $warningBaseline = Get-Content -LiteralPath (Join-Path $script:RepositoryRoot 'downstream/quality/upstream-warnings.json') -Raw | ConvertFrom-Json
    Assert-UpstreamWarnings -Diagnostics $warnings -Baseline $warningBaseline -Root $script:RepositoryRoot
    if ($sourceFailure) { throw $sourceFailure }
    Write-Output "Clippy passed; $($complexity.Count) unchanged upstream complexity locations and $($warnings.Count) exact upstream warning locations matched."
} finally {
    $env:CLIPPY_CONF_DIR = $oldConfig
    Pop-Location
}
