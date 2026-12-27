#requires -Version 7.0
[CmdletBinding()]
param()
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot 'complexity-support.ps1')

function Get-OwnedSources {
    param([object]$Baseline)
    $hashes = Get-UpstreamFingerprints -Baseline $Baseline
    $sources = & git -c core.quotepath=false ls-files --cached --others --exclude-standard -- '*.rs' ':(exclude)vendor/**'
    if ($LASTEXITCODE -ne 0) { throw 'Cannot enumerate Rust sources.' }
    foreach ($path in $sources) {
        if (!(Test-Path -LiteralPath $path -PathType Leaf)) { continue }
        if (Test-UnchangedUpstream -Root $script:RepositoryRoot -Path $path -Hashes $hashes) { continue }
        $path
    }
}

Push-Location $script:RepositoryRoot
$list = [IO.Path]::GetTempFileName()
try {
    $baseline = Get-Content -Raw -LiteralPath 'downstream/quality/complexity-baseline.json' | ConvertFrom-Json
    $paths = @(Get-OwnedSources -Baseline $baseline)
    if ($paths.Count -eq 0) { throw 'No owned Rust sources found.' }
    Set-Content -LiteralPath $list -Value $paths -Encoding utf8NoBOM
    $report = Join-Path (Get-ArtifactDirectory) "source-metrics-$(Get-HostTarget).tsv"
    $manifest = 'downstream/quality/metrics/Cargo.toml'
    [IO.File]::WriteAllText($report, '')
    Invoke-BlazeCoreCargo @('run', '--locked', '--manifest-path', $manifest, '--', $list) |
        Set-Content -LiteralPath $report -Encoding utf8NoBOM
    if ($LASTEXITCODE -ne 0) {
        Get-Content -LiteralPath $report -TotalCount 10 | ForEach-Object { Write-Warning $_ }
        throw "Rust source metrics failed for $($paths.Count) checked files. See $report"
    }
    Write-Output "Rust source metrics passed for $($paths.Count) files."
} finally {
    Remove-Item -LiteralPath $list -Force
    Pop-Location
}
