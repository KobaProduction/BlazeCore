#requires -Version 7.0
[CmdletBinding()]
param()
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot 'complexity-support.ps1')
. (Join-Path $PSScriptRoot 'git-checks.ps1')

function Assert-Throws {
    param([scriptblock]$Action, [string]$Case)
    $failed = $false
    try { & $Action } catch { $failed = $true }
    if (-not $failed) { throw "Expected rejection: $Case" }
    Write-Output "PASS: $Case rejected."
}

function Write-FixtureLog {
    param([string]$Path, [object[]]$Entries)
    $Entries | ForEach-Object { $_ | ConvertTo-Json -Depth 20 -Compress } | Set-Content -LiteralPath $Path -Encoding utf8NoBOM
}

function Invoke-FixtureClippy {
    param([string]$FixtureRoot, [string]$LogPath)
    Push-Location $FixtureRoot
    try {
        & cargo "+$script:Toolchain" clippy --offline --message-format=json -- -A warnings --force-warn=clippy::cognitive_complexity --force-warn=clippy::type_complexity --force-warn=clippy::too_many_arguments 2>&1 |
            ForEach-Object { $_.ToString() } | Set-Content -LiteralPath $LogPath -Encoding utf8NoBOM
        if ($LASTEXITCODE -ne 0) { throw 'The isolated Clippy fixture did not compile.' }
    } finally { Pop-Location }
}

function Assert-UnusedVariableFailure {
    param([string]$FixtureRoot, [string]$LogPath)
    $source = 'pub fn measured(value: u8) -> u8 { let unused_value = value; value }'
    Set-Content -LiteralPath (Join-Path $FixtureRoot 'src/lib.rs') -Value $source -Encoding utf8NoBOM
    $flags = @(Get-WorkspaceWarningFlags)
    Push-Location $FixtureRoot
    try {
        & cargo "+$script:Toolchain" clippy --offline --message-format=json -- @flags 2>&1 |
            ForEach-Object { $_.ToString() } | Set-Content -LiteralPath $LogPath -Encoding utf8NoBOM
        if ($LASTEXITCODE -eq 0) { throw 'An unused source variable must fail compilation.' }
    } finally { Pop-Location }
    $issues = @(Read-ComplexityDiagnostics -LogPath $LogPath -Root $FixtureRoot -AllowFailedObservation)
    if ($issues.Count -ne 1 -or $issues[0].code -ne 'unused_variables' -or $issues[0].path -ne 'src/lib.rs') {
        throw 'Expected an unused_variables error in the isolated fixture.'
    }
    Write-Output 'PASS: workspace warning flags reject an unused source variable.'
}

$consoleInput = [Console]::In
Push-Location $script:RepositoryRoot
try {
    $tip, $base = & git rev-list --first-parent --max-count=2 HEAD
    if ($LASTEXITCODE -ne 0 -or !$base) { throw 'The pre-push fixture requires an existing Git commit range.' }
    $expected = @(& git rev-list "$base..$tip" | Sort-Object -Unique)
    if ($LASTEXITCODE -ne 0) { throw 'Cannot enumerate the expected pre-push commit range.' }
    [Console]::SetIn([IO.StringReader]::new("refs/heads/fixture $tip refs/heads/fixture $base"))
    $pending = @(Get-PendingCommits -RemoteName origin)
    if (($pending -join ' ') -cne ($expected -join ' ')) { throw 'The existing-ref push must enumerate the complete commit range.' }
    Write-Output 'PASS: existing-ref pre-push input preserved the full revision argument.'
    $buffered = @(Get-PendingCommits -RemoteName origin -PushUpdates @("refs/heads/fixture $tip refs/heads/fixture $base"))
    if (($buffered -join ' ') -cne ($expected -join ' ')) { throw 'Buffered pre-push updates lost commits.' }
    Write-Output 'PASS: buffered pre-push input preserved the full revision argument.'
} finally {
    [Console]::SetIn($consoleInput)
    Pop-Location
}

$fixture = Join-Path (Get-ArtifactDirectory) ('bootstrap-fixture-' + [guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path (Join-Path $fixture 'src') -Force)
$oldConfig = $env:CLIPPY_CONF_DIR
$oldTarget = $env:CARGO_TARGET_DIR
try {
    $env:CLIPPY_CONF_DIR = Join-Path $script:RepositoryRoot 'downstream/quality'
    $env:CARGO_TARGET_DIR = Join-Path $fixture 'target'
    $manifest = "[package]`nname = 'complexity-fixture'`nversion = '0.0.0'`nedition = '2024'`n[workspace]`n"
    Set-Content -LiteralPath (Join-Path $fixture 'Cargo.toml') -Value $manifest -Encoding utf8NoBOM
    $sourcePath = Join-Path $fixture 'src/lib.rs'
    $branches = (0..13 | ForEach-Object { "if n > $_ { v += 1; }" }) -join ' '
    $source = '#![allow(dead_code)]' + "`n" + '#[allow(clippy::cognitive_complexity)]' + "`n" + "fn measured(n: i32) -> i32 { let mut v=0; $branches EXTRA v }"
    Set-Content -LiteralPath $sourcePath -Value $source.Replace('EXTRA', '') -Encoding utf8NoBOM
    $log = Join-Path $fixture 'clippy.jsonl'
    Invoke-FixtureClippy -FixtureRoot $fixture -LogPath $log
    $diagnostics = @(Read-ComplexityDiagnostics -LogPath $log -Root $fixture)
    if ($diagnostics.Count -ne 0) { throw 'Cognitive complexity 15 must pass.' }
    Write-Output 'PASS: actual Rust cognitive complexity 15 accepted.'
    Set-Content -LiteralPath $sourcePath -Value $source.Replace('EXTRA', 'if n>99 { v+=1; }') -Encoding utf8NoBOM
    Invoke-FixtureClippy -FixtureRoot $fixture -LogPath $log
    $diagnostics = @(Read-ComplexityDiagnostics -LogPath $log -Root $fixture)
    if ($diagnostics.Count -ne 1 -or $diagnostics[0].message -notmatch '\(16/15\)') { throw 'The fixture must emit exactly cognitive complexity 16/15.' }
    $emptyBaseline = [pscustomobject]@{ schemaVersion = 2; threshold = 15; toolchain = '1.99.1'; fingerprint = 'sha256-utf8-lf'; files = @() }
    Assert-Throws { Assert-ComplexityBaseline -Diagnostics $diagnostics -Baseline $emptyBaseline -Root $fixture } 'new complexity-16 source despite allow attribute'
    $entry = [pscustomobject]@{ path = 'src/lib.rs'; sha256 = (Get-SourceFingerprint -Root $fixture -RelativePath 'src/lib.rs') }
    $knownBaseline = [pscustomobject]@{ schemaVersion = 2; threshold = 15; toolchain = '1.99.1'; fingerprint = 'sha256-utf8-lf'; files = @($entry) }
    Assert-ComplexityBaseline -Diagnostics $diagnostics -Baseline $knownBaseline -Root $fixture
    Write-Output 'PASS: an unchanged accepted source fingerprint matched.'
    $report = Join-Path $fixture 'owned.json'
    $caseChange = [pscustomobject]@{code='clippy::too_many_lines';path='src/Lib.rs';line=3;message='case change'}
    $mixed = @($diagnostics[0], $caseChange, $caseChange)
    Assert-Throws { Assert-ComplexityBaseline -Diagnostics $mixed -Baseline $knownBaseline -Root $fixture -Report $report } 'case-sensitive exemption'
    $owned = @(Get-Content -Raw -LiteralPath $report | ConvertFrom-Json)
    if ($owned.Count -ne 2 -or $owned[0].path -cne 'src/Lib.rs') { throw 'Report must contain all owned violations only.' }
    Assert-ComplexityBaseline -Diagnostics $diagnostics -Baseline $knownBaseline -Root $fixture -Report $report
    if ((Get-Content -Raw -LiteralPath $report).Trim() -ne '[]') { throw 'Stale owned diagnostics survived a clean run.' }
    Add-Content -LiteralPath $sourcePath -Value '// source changed'
    Assert-Throws { Assert-ComplexityBaseline -Diagnostics $diagnostics -Baseline $knownBaseline -Root $fixture } 'edited source reusing complexity exemption'
    $tuple = 'u8, u8, u8, u8, u8, u8, u8'
    $source = "#![allow(dead_code, clippy::type_complexity)]`nstruct AtLimit(($tuple));`nstruct OverLimit(($tuple, u8));"
    Set-Content -LiteralPath $sourcePath -Value $source -Encoding utf8NoBOM
    Invoke-FixtureClippy -FixtureRoot $fixture -LogPath $log
    $types = @(Read-ComplexityDiagnostics -LogPath $log -Root $fixture)
    if ($types.Count -ne 1 -or $types[0].code -ne 'clippy::type_complexity' -or $types[0].line -ne 3) {
        throw 'Clippy must accept the 150-point tuple and reject the 170-point tuple.'
    }
    Assert-Throws { Assert-ComplexityBaseline -Diagnostics $types -Baseline $emptyBaseline -Root $fixture } 'type complexity over 150 despite allow attribute'
    $source = @'
fn accepted(a:u8,b:u8,c:u8,d:u8,e:u8,f:u8) {}
fn rejected(a:u8,b:u8,c:u8,d:u8,e:u8,f:u8,g:u8) {}
struct Example;
impl Example {
    fn accepted(&self,a:u8,b:u8,c:u8,d:u8,e:u8) {}
    fn rejected(&self,a:u8,b:u8,c:u8,d:u8,e:u8,f:u8) {}
}
'@
    Set-Content -LiteralPath $sourcePath -Value $source -Encoding utf8NoBOM
    Invoke-FixtureClippy -FixtureRoot $fixture -LogPath $log
    $parameters = @(Read-ComplexityDiagnostics -LogPath $log -Root $fixture)
    if ($parameters.Count -ne 2 -or ($parameters.line -join ',') -ne '2,6' -or
        @($parameters | Where-Object code -ne 'clippy::too_many_arguments').Count -ne 0) {
        throw 'Clippy must accept six arguments and reject seven, counting self.'
    }
    Assert-Throws { Assert-ComplexityBaseline -Diagnostics $parameters -Baseline $emptyBaseline -Root $fixture } 'seven arguments including self'
    Assert-UnusedVariableFailure -FixtureRoot $fixture -LogPath $log
    Set-Content -LiteralPath $log -Value '{broken' -Encoding utf8NoBOM
    Assert-Throws { Read-ComplexityDiagnostics -LogPath $log } 'malformed diagnostic JSON'
    Set-Content -LiteralPath $log -Value '{"reason":"compiler-artifact"}' -Encoding utf8NoBOM
    Assert-Throws { Read-ComplexityDiagnostics -LogPath $log } 'missing build-finished'
    Write-FixtureLog -Path $log -Entries @(@{reason='build-finished';success=$false})
    Assert-Throws { Read-ComplexityDiagnostics -LogPath $log } 'failed Clippy compilation'
    Write-FixtureLog -Path $log -Entries @(
        @{reason='build-finished';success=$false},
        @{reason='build-finished';success=$true}
    )
    Assert-Throws { Read-ComplexityDiagnostics -LogPath $log } 'a second build-finished masking a failure'
    Write-FixtureLog -Path $log -Entries @(@{reason='build-finished';success='false'})
    Assert-Throws { Read-ComplexityDiagnostics -LogPath $log } 'non-boolean build-finished result'
    $warning = [pscustomobject]@{code='dead_code';path='src/lib.rs';line=1;message='known upstream warning'}
    $warningEntry = [pscustomobject]@{code=$warning.code;path=$warning.path;line=$warning.line;message=$warning.message;sha256=(Get-SourceFingerprint -Root $fixture -RelativePath $warning.path)}
    $warningBaseline = [pscustomobject]@{schemaVersion=1;toolchain='1.99.1';exceptions=@($warningEntry)}
    Assert-UpstreamWarnings -Diagnostics @($warning) -Baseline $warningBaseline -Root $fixture
    Write-Output 'PASS: an exact unchanged upstream warning matched.'
    $newWarning = [pscustomobject]@{code='dead_code';path='src/lib.rs';line=1;message='new warning'}
    Assert-Throws { Assert-UpstreamWarnings -Diagnostics @($newWarning) -Baseline $warningBaseline -Root $fixture } 'new warning in a force-warn category'
    Add-Content -LiteralPath $sourcePath -Value '// changed again'
    Assert-Throws { Assert-UpstreamWarnings -Diagnostics @($warning) -Baseline $warningBaseline -Root $fixture } 'edited source reusing ordinary-warning exemption'
    $spans = @(@{is_primary=$true;file_name='src\lib.rs';line_start=1}, @{is_primary=$true;file_name='src\lib.rs';line_start=2})
    Write-FixtureLog -Path $log -Entries @(@{reason='compiler-message';message=@{level='warning';code=@{code='dead_code'};spans=$spans;message='multi-location'}}, @{reason='build-finished';success=$true})
    $records = @(Get-Content -LiteralPath $log)
    $records[0] = '  ' + $records[0]
    Set-Content -LiteralPath $log -Value $records -Encoding utf8NoBOM
    $expanded = @(Read-ComplexityDiagnostics -LogPath $log -Root $fixture)
    if ($expanded.Count -ne 2 -or $expanded[0].path -ne 'src/lib.rs') { throw 'Windows paths/multiple primary spans must be preserved.' }
    Write-Output 'PASS: Windows paths and multiple primary spans normalized.'
    Write-Output "Bootstrap fixtures passed. Evidence directory: $fixture"
} finally {
    $env:CLIPPY_CONF_DIR = $oldConfig
    $env:CARGO_TARGET_DIR = $oldTarget
}
