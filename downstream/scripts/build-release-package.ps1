#requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('x86_64-pc-windows-msvc', 'x86_64-unknown-linux-gnu')]
    [string]$Target,
    [string]$OutputDirectory = 'artifacts'
)

. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot 'build-storage.ps1')

$originalTarget = $env:TARGET
$originalVersion = $env:BLAZECORE_DISTRIBUTION_VERSION
$originalTag = $env:BLAZECORE_RELEASE_TAG
Push-Location $script:RepositoryRoot
try {
    $env:TARGET = $Target
    if (!$env:BLAZECORE_DISTRIBUTION_VERSION) {
        $series = (Get-Content -LiteralPath 'RELEASE-VERSION' -Raw).Trim()
        if ($series -notmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$') { throw 'Invalid release series.' }
        $pattern = [regex]::Escape($series)
        $start = & git log --first-parent --diff-merges=first-parent --no-patch -1 --format=%H --pickaxe-regex "-S^$pattern$" HEAD -- RELEASE-VERSION
        if ($LASTEXITCODE -ne 0 -or $start -notmatch '^[0-9a-f]{40}$') { throw 'Could not find release series start.' }
        $count = & git rev-list --first-parent --count "$start..HEAD"
        if ($LASTEXITCODE -ne 0 -or $count -notmatch '^[0-9]+$') { throw 'Could not count release commits.' }
        $env:BLAZECORE_DISTRIBUTION_VERSION = "$series.$([int]$count + 1)"
        $env:BLAZECORE_RELEASE_TAG = "nightly-$env:BLAZECORE_DISTRIBUTION_VERSION"
    }

    $python = if ($IsWindows) { 'python' } else { 'python3' }
    & $python scripts/test-smoke-release.py
    if ($LASTEXITCODE -ne 0) { throw 'Release smoke harness checks failed.' }
    Invoke-CargoChecked @('build', '--release', '--locked', '--target', $Target, '--bin', 'blazecore')
    & git diff --exit-code -- Cargo.lock
    if ($LASTEXITCODE -ne 0) { throw 'The release build changed Cargo.lock.' }

    $name = if ($IsWindows) { 'blazecore.exe' } else { 'blazecore' }
    $binary = Join-Path (Get-BlazeCoreCargoTargetRoot) "$Target/release/$name"
    $archive = Join-Path $OutputDirectory "blazecore-$Target.tar.gz"
    $smoke = Join-Path $OutputDirectory 'smoke'
    [void](New-Item -ItemType Directory -Path $smoke -Force)
    & $python scripts/package-release.py $binary $archive
    if ($LASTEXITCODE -ne 0) { throw "Could not package $Target." }
    & $python scripts/check-release-notices.py $archive
    if ($LASTEXITCODE -ne 0) { throw "The packaged $Target notices did not pass verification." }
    & tar -xzf $archive -C $smoke
    if ($LASTEXITCODE -ne 0) { throw "Could not unpack $archive." }
    & $python scripts/smoke-release.py (Join-Path $smoke $name)
    if ($LASTEXITCODE -ne 0) { throw "The packaged $Target CLI did not pass its smoke test." }
} finally {
    $env:TARGET = $originalTarget
    $env:BLAZECORE_DISTRIBUTION_VERSION = $originalVersion
    $env:BLAZECORE_RELEASE_TAG = $originalTag
    Pop-Location
}
