#requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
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
        $major = (Get-Content -LiteralPath 'RELEASE-VERSION' -Raw).Trim()
        if ($major -notmatch '^(0|[1-9][0-9]*)$') { throw 'Invalid release major version.' }
        $env:BLAZECORE_DISTRIBUTION_VERSION = "$major.1"
        $env:BLAZECORE_RELEASE_TAG = "v$env:BLAZECORE_DISTRIBUTION_VERSION"
    }

    $python = if ($IsWindows) { 'python' } else { 'python3' }
    & $python scripts/test-smoke-release.py
    if ($LASTEXITCODE -ne 0) { throw 'Release smoke harness checks failed.' }
    Invoke-CargoChecked @('build', '--release', '--locked', '--target', $Target, '--bin', 'blazecore')
    & git diff --exit-code -- Cargo.lock
    if ($LASTEXITCODE -ne 0) { throw 'The release build changed Cargo.lock.' }

    $name = if ($IsWindows) { 'blazecore.exe' } else { 'blazecore' }
    $binary = Join-Path (Get-BlazeCoreCargoTargetRoot) "$Target/release/$name"
    $smoke = Join-Path $OutputDirectory 'smoke'
    [void](New-Item -ItemType Directory -Path $smoke -Force)
    $archive = & $python scripts/package-release.py $Target $binary $OutputDirectory
    if ($LASTEXITCODE -ne 0) { throw "Could not package $Target." }
    & $python scripts/check-release-notices.py $archive
    if ($LASTEXITCODE -ne 0) { throw "The packaged $Target notices did not pass verification." }
    if ($IsWindows) {
        Expand-Archive -LiteralPath $archive -DestinationPath $smoke -Force
    } else {
        & tar -xzf $archive -C $smoke
        if ($LASTEXITCODE -ne 0) { throw "Could not unpack $archive." }
    }
    & (Join-Path $smoke $name) --licenses > $null
    if ($LASTEXITCODE -ne 0) { throw 'Could not display license notices.' }
    & $python scripts/smoke-release.py (Join-Path $smoke $name)
    if ($LASTEXITCODE -ne 0) { throw "The packaged $Target CLI did not pass its smoke test." }
} finally {
    $env:TARGET = $originalTarget
    $env:BLAZECORE_DISTRIBUTION_VERSION = $originalVersion
    $env:BLAZECORE_RELEASE_TAG = $originalTag
    Pop-Location
}
