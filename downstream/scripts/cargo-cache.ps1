#requires -Version 7.0

function Assert-AbsoluteCargoPath {
    param([string]$Path, [string]$Name)
    if (![IO.Path]::IsPathFullyQualified($Path)) { throw "$Name must be an absolute path." }
    [IO.Path]::GetFullPath($Path)
}

function Get-BlazeCoreCargoCache {
    param([ValidateSet('workspace', 'pre-push')][string]$Flavor = 'workspace')
    if (!$IsWindows) {
        $path = & bash (Join-Path $PSScriptRoot 'cargo-cache.sh') --print $Flavor
        if ($LASTEXITCODE -ne 0) { throw 'Could not resolve the native BlazeCore Cargo cache.' }
        return $path
    }
    if ($env:CARGO_TARGET_DIR) { return Assert-AbsoluteCargoPath $env:CARGO_TARGET_DIR 'CARGO_TARGET_DIR' }
    if ($env:BLAZECORE_TARGET_DIR) { return Assert-AbsoluteCargoPath $env:BLAZECORE_TARGET_DIR 'BLAZECORE_TARGET_DIR' }
    if ($env:GITHUB_ACTIONS -eq 'true') { return (Join-Path $script:RepositoryRoot 'target') }

    $root = if ($env:KOBA_RUST_TARGET_ROOT) {
        Assert-AbsoluteCargoPath $env:KOBA_RUST_TARGET_ROOT 'KOBA_RUST_TARGET_ROOT'
    } else {
        Join-Path ([Environment]::GetFolderPath('LocalApplicationData', 'DoNotVerify')) 'KobaProduction/rust-target/v1'
    }
    $path = Join-Path $root "blazecore/$script:Toolchain"
    if ($Flavor -eq 'pre-push') { return (Join-Path $path $Flavor) }
    return $path
}

function Assert-BlazeCoreCargoSpace {
    param([string]$Path)
    if (!$IsWindows) {
        & bash (Join-Path $PSScriptRoot 'cargo-cache.sh') --guard $Path
        if ($LASTEXITCODE -ne 0) { throw 'The native BlazeCore Cargo cache cannot be used safely.' }
        return
    }

    $pathRoot = [IO.Path]::GetPathRoot($Path)
    if ($pathRoot -notmatch '^[A-Za-z]:\\$') { throw "Cargo cache must use a local drive: $Path" }
    for ($cursor = $Path; $cursor; $cursor = [IO.Path]::GetDirectoryName($cursor)) {
        if ((Test-Path -LiteralPath $cursor) -and
            ((Get-Item -LiteralPath $cursor -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Cargo cache must not traverse a redirected directory: $cursor"
        }
    }
    $drive = [IO.DriveInfo]::new($pathRoot)
    if ($drive.DriveType -ne [IO.DriveType]::Fixed) { throw "Cargo cache must use a local fixed drive: $Path" }
    if ($drive.AvailableFreeSpace -lt 8GB) {
        throw "BlazeCore needs at least 8 GiB of free space on the Cargo cache drive: $Path"
    }
}

function Invoke-BlazeCoreCargo {
    param([Parameter(Mandatory)][string[]]$CargoArguments)
    $cache = Get-BlazeCoreCargoCache
    if ($CargoArguments[0] -in @('build', 'build-local', 'check', 'clippy', 'ndk', 'nextest', 'run', 'rustc', 'test', 'test-local')) {
        Assert-BlazeCoreCargoSpace $cache
    }
    $previous = $env:CARGO_TARGET_DIR
    try {
        $env:CARGO_TARGET_DIR = $cache
        & cargo "+$script:Toolchain" @CargoArguments
    } finally { $env:CARGO_TARGET_DIR = $previous }
}
