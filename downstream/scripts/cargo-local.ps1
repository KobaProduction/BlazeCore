#requires -Version 7.0

. (Join-Path $PSScriptRoot 'common.ps1')
Push-Location $script:RepositoryRoot
try {
    if ($args.Count -eq 1 -and $args[0] -eq '-PrintTargetDir') {
        Get-BlazeCoreCargoCache
        return
    }
    if ($args.Count -eq 0) {
        throw 'Usage: cargo-local.ps1 -PrintTargetDir | <cargo command> [args]'
    }
    if ($args -match '^--target-dir(?:=|$)') {
        throw 'Set CARGO_TARGET_DIR instead of --target-dir so the cache guard checks the correct drive.'
    }
    # For ordinary native commands use an explicit target, like build/verify
    # scripts. Pass --target to opt into a different platform or ABI.
    $command = $args[0]
    $separator = [Array]::IndexOf($args, '--')
    $buildArgs = if ($separator -lt 0) { $args } else { $args | Select-Object -First $separator }
    $cargoArguments = if ($command -in @('build', 'build-local', 'check', 'clippy', 'run', 'rustc', 'test', 'test-local') -and
        !($buildArgs -match '^--target(?:=|$)') -and !$env:CARGO_BUILD_TARGET) {
        @($command, '--target', (Get-HostTarget)) + @($args | Select-Object -Skip 1)
    } else {
        $args
    }
    Invoke-CargoChecked $cargoArguments
} finally { Pop-Location }
