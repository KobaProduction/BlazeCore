#requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Android', 'iOS')]
    [string]$Platform,
    [switch]$Package
)

. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot 'build-storage.ps1')

function Assert-MobileLibrary {
    param([string]$Path)
    if (!(Test-Path -LiteralPath $Path -PathType Leaf) -or (Get-Item -LiteralPath $Path).Length -eq 0) {
        throw "Missing or empty native library: $Path"
    }
}

function Export-MobileArchive {
    param([string]$Target, [string]$Library)
    if (!$Package) { return }
    $python = if ($IsWindows) { 'python' } else { 'python3' }
    $archive = & $python scripts/package-release.py $Target $Library artifacts
    if ($LASTEXITCODE -ne 0) { throw "Could not package $Target." }
    & $python scripts/check-release-notices.py $archive
    if ($LASTEXITCODE -ne 0) { throw "Invalid release archive for $Target." }
}

function Get-AndroidNdk {
    if ($env:ANDROID_NDK_HOME) { return $env:ANDROID_NDK_HOME }
    if ($env:ANDROID_NDK_LATEST_HOME) { return $env:ANDROID_NDK_LATEST_HOME }
    $sdk = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } else { $env:ANDROID_SDK_ROOT }
    if (!$sdk) { throw 'Set ANDROID_NDK_HOME or install an NDK under ANDROID_HOME.' }
    $ndk = Get-ChildItem -LiteralPath (Join-Path $sdk 'ndk') -Directory -ErrorAction SilentlyContinue |
        Sort-Object { [version]$_.Name } -Descending | Select-Object -First 1
    if (!$ndk) { throw "No Android NDK was found under $sdk." }
    return $ndk.FullName
}

Push-Location $script:RepositoryRoot
try {
    if ($Platform -eq 'iOS') {
        if (!$IsMacOS) { throw 'The iOS build requires a macOS host with Xcode.' }
        $simulator = if ((Get-HostTarget) -eq 'aarch64-apple-darwin') { 'aarch64-apple-ios-sim' } else { 'x86_64-apple-ios' }
        foreach ($target in @('aarch64-apple-ios', $simulator)) {
            & (Join-Path $PSScriptRoot 'build.ps1') -Target $target -Release
            $library = Join-Path (Get-ArtifactDirectory) "$target/release/libblazecore.a"
            Assert-MobileLibrary $library
            if ($target -eq 'aarch64-apple-ios') { Export-MobileArchive $target $library }
        }
        return
    }

    $targetRoot = Get-BlazeCoreCargoTargetRoot
    $env:ANDROID_NDK_HOME = Get-AndroidNdk
    $executable = if ($IsWindows) { 'llvm-readelf.exe' } else { 'llvm-readelf' }
    $readelf = Get-ChildItem -LiteralPath (Join-Path $env:ANDROID_NDK_HOME 'toolchains/llvm/prebuilt') -Directory |
        ForEach-Object { Join-Path $_.FullName "bin/$executable" } |
        Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } |
        Select-Object -First 1
    if (!$readelf) { throw 'The selected Android NDK does not provide llvm-readelf.' }

    Invoke-CargoChecked @('ndk', '-t', 'arm64-v8a', '-t', 'armeabi-v7a', '-P', '21', '--', 'build', '--release', '--lib', '--locked')
    foreach ($target in @('aarch64-linux-android', 'armv7-linux-androideabi')) {
        $library = Join-Path $targetRoot "$target/release/libblazecore.so"
        Assert-MobileLibrary $library
        $symbols = & $readelf -W --dyn-syms $library
        if ($LASTEXITCODE -ne 0) { throw "Could not read JNI exports from $library." }
        foreach ($entry in @('startWithFd', 'isRunning', 'stop', 'getCapabilities', 'selectOutbound')) {
            $symbol = "Java_com_blazecore_BlazeCoreNative_$entry"
            if (-not ($symbols -match "\s(?!UND\s)\S+\s+$symbol$")) {
                throw "Missing JNI entry point $symbol in $library."
            }
        }
        Export-MobileArchive $target $library
        Write-Output "Verified Android JNI exports for $target."
    }
} finally { Pop-Location }
