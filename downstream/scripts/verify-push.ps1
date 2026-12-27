#requires -Version 7.0
[CmdletBinding()]
param([string]$RemoteName)

. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot 'build-storage.ps1')
. (Join-Path $PSScriptRoot 'git-checks.ps1')

function Invoke-PushGit {
    param([string[]]$Arguments)
    & git @Arguments
    if ($LASTEXITCODE -ne 0) { throw "Git verification command failed: $($Arguments -join ' ')" }
}

function Get-WslRunner {
    if (!$IsWindows) { return }
    $wsl = Get-Command wsl.exe -ErrorAction SilentlyContinue
    if ($wsl) {
        $arch = & $wsl.Source --exec uname -m 2>$null
        if ($LASTEXITCODE -eq 0 -and $arch -eq 'x86_64') { return $wsl.Source }
    }
    Write-Host 'WSL x64 is unavailable. GitHub Actions runs Linux verification.'
}

function Start-WslVerification {
    param([string]$Wsl, [string]$Snapshot, [string]$Revision)
    $source = & $Wsl --exec wslpath -a -u $Snapshot
    if ($LASTEXITCODE -ne 0) { throw 'WSL could not resolve the pre-push checkout.' }
    $start = [Diagnostics.ProcessStartInfo]::new($Wsl)
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    foreach ($arg in @('--exec', 'bash', '-l', "$source/downstream/scripts/verify-linux-local.sh", $source, $Revision, 'HEAD')) {
        $start.ArgumentList.Add($arg)
    }
    return [Diagnostics.Process]::Start($start)
}

function Test-AndroidSdk {
    if ($env:ANDROID_NDK_HOME -or $env:ANDROID_NDK_LATEST_HOME) { return $true }
    $sdk = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } else { $env:ANDROID_SDK_ROOT }
    return $sdk -and (Test-Path -LiteralPath (Join-Path $sdk 'ndk') -PathType Container)
}

function Get-ContainerRunner {
    $docker = Get-Command docker -ErrorAction SilentlyContinue
    if ($docker) {
        $engine = & $docker.Source info --format '{{.OSType}}/{{.Architecture}}' 2>$null
        if ($LASTEXITCODE -eq 0 -and $engine -in @('linux/x86_64', 'linux/amd64')) {
            return $docker.Source
        }
    }
    Write-Host 'Docker Linux x64 is unavailable. GitHub Actions runs the container smoke test.'
}

function Invoke-ContainerVerification {
    param([string]$DockerPath, [string]$Revision)
    $image = "blazecore-pre-push:$Revision"
    & $DockerPath buildx build --platform linux/amd64 --load --tag $image `
        --build-arg "BLAZECORE_BUILD_REVISION=$Revision" .
    if ($LASTEXITCODE -ne 0) { throw 'The local Linux container build failed.' }
    $previousTarget = $env:TARGET
    $previousRevision = $env:BLAZECORE_BUILD_REVISION
    try {
        $env:TARGET = 'x86_64-unknown-linux-gnu'
        $env:BLAZECORE_BUILD_REVISION = $Revision
        $python = if ($IsWindows) { 'python' } else { 'python3' }
        & $python scripts/smoke-docker.py $image
        if ($LASTEXITCODE -ne 0) { throw 'The container smoke test failed.' }
    } finally {
        $env:TARGET = $previousTarget
        $env:BLAZECORE_BUILD_REVISION = $previousRevision
    }
}

function Invoke-NativeVerification {
    param([string]$Snapshot, [string]$Revision, [string]$HostTarget)
    Push-Location $Snapshot
    try {
        $checks = [ordered]@{
            'Host verification' = { & ./downstream/scripts/verify.ps1 -VerifyDocuments }
            'Native debug artifacts' = { & ./downstream/scripts/build.ps1 -Target $HostTarget }
        }
        if ($HostTarget -eq 'x86_64-unknown-linux-gnu') {
            $checks['Linux protocol checks'] = {
                & bash ./downstream/scripts/verify-linux-local.sh
                if ($LASTEXITCODE -ne 0) { throw 'Linux protocol checks failed.' }
            }
        }
        if ($HostTarget -match '^(x86_64|aarch64)-(pc-windows-msvc|unknown-linux-gnu)$') {
            $checks['Release package'] = { & ./downstream/scripts/build-release-package.ps1 -Target $HostTarget }
        }
        if (Test-AndroidSdk) {
            $checks['Android JNI'] = { & ./downstream/scripts/build-mobile.ps1 -Platform Android -Package }
        } else {
            Write-Host 'An Android NDK was not found. GitHub Actions runs the Android build.'
        }
        $dockerPath = Get-ContainerRunner
        if ($dockerPath) {
            $checks['Container smoke test'] = { Invoke-ContainerVerification -DockerPath $dockerPath -Revision $Revision }
        }

        $failedChecks = [Collections.Generic.List[string]]::new()
        foreach ($name in $checks.Keys) {
            Write-Host "`n==> $name"
            $timer = [Diagnostics.Stopwatch]::StartNew()
            $result = 'passed'
            try { & $checks[$name] }
            catch {
                $result = 'failed'
                $failedChecks.Add("$name - $($_.Exception.Message)")
            } finally {
                Write-Host ('{0} | {1} | {2} | {3:F0}s' -f $HostTarget, $name, $result, $timer.Elapsed.TotalSeconds)
            }
        }
        if ($failedChecks.Count -gt 0) { throw ($failedChecks -join [Environment]::NewLine) }
    } finally { Pop-Location }
}

$repository = $script:RepositoryRoot
$previousTargetDir = $env:CARGO_TARGET_DIR
Push-Location $repository
try {
    foreach ($variable in (Invoke-PushGit @('rev-parse', '--local-env-vars'))) {
        Remove-Item -LiteralPath "Env:$variable" -ErrorAction SilentlyContinue
    }
    [string[]]$pushUpdates = @(if ($RemoteName) { [Console]::In.ReadToEnd() -split '\r?\n' | Where-Object { $_.Trim() } })
    Assert-GitWhitespace -RemoteName $RemoteName -PushUpdates $pushUpdates
    $updates = @(if ($RemoteName) {
        foreach ($line in $pushUpdates) {
            $fields = $line -split ' ', 4
            if ($fields[1] -notmatch '^0+$') { [pscustomobject]@{ Ref = $fields[0]; Object = $fields[1] } }
        }
    } else { [pscustomobject]@{ Ref = 'HEAD'; Object = 'HEAD' } })
    if ($updates.Count -eq 0) { return }

    $tools = Join-Path $repository 'target/tools/bin'
    if (Test-Path -LiteralPath $tools -PathType Container) {
        $env:PATH = "$tools$([IO.Path]::PathSeparator)$env:PATH"
    }
    $node = Join-Path $repository 'target/tools/node'
    if (Test-Path -LiteralPath $node -PathType Container) {
        $env:PATH = "$node$([IO.Path]::PathSeparator)$env:PATH"
    }
    # The disposable snapshot must not publish CLI or libraries into the
    # developer workspace's Cargo directory.
    $env:CARGO_TARGET_DIR = Get-BlazeCoreCargoCache -Flavor 'pre-push'
    Assert-BlazeCoreCargoSpace $env:CARGO_TARGET_DIR
    $hostTarget = Get-HostTarget
    $wsl = Get-WslRunner
    if ($wsl -and !$env:CARGO_BUILD_JOBS) {
        $env:CARGO_BUILD_JOBS = [Math]::Min(4, [Environment]::ProcessorCount)
    }
    # Cargo searches parent manifests even for excluded vendored crates.
    # A checkout under the source tree breaks cargo fmt --all.
    $dataRoot = [Environment]::GetFolderPath('LocalApplicationData', 'DoNotVerify')
    $cache = Join-Path $dataRoot 'BlazeCore/pre-push'
    $snapshot = Join-Path $cache 'checkout'
    $lock = Join-Path $cache 'verify.lock'
    Assert-BlazeCoreBuildPath -Root $dataRoot -Path $lock
    [void](New-Item -ItemType Directory -Path $cache -Force)
    $lease = [IO.File]::Open($lock, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    try {
        $tested = [Collections.Generic.HashSet[string]]::new()
        $failed = [Collections.Generic.List[string]]::new()
        foreach ($update in $updates) {
            $ref = $update.Ref
            $revision = Invoke-PushGit @('rev-parse', '--verify', ($update.Object + '^{commit}'))
            if (!$tested.Add($revision)) { continue }
            & (Join-Path $PSScriptRoot 'prepare-push-checkout.ps1') -Cache $cache -Source $repository -Revision $revision
            Write-Host "Verifying $ref at $revision"

            # Windows and WSL build from separate Git trees and Cargo targets.
            $linux = $null
            if ($wsl) {
                try { $linux = Start-WslVerification -Wsl $wsl -Snapshot $snapshot -Revision $revision }
                catch { $failed.Add("WSL launch for $revision - $($_.Exception.Message)") }
            }
            try { Invoke-NativeVerification -Snapshot $snapshot -Revision $revision -HostTarget $hostTarget }
            catch { $failed.Add("Native checks for $revision - $($_.Exception.Message)") }
            finally {
                if ($linux) {
                    try {
                        $linux.WaitForExit()
                        if ($linux.ExitCode -ne 0) { $failed.Add("WSL Linux checks failed for $revision.") }
                    } finally { $linux.Dispose() }
                }
            }
        }
        if ($failed.Count -gt 0) { throw ($failed -join [Environment]::NewLine) }
    } finally { $lease.Dispose() }
} finally {
    $env:CARGO_TARGET_DIR = $previousTargetDir
    Pop-Location
}
