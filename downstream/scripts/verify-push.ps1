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

function Invoke-WslVerification {
    param([string]$Wsl, [string]$Snapshot, [string]$Bundle, [string]$Revision)
    $script = & $Wsl --exec wslpath -a -u (Join-Path $Snapshot 'downstream/scripts/verify-linux-local.sh')
    if ($LASTEXITCODE -ne 0) { throw 'WSL could not resolve the Linux verification entry point.' }
    $bundlePath = & $Wsl --exec wslpath -a -u $Bundle
    if ($LASTEXITCODE -ne 0) { throw 'WSL could not resolve the Git bundle.' }
    & $Wsl --exec bash -l $script $bundlePath $Revision HEAD
    if ($LASTEXITCODE -ne 0) { throw 'WSL Linux verification did not pass.' }
}

function Test-AndroidSdk {
    if ($env:ANDROID_NDK_HOME -or $env:ANDROID_NDK_LATEST_HOME) { return $true }
    $sdk = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } else { $env:ANDROID_SDK_ROOT }
    return $sdk -and (Test-Path -LiteralPath (Join-Path $sdk 'ndk') -PathType Container)
}

function Invoke-ContainerVerification {
    param([string]$Revision)
    $docker = Get-Command docker -ErrorAction SilentlyContinue
    if ($docker) {
        $engine = & $docker.Source info --format '{{.OSType}}/{{.Architecture}}' 2>$null
        if ($LASTEXITCODE -eq 0 -and $engine -in @('linux/x86_64', 'linux/amd64')) {
            $image = "blazecore-pre-push:$Revision"
            & $docker.Source buildx build --platform linux/amd64 --load --tag $image --build-arg "BLAZECORE_BUILD_REVISION=$Revision" .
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
            return
        }
    }
    Write-Host 'Docker Linux x64 is unavailable. GitHub Actions runs the container smoke test.'
}

function Invoke-NativeVerification {
    param([string]$Snapshot, [string]$Revision, [string]$HostTarget)
    Push-Location $Snapshot
    try {
        $checks = [ordered]@{
            'Host verification' = { & ./downstream/scripts/verify.ps1 -VerifyDocuments }
            'Native debug artifacts' = { & ./downstream/scripts/build.ps1 -Target $HostTarget }
        }
        if ($HostTarget -in @('x86_64-pc-windows-msvc', 'x86_64-unknown-linux-gnu')) {
            $checks['Release package'] = { & ./downstream/scripts/build-release-package.ps1 -Target $HostTarget }
        }
        if (Test-AndroidSdk) {
            $checks['Android JNI'] = { & ./downstream/scripts/build-mobile.ps1 -Platform Android }
        } else {
            Write-Host 'An Android NDK was not found. GitHub Actions runs the Android build.'
        }
        if ($IsMacOS) { $checks['iOS libraries'] = { & ./downstream/scripts/build-mobile.ps1 -Platform iOS } }
        $checks['Container smoke test'] = { Invoke-ContainerVerification -Revision $Revision }

        $failedChecks = [Collections.Generic.List[string]]::new()
        foreach ($name in $checks.Keys) {
            Write-Host "`n==> $name"
            try { & $checks[$name] }
            catch { $failedChecks.Add("$name - $($_.Exception.Message)") }
        }
        if ($failedChecks.Count -gt 0) { throw ($failedChecks -join [Environment]::NewLine) }
    } finally { Pop-Location }
}

$repository = $script:RepositoryRoot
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
    $env:CARGO_TARGET_DIR = Get-BlazeCoreCargoTargetRoot
    $hostTarget = Get-HostTarget
    $wsl = Get-WslRunner
    $tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
    $sandbox = Join-Path $tempRoot ("blazecore-pre-push-" + [guid]::NewGuid().ToString('N'))
    [void](New-Item -ItemType Directory -Path $sandbox)
    try {
        $tested = [Collections.Generic.HashSet[string]]::new()
        $failed = [Collections.Generic.List[string]]::new()
        foreach ($update in $updates) {
            $ref = $update.Ref
            $revision = Invoke-PushGit @('rev-parse', '--verify', ($update.Object + '^{commit}'))
            if (!$tested.Add($revision)) { continue }
            $snapshot = Join-Path $sandbox $revision
            Invoke-PushGit @('init', '--quiet', $snapshot)
            Invoke-PushGit @('-C', $snapshot, 'fetch', '--quiet', '--no-tags', $repository, $revision)
            Invoke-PushGit @('-C', $snapshot, '-c', 'core.autocrlf=false', 'checkout', '--quiet', '--detach', $revision)
            if ($wsl) {
                $bundle = Join-Path $sandbox "$revision.bundle"
                Invoke-PushGit @('-C', $snapshot, 'bundle', 'create', $bundle, 'HEAD')
            }
            Write-Host "Verifying $ref at $revision"

            try { Invoke-NativeVerification -Snapshot $snapshot -Revision $revision -HostTarget $hostTarget }
            catch { $failed.Add("Native checks for $revision - $($_.Exception.Message)") }

            try {
                if ($wsl) {
                    Invoke-WslVerification -Wsl $wsl -Snapshot $snapshot -Bundle $bundle -Revision $revision
                } elseif ($hostTarget -eq 'x86_64-unknown-linux-gnu') {
                    & bash (Join-Path $snapshot 'downstream/scripts/verify-linux-local.sh')
                    if ($LASTEXITCODE -ne 0) { throw 'Linux protocol verification did not pass.' }
                }
            } catch { $failed.Add("Linux checks for $revision - $($_.Exception.Message)") }
        }
        if ($failed.Count -gt 0) { throw ($failed -join [Environment]::NewLine) }
    } finally {
        $resolved = Get-Item -LiteralPath $sandbox
        if ($resolved.Parent.FullName -eq $tempRoot.TrimEnd([IO.Path]::DirectorySeparatorChar) -and
            $resolved.Name -match '^blazecore-pre-push-[0-9a-f]{32}$' -and
            -not ($resolved.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            Remove-Item -LiteralPath $resolved.FullName -Recurse -Force
        }
    }
} finally { Pop-Location }
