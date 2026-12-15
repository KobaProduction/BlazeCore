#requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Cache,
    [Parameter(Mandatory)][string]$Source,
    [Parameter(Mandatory)][string]$Revision,
    [string]$Ref = $Revision
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'build-storage.ps1')

# The caller holds the cache lock for the entire build, including the tests.
$cacheRoot = [IO.Path]::GetFullPath($Cache)
$checkout = Join-Path $cacheRoot 'checkout'
$metadata = Join-Path $checkout '.git'
$marker = Join-Path $metadata 'blazecore-pre-push'
Assert-BlazeCoreBuildPath -Root $cacheRoot -Path $marker
if ($Revision -notmatch '^[0-9a-f]{40}$') { throw 'Expected a full outgoing commit ID.' }

function Invoke-CheckoutGit {
    param([string[]]$Arguments)
    & git -C $checkout -c core.autocrlf=false @Arguments
    if ($LASTEXITCODE -ne 0) { throw "Git checkout command failed: $($Arguments[0])" }
}

if (!(Test-Path -LiteralPath $checkout)) {
    [void](New-Item -ItemType Directory -Path $checkout)
    Invoke-CheckoutGit @('init', '--quiet')
    Set-Content -LiteralPath $marker -Value $checkout -NoNewline
}

# Never clean a user checkout, a linked worktree or a redirected cache.
if (!(Test-Path -LiteralPath $marker -PathType Leaf) -or
    (Get-Content -LiteralPath $marker -Raw) -cne $checkout -or
    [IO.Path]::GetFullPath((Invoke-CheckoutGit @('rev-parse', '--show-toplevel'))) -ne $checkout) {
    throw "Unrecognized pre-push checkout: $checkout"
}

Invoke-CheckoutGit @('fetch', '--quiet', '--no-tags', $Source, $Ref)
if ((Invoke-CheckoutGit @('rev-parse', '--verify', 'FETCH_HEAD^{commit}')) -ne $Revision) {
    throw 'The fetched revision differs from the outgoing commit.'
}

# Keep the timestamps of unchanged sources so Cargo can reuse path dependencies.
Invoke-CheckoutGit @('clean', '-qfdx')
Invoke-CheckoutGit @('checkout', '--quiet', '--force', '--detach', $Revision)
if ((Invoke-CheckoutGit @('rev-parse', 'HEAD')) -ne $Revision -or
    (Invoke-CheckoutGit @('--no-optional-locks', 'status', '--porcelain', '--ignored'))) {
    throw "Pre-push checkout is not clean at $Revision."
}
