#requires -Version 7.0
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'apple-abi.ps1')
$header = Join-Path $PSScriptRoot '../../include/blazecore.h'
$exports = @(
    'init', 'start', 'start_packet_flow', 'submit_packets', 'is_running', 'stop', 'set_log_file',
    'get_capabilities', 'select_outbound', 'get_version', 'notify_network_changed',
    'runtime_config', 'free_runtime_json', 'get_outbound_capabilities_json',
    'probe_outbound_json', 'free_outbound_probe_json'
) | ForEach-Object { "_blazecore_$_" }

Assert-BlazeCoreAppleAbi -Exports $exports -Header $header
foreach ($missing in $exports) {
    $incomplete = $exports | Where-Object { $_ -cne $missing }
    try {
        Assert-BlazeCoreAppleAbi -Exports $incomplete -Header $header
    } catch {
        if ($_.Exception.Message -ceq "Missing Apple export: $($missing.Substring(1))") { continue }
        throw
    }
    throw "Accepted an archive without $missing"
}
Write-Output "Verified Apple header and $($exports.Count) missing-export cases."
