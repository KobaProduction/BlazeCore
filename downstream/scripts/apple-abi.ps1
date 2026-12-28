#requires -Version 7.0

function Assert-BlazeCoreAppleAbi {
    param([string[]]$Exports, [string]$Header)
    $source = Get-Content -LiteralPath $Header -Raw
    $declarations = [regex]::Matches($source, '(?m)^[\w *]+\b(blazecore_\w+)\(') |
        ForEach-Object { $_.Groups[1].Value }
    foreach ($entry in @('init', 'start_packet_flow', 'submit_packets', 'stop', 'is_running',
                         'get_version', 'get_capabilities', 'select_outbound', 'notify_network_changed')) {
        if ($declarations -cnotcontains "blazecore_$entry") { throw "Missing Packet Tunnel declaration: blazecore_$entry" }
    }
    foreach ($name in $declarations) {
        if ($Exports -cnotcontains "_$name") { throw "Missing Apple export: $name" }
    }
}
