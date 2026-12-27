pub(super) fn print_usage_and_exit(arg0: &str) -> ! {
    eprintln!("{arg0} run [OPTIONS] --config <config.json> [--config <config.json> ...]");
    eprintln!("{arg0} [OPTIONS] <config.json> [config.json...]");
    options();
    commands();
    probes();
    services();
    generators();
    std::process::exit(1);
}
fn options() {
    eprintln!();
    eprintln!("OPTIONS:");
    eprintln!("    -c, --config PATH    Load a JSON v1 configuration file (repeatable)");
    eprintln!("    -t, --threads NUM    Set the number of worker threads (default: CPU count)");
    eprintln!(
        "    -l, --log-file PATH  Log to file (repeatable; \"-\" means stderr; default: stderr)"
    );
    eprintln!(
        "    -d, --dry-run        Validate config and certificates without starting listeners"
    );
    eprintln!("    --no-reload          Disable automatic config reloading on file changes");
    #[cfg(unix)]
    eprintln!("    --inherit-tun-fd FD  Take an inherited TUN descriptor (standalone, repeatable)");
    eprintln!("    settings.reload_grace_secs sets the TCP reload drain deadline (default: 300)");
    eprintln!("    QUIC connections disconnect immediately on reload.");
    eprintln!("    -V                   Print the short version and exit");
    eprintln!("    --licenses           Print license and attribution texts and exit");
    eprintln!("    --version            Print version, target, and compiler and exit");
}
fn commands() {
    eprintln!();
    eprintln!("RESOURCE LIMITS:");
    eprintln!(r#"    Optional JSON section: "settings": {{ "max_connections": 1024 }}"#);
    eprintln!("    Admission is unlimited unless configured.");
    eprintln!();
    eprintln!("COMMANDS:");
    eprintln!("    run --config <config.json>                     Start BlazeCore");
    eprintln!("    check --config <config.json>                   Validate configuration and exit");
    eprintln!("    version                                        Print version information");
    eprintln!("    outbound-capabilities                          Print outbound support as JSON");
}
fn probes() {
    eprintln!(
        "    probe-anti-dpi [--http2 | --http3] [--get [--expect-body-prefix <text>] [--range <start>-<end>]] [--timeout-ms <ms>] <https-url> <baseline-socks> <strategy-socks> [ca-pem]"
    );
    eprintln!(
        "    probe-anti-dpi [--timeout-ms <ms>] --discord-discovery <ip:port> <ssrc> <baseline-socks> <strategy-socks>"
    );
    eprintln!(
        "    probe-anti-dpi --single [--http2 | --http3] [--get [--expect-body-prefix <text>] [--range <start>-<end>]] [--timeout-ms <ms>] <https-url> <socks> [ca-pem]"
    );
    eprintln!(
        "    probe-anti-dpi --single [--timeout-ms <ms>] --discord-discovery <ip:port> <ssrc> <socks>"
    );
    eprintln!(
        "    probe-anti-dpi --discord-gateway [--timeout-ms <ms>] <wss-url> <baseline-socks> <strategy-socks> [ca-pem]"
    );
    eprintln!(
        "    probe-anti-dpi --discord-gateway --single [--timeout-ms <ms>] <wss-url> <socks> [ca-pem]"
    );
}
fn services() {
    #[cfg(windows)]
    eprintln!(
        "    windows-tun-service <operator SID>              Run the Windows TUN service under SCM"
    );
    #[cfg(target_os = "linux")]
    eprintln!(
        "    cleanup-tun                                    Recover owned managed-TUN state in this network namespace"
    );
    eprintln!("    SIGHUP reloads configuration even with --no-reload.");
    eprintln!("    SIGINT/SIGTERM stop listeners and exit without waiting for TCP reload drains.");
}
fn generators() {
    eprintln!(
        "    generate-reality-keypair                       Generate a new Reality X25519 keypair"
    );
    eprintln!("    generate-shadowsocks-2022-password <cipher>    Generate a Shadowsocks password");
    eprintln!(
        "    generate-reality-mldsa65-keypair                Generate optional REALITY ML-DSA-65 keys"
    );
    eprintln!(
        "    generate-vless-user-id                         Generate a random VLESS/VMESS user ID (UUID v4)"
    );
    eprintln!(
        "    generate-vless-encryption [options]             Generate matched VLESS encryption credentials"
    );
    eprintln!("      --auth x25519|mlkem768 (repeatable), --mode native|xorpub|random");
    eprintln!("      --rtt 0rtt|1rtt, --lifetime 600s|N-Ms|0s");
    eprintln!(
        "    generate-tendns-txt [options]                  Generate an encrypted tendns TXT value"
    );
    eprintln!("      --name OWNER, --entry LABEL:TYPE:VALUE (repeatable), --valid-for-secs N");
    eprintln!("      Reads the discovery key from TENDNS_KEY; default validity: 86400 seconds");
}
