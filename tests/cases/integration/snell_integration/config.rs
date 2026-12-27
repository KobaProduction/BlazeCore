use super::*;

pub(super) fn snell_udp_settings(
    (socks5_ip, socks5_port): &RelayAddress,
    (snell_ip, snell_port): &RelayAddress,
) -> String {
    format!(
        include_str!("snell_udp.json.in"),
        socks5_ip = socks5_ip,
        socks5_port = socks5_port,
        snell_ip = snell_ip,
        snell_port = snell_port,
        TEST_PASSWORD = TEST_PASSWORD
    )
}

pub(super) fn snell_udp_chacha20_settings(
    (socks5_ip, socks5_port): &RelayAddress,
    (snell_ip, snell_port): &RelayAddress,
) -> String {
    format!(
        include_str!("snell_udp_chacha20.json.in"),
        socks5_ip = socks5_ip,
        socks5_port = socks5_port,
        snell_ip = snell_ip,
        snell_port = snell_port,
        TEST_PASSWORD = TEST_PASSWORD
    )
}
