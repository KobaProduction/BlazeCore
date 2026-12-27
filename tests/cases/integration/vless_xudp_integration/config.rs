use super::*;

pub(super) fn vision_tls_server_settings(
    (blazecore_vless_ip, blazecore_vless_port): &RelayAddress,
    (cert_temp_path, key_temp_path): (&tempfile::TempPath, &tempfile::TempPath),
) -> String {
    format!(
        include_str!("../vless_integration/vision_tls_server.json.in"),
        blazecore_vless_ip,
        blazecore_vless_port,
        serde_json::json!(AsRef::<Path>::as_ref(cert_temp_path)),
        serde_json::json!(AsRef::<Path>::as_ref(key_temp_path)),
        TEST_UUID
    )
}

pub(super) fn vision_udp_echo_singbox_settings(
    (singbox_vless_ip, singbox_vless_port): &RelayAddress,
    (blazecore_vless_ip, blazecore_vless_port): &RelayAddress,
) -> String {
    format!(
        include_str!("blazecore_vless_vision_xudp_udp_echo_singbox.json.in"),
        singbox_vless_ip,
        singbox_vless_port,
        TEST_UUID,
        blazecore_vless_ip,
        blazecore_vless_port,
        TEST_UUID
    )
}

pub(super) fn xudp_singbox_settings(
    (singbox_vless_ip, singbox_vless_port): &RelayAddress,
    (blazecore_vless_ip, blazecore_vless_port): &RelayAddress,
) -> String {
    format!(
        include_str!("vless_xudp_multiple_destinations_singbox.json.in"),
        singbox_vless_ip,
        singbox_vless_port,
        TEST_UUID,
        blazecore_vless_ip,
        blazecore_vless_port,
        TEST_UUID
    )
}

pub(super) fn vless_non_vision_mux_singbox_settings(
    (singbox_vless_ip, singbox_vless_port): &RelayAddress,
    (blazecore_vless_ip, blazecore_vless_port): &RelayAddress,
) -> String {
    format!(
        include_str!("vless_non_vision_mux_singbox.json.in"),
        singbox_vless_ip,
        singbox_vless_port,
        TEST_UUID,
        blazecore_vless_ip,
        blazecore_vless_port,
        TEST_UUID
    )
}

pub(super) fn reality_vision_xudp_blazecore_settings(
    (blazecore_reality_ip, blazecore_reality_port): &RelayAddress,
    server_name: &str,
    private_key: &str,
    short_id: &str,
    reality_destination: &str,
) -> String {
    format!(
        include_str!("reality_vision_xudp_blazecore.json.in"),
        blazecore_reality_ip,
        blazecore_reality_port,
        server_name,
        private_key,
        short_id,
        reality_destination,
        TEST_UUID
    )
}

pub(super) fn reality_vision_xudp_udp_echo_singbox_settings(
    (singbox_vless_ip, singbox_vless_port): &RelayAddress,
    (blazecore_reality_ip, blazecore_reality_port): &RelayAddress,
    server_name: &str,
    public_key: &str,
    short_id: &str,
) -> String {
    format!(
        include_str!("reality_vision_xudp_udp_echo_singbox.json.in"),
        singbox_vless_ip,
        singbox_vless_port,
        TEST_UUID,
        blazecore_reality_ip,
        blazecore_reality_port,
        TEST_UUID,
        server_name,
        public_key,
        short_id
    )
}

pub(super) fn reality_vision_xudp_singbox_settings(
    (singbox_vless_ip, singbox_vless_port): &RelayAddress,
    (blazecore_reality_ip, blazecore_reality_port): &RelayAddress,
    server_name: &str,
    public_key: &str,
    short_id: &str,
) -> String {
    format!(
        include_str!("reality_vision_xudp_singbox.json.in"),
        singbox_vless_ip,
        singbox_vless_port,
        TEST_UUID,
        blazecore_reality_ip,
        blazecore_reality_port,
        TEST_UUID,
        server_name,
        public_key,
        short_id
    )
}
