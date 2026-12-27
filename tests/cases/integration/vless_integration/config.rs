use super::*;

pub(super) fn vision_tls_server_settings(
    (vless_ip, vless_port): &RelayAddress,
    (cert_temp_path, key_temp_path): (&tempfile::TempPath, &tempfile::TempPath),
) -> String {
    format!(
        include_str!("vision_tls_server.json.in"),
        vless_ip,
        vless_port,
        serde_json::json!(AsRef::<Path>::as_ref(cert_temp_path)),
        serde_json::json!(AsRef::<Path>::as_ref(key_temp_path)),
        TEST_UUID
    )
}

pub(super) fn proxy_chain_to_https_singbox_settings(
    (http_ip, http_port): &RelayAddress,
    (vless_ip, vless_port): &RelayAddress,
) -> String {
    format!(
        include_str!("blazecore_vless_tls_vision_proxy_chain_to_https_singbox.json.in"),
        http_ip, http_port, vless_ip, vless_port, TEST_UUID
    )
}

pub(super) fn proxy_chain_to_https_blazecore_settings(
    (non_vision_vless_ip, non_vision_vless_port): &RelayAddress,
    (vision_vless_ip, vision_vless_port): &RelayAddress,
    (vision_cert, vision_key): (&tempfile::TempPath, &tempfile::TempPath),
) -> String {
    format!(
        include_str!("blazecore_vless_tls_vision_proxy_chain_to_https_blazecore.json.in"),
        non_vision_vless_ip,
        non_vision_vless_port,
        TEST_UUID,
        vision_vless_ip,
        vision_vless_port,
        serde_json::json!(AsRef::<Path>::as_ref(vision_cert)),
        serde_json::json!(AsRef::<Path>::as_ref(vision_key)),
        TEST_UUID,
        non_vision_vless_ip,
        non_vision_vless_port,
        TEST_UUID
    )
}

pub(super) fn build_proxy_chain_to_https_singbox_settings(
    (http_proxy_ip, http_proxy_port): &RelayAddress,
    (vision_vless_ip, vision_vless_port): &RelayAddress,
) -> String {
    format!(
        include_str!("blazecore_vless_tls_vision_proxy_chain_to_https_singbox.json.in"),
        http_proxy_ip, http_proxy_port, vision_vless_ip, vision_vless_port, TEST_UUID
    )
}

pub(super) fn server_with_singbox_detour_chain_blazecore_settings(
    (non_vision_vless_ip, non_vision_vless_port): &RelayAddress,
    (vision_vless_ip, vision_vless_port): &RelayAddress,
    (vision_cert, vision_key): (&tempfile::TempPath, &tempfile::TempPath),
) -> String {
    format!(
        include_str!(
            "blazecore_vless_tls_vision_server_with_singbox_detour_chain_blazecore.json.in"
        ),
        non_vision_vless_ip,
        non_vision_vless_port,
        TEST_UUID,
        vision_vless_ip,
        vision_vless_port,
        serde_json::json!(AsRef::<Path>::as_ref(vision_cert)),
        serde_json::json!(AsRef::<Path>::as_ref(vision_key)),
        TEST_UUID
    )
}

pub(super) fn server_with_singbox_detour_chain_singbox_settings(
    (http_proxy_ip, http_proxy_port): &RelayAddress,
    (non_vision_vless_ip, non_vision_vless_port): &RelayAddress,
    (vision_vless_ip, vision_vless_port): &RelayAddress,
) -> String {
    format!(
        include_str!("blazecore_vless_tls_vision_server_with_singbox_detour_chain_singbox.json.in"),
        http_proxy_ip,
        http_proxy_port,
        non_vision_vless_ip,
        non_vision_vless_port,
        TEST_UUID,
        vision_vless_ip,
        vision_vless_port,
        TEST_UUID
    )
}

pub(super) fn server_with_http_detour_chain_blazecore_settings(
    (http_proxy_ip, http_proxy_port): &RelayAddress,
    (vision_vless_ip, vision_vless_port): &RelayAddress,
    (vision_cert, vision_key): (&tempfile::TempPath, &tempfile::TempPath),
) -> String {
    format!(
        include_str!("blazecore_vless_tls_vision_server_with_http_detour_chain_blazecore.json.in"),
        http_proxy_ip,
        http_proxy_port,
        vision_vless_ip,
        vision_vless_port,
        serde_json::json!(AsRef::<Path>::as_ref(vision_cert)),
        serde_json::json!(AsRef::<Path>::as_ref(vision_key)),
        TEST_UUID
    )
}

pub(super) fn server_with_http_detour_chain_singbox_settings(
    (singbox_http_ip, singbox_http_port): &RelayAddress,
    (http_proxy_ip, http_proxy_port): &RelayAddress,
    (vision_vless_ip, vision_vless_port): &RelayAddress,
) -> String {
    format!(
        include_str!("blazecore_vless_tls_vision_server_with_http_detour_chain_singbox.json.in"),
        singbox_http_ip,
        singbox_http_port,
        http_proxy_ip,
        http_proxy_port,
        vision_vless_ip,
        vision_vless_port,
        TEST_UUID
    )
}
