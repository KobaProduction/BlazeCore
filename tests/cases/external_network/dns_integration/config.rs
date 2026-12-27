use super::*;

pub(super) fn through_vless_tcp_config(
    (vless_ip, vless_port): (String, u16),
    (vless_cert, vless_key): (&tempfile::TempPath, &tempfile::TempPath),
    (http_proxy_ip, http_proxy_port): (&str, u16),
) -> String {
    format!(
        include_str!("../dns_integration/through_vless_tcp_blazecore.json.in"),
        vless_ip,
        vless_port,
        serde_json::json!(AsRef::<Path>::as_ref(vless_cert)),
        serde_json::json!(AsRef::<Path>::as_ref(vless_key)),
        TEST_UUID,
        vless_ip,
        vless_port,
        TEST_UUID,
        http_proxy_ip,
        http_proxy_port
    )
}

pub(super) fn through_vless_dot_config(
    (vless_ip, vless_port): (String, u16),
    (vless_cert, vless_key): (&tempfile::TempPath, &tempfile::TempPath),
    (http_proxy_ip, http_proxy_port): (&str, u16),
) -> String {
    format!(
        include_str!("../dns_integration/through_vless_dot_blazecore.json.in"),
        vless_ip,
        vless_port,
        serde_json::json!(AsRef::<Path>::as_ref(vless_cert)),
        serde_json::json!(AsRef::<Path>::as_ref(vless_key)),
        TEST_UUID,
        vless_ip,
        vless_port,
        TEST_UUID,
        http_proxy_ip,
        http_proxy_port
    )
}

pub(super) fn through_vless_doh_config(
    (vless_ip, vless_port): (String, u16),
    (vless_cert, vless_key): (&tempfile::TempPath, &tempfile::TempPath),
    (http_proxy_ip, http_proxy_port): (&str, u16),
) -> String {
    format!(
        include_str!("../dns_integration/through_vless_doh_blazecore.json.in"),
        vless_ip,
        vless_port,
        serde_json::json!(AsRef::<Path>::as_ref(vless_cert)),
        serde_json::json!(AsRef::<Path>::as_ref(vless_key)),
        TEST_UUID,
        vless_ip,
        vless_port,
        TEST_UUID,
        http_proxy_ip,
        http_proxy_port
    )
}

pub(super) fn through_vless_multiple_servers_config(
    (vless_ip, vless_port): (String, u16),
    (vless_cert, vless_key): (&tempfile::TempPath, &tempfile::TempPath),
    (http_proxy_ip, http_proxy_port): (&str, u16),
) -> String {
    format!(
        include_str!("../dns_integration/through_vless_multiple_servers_blazecore.json.in"),
        vless_ip,
        vless_port,
        serde_json::json!(AsRef::<Path>::as_ref(vless_cert)),
        serde_json::json!(AsRef::<Path>::as_ref(vless_key)),
        TEST_UUID,
        vless_ip,
        vless_port,
        TEST_UUID,
        http_proxy_ip,
        http_proxy_port
    )
}

pub(super) fn two_hop_chain_config(
    (socks_ip, socks_port): (String, u16),
    (vless_ip, vless_port): (String, u16),
    (vless_cert, vless_key): (&tempfile::TempPath, &tempfile::TempPath),
    (http_proxy_ip, http_proxy_port): (&str, u16),
) -> String {
    format!(
        include_str!("../dns_integration/two_hop_chain_blazecore.json.in"),
        socks_ip,
        socks_port,
        vless_ip,
        vless_port,
        serde_json::json!(AsRef::<Path>::as_ref(vless_cert)),
        serde_json::json!(AsRef::<Path>::as_ref(vless_key)),
        TEST_UUID,
        socks_ip,
        socks_port,
        vless_ip,
        vless_port,
        TEST_UUID,
        http_proxy_ip,
        http_proxy_port
    )
}
