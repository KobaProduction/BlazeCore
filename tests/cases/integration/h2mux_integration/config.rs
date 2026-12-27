use super::*;

#[cfg(feature = "optional-peer-tests")]
pub(super) fn vless_server_settings(
    (blazecore_ip, blazecore_port): &RelayAddress,
    (cert_path, key_path): (&tempfile::TempPath, &tempfile::TempPath),
) -> String {
    format!(
        include_str!("vless_server.json.in"),
        blazecore_ip,
        blazecore_port,
        serde_json::json!(AsRef::<Path>::as_ref(cert_path)),
        serde_json::json!(AsRef::<Path>::as_ref(key_path)),
        TEST_UUID,
    )
}

#[cfg(feature = "optional-peer-tests")]
pub(super) fn vless_tcp_basic_singbox_settings(
    (singbox_socks_ip, singbox_socks_port): &RelayAddress,
    (blazecore_ip, blazecore_port): &RelayAddress,
) -> String {
    format!(
        include_str!("vless_tcp_basic_singbox.json.in"),
        singbox_socks_ip, singbox_socks_port, blazecore_ip, blazecore_port, TEST_UUID
    )
}

#[cfg(feature = "optional-peer-tests")]
pub(super) fn vless_tcp_concurrent_blazecore_settings(
    (blazecore_ip, blazecore_port): &RelayAddress,
    (cert_path, key_path): (&tempfile::TempPath, &tempfile::TempPath),
) -> String {
    format!(
        include_str!("vless_server.json.in"),
        blazecore_ip,
        blazecore_port,
        serde_json::json!(AsRef::<Path>::as_ref(cert_path)),
        serde_json::json!(AsRef::<Path>::as_ref(key_path)),
        TEST_UUID,
    )
}

#[cfg(feature = "optional-peer-tests")]
pub(super) fn vless_mixed_tcp_udp_singbox_settings(
    (singbox_socks_ip, singbox_socks_port): &RelayAddress,
    (blazecore_ip, blazecore_port): &RelayAddress,
) -> String {
    format!(
        include_str!("vless_mixed_tcp_udp_singbox.json.in"),
        singbox_socks_ip, singbox_socks_port, blazecore_ip, blazecore_port, TEST_UUID
    )
}

#[cfg(feature = "optional-peer-tests")]
pub(super) fn vless_udp_disabled_singbox_settings(
    (singbox_socks_ip, singbox_socks_port): &RelayAddress,
    (blazecore_ip, blazecore_port): &RelayAddress,
) -> String {
    format!(
        include_str!("vless_udp_disabled_singbox.json.in"),
        singbox_socks_ip, singbox_socks_port, blazecore_ip, blazecore_port, TEST_UUID
    )
}

#[cfg(feature = "optional-peer-tests")]
pub(super) fn vless_udp_disabled_blazecore_settings(
    (blazecore_ip, blazecore_port): &RelayAddress,
    (cert_path, key_path): (&tempfile::TempPath, &tempfile::TempPath),
) -> String {
    format!(
        include_str!("vless_udp_disabled_blazecore.json.in"),
        blazecore_ip,
        blazecore_port,
        serde_json::json!(AsRef::<Path>::as_ref(cert_path)),
        serde_json::json!(AsRef::<Path>::as_ref(key_path)),
        TEST_UUID,
    )
}

#[cfg(feature = "optional-peer-tests")]
pub(super) fn shadowsocks_udp_basic_blazecore_settings(
    (blazecore_ip, blazecore_port): &RelayAddress,
) -> String {
    format!(
        include_str!("shadowsocks_udp_basic_blazecore.json.in"),
        blazecore_ip, blazecore_port, TEST_SS_PASSWORD,
    )
}

#[cfg(feature = "optional-peer-tests")]
pub(super) fn shadowsocks_udp_basic_singbox_settings(
    (singbox_socks_ip, singbox_socks_port): &RelayAddress,
    (blazecore_ip, blazecore_port): &RelayAddress,
) -> String {
    format!(
        include_str!("shadowsocks_udp_basic_singbox.json.in"),
        singbox_socks_ip, singbox_socks_port, blazecore_ip, blazecore_port, TEST_SS_PASSWORD
    )
}

#[cfg(feature = "optional-peer-tests")]
pub(super) fn trojan_tcp_basic_blazecore_settings(
    (blazecore_ip, blazecore_port): &RelayAddress,
    (cert_path, key_path): (&tempfile::TempPath, &tempfile::TempPath),
) -> String {
    format!(
        include_str!("trojan_tcp_basic_blazecore.json.in"),
        blazecore_ip,
        blazecore_port,
        serde_json::json!(AsRef::<Path>::as_ref(cert_path)),
        serde_json::json!(AsRef::<Path>::as_ref(key_path)),
        TEST_TROJAN_PASSWORD,
    )
}

#[cfg(feature = "optional-peer-tests")]
pub(super) fn trojan_tcp_basic_singbox_settings(
    (singbox_socks_ip, singbox_socks_port): &RelayAddress,
    (blazecore_ip, blazecore_port): &RelayAddress,
) -> String {
    format!(
        include_str!("trojan_tcp_basic_singbox.json.in"),
        singbox_socks_ip, singbox_socks_port, blazecore_ip, blazecore_port, TEST_TROJAN_PASSWORD
    )
}

#[cfg(feature = "optional-peer-tests")]
pub(super) fn vless_udp_padded_singbox_settings(
    (singbox_socks_ip, singbox_socks_port): &RelayAddress,
    (blazecore_ip, blazecore_port): &RelayAddress,
) -> String {
    format!(
        include_str!("vless_udp_with_padding_singbox.json.in"),
        singbox_socks_ip, singbox_socks_port, blazecore_ip, blazecore_port, TEST_UUID
    )
}

pub(super) fn local_server_a_settings(
    (server_a_ip, server_a_port): &RelayAddress,
    (cert_path, key_path): (&tempfile::TempPath, &tempfile::TempPath),
) -> String {
    format!(
        include_str!("vless_server.json.in"),
        server_a_ip,
        server_a_port,
        serde_json::json!(AsRef::<Path>::as_ref(cert_path)),
        serde_json::json!(AsRef::<Path>::as_ref(key_path)),
        TEST_UUID,
    )
}

pub(super) fn native_server_b_settings(
    (server_b_ip, server_b_port): &RelayAddress,
    (server_a_ip, server_a_port): &RelayAddress,
) -> String {
    format!(
        include_str!("blazecore_client_to_blazecore_server_server_b.json.in"),
        server_b_ip, server_b_port, server_a_ip, server_a_port, TEST_UUID,
    )
}

pub(super) fn client_concurrent_streams_server_b_settings(
    (server_b_ip, server_b_port): &RelayAddress,
    (server_a_ip, server_a_port): &RelayAddress,
) -> String {
    format!(
        include_str!("client_concurrent_streams_server_b.json.in"),
        server_b_ip, server_b_port, server_a_ip, server_a_port, TEST_UUID,
    )
}

pub(super) fn peer_padded_blazecore_settings(
    (server_b_ip, server_b_port): &RelayAddress,
    (server_a_ip, server_a_port): &RelayAddress,
) -> String {
    format!(
        include_str!("blazecore_client_to_singbox_server_with_padding_blazecore.json.in"),
        server_b_ip, server_b_port, server_a_ip, server_a_port, TEST_UUID,
    )
}

#[cfg(feature = "optional-peer-tests")]
pub(super) fn peer_singbox_settings(
    (singbox_server_ip, singbox_server_port): &RelayAddress,
    (cert_path, key_path): (&tempfile::TempPath, &tempfile::TempPath),
) -> String {
    format!(
        include_str!("blazecore_client_to_singbox_server_singbox.json.in"),
        singbox_server_ip,
        singbox_server_port,
        TEST_UUID,
        AsRef::<Path>::as_ref(cert_path).to_str().unwrap(),
        AsRef::<Path>::as_ref(key_path).to_str().unwrap(),
    )
}

#[cfg(feature = "optional-peer-tests")]
pub(super) fn peer_blazecore_settings(
    (blazecore_proxy_ip, blazecore_proxy_port): &RelayAddress,
    (singbox_server_ip, singbox_server_port): &RelayAddress,
) -> String {
    format!(
        include_str!("blazecore_client_to_singbox_server_blazecore.json.in"),
        blazecore_proxy_ip, blazecore_proxy_port, singbox_server_ip, singbox_server_port, TEST_UUID,
    )
}

#[cfg(feature = "optional-peer-tests")]
pub(super) fn peer_padded_singbox_settings(
    (singbox_server_ip, singbox_server_port): &RelayAddress,
    (cert_path, key_path): (&tempfile::TempPath, &tempfile::TempPath),
) -> String {
    format!(
        include_str!("blazecore_client_to_singbox_server_with_padding_singbox.json.in"),
        singbox_server_ip,
        singbox_server_port,
        TEST_UUID,
        AsRef::<Path>::as_ref(cert_path).to_str().unwrap(),
        AsRef::<Path>::as_ref(key_path).to_str().unwrap(),
    )
}

#[cfg(feature = "optional-peer-tests")]
pub(super) fn to_singbox_server_padded_blazecore_settings(
    (blazecore_proxy_ip, blazecore_proxy_port): &RelayAddress,
    (singbox_server_ip, singbox_server_port): &RelayAddress,
) -> String {
    format!(
        include_str!("blazecore_client_to_singbox_server_with_padding_blazecore.json.in"),
        blazecore_proxy_ip, blazecore_proxy_port, singbox_server_ip, singbox_server_port, TEST_UUID,
    )
}
