use super::*;

pub(super) fn h2mux_vless_blazecore_blazecore() -> ProxyTestFixture {
    ProxyTestFixture::new()
        .with_blazecore_h2mux_vless_client()
        .with_blazecore_vless_tls_server()
        .with_local_http_server()
}

pub(super) fn h2mux_vless_singbox_blazecore() -> ProxyTestFixture {
    ProxyTestFixture::new()
        .with_singbox_h2mux_vless_client()
        .with_blazecore_vless_tls_server()
        .with_local_http_server()
}

pub(super) fn tun_streaming() -> ProxyTestFixture {
    ProxyTestFixture::new()
        .with_tun_entry()
        .with_local_http_server()
}

pub(super) fn tuic_singbox_blazecore() -> ProxyTestFixture {
    ProxyTestFixture::new()
        .with_singbox_tuic_client()
        .with_blazecore_tuic_server()
        .with_local_http_server()
}

pub(super) fn hysteria2_singbox_blazecore() -> ProxyTestFixture {
    ProxyTestFixture::new()
        .with_singbox_hysteria2_client()
        .with_blazecore_hysteria2_server()
        .with_local_http_server()
}

pub(super) fn naiveproxy_blazecore_blazecore() -> ProxyTestFixture {
    ProxyTestFixture::new()
        .with_blazecore_naiveproxy_client()
        .with_blazecore_naiveproxy_server()
        .with_local_http_server()
}

pub(super) fn anytls_singbox_singbox() -> ProxyTestFixture {
    ProxyTestFixture::new()
        .with_singbox_anytls_client()
        .with_singbox_anytls_server()
        .with_local_http_server()
}

pub(super) fn anytls_singbox_blazecore() -> ProxyTestFixture {
    ProxyTestFixture::new()
        .with_singbox_anytls_client()
        .with_blazecore_anytls_server()
        .with_local_http_server()
}

pub(super) fn anytls_blazecore_singbox() -> ProxyTestFixture {
    ProxyTestFixture::new()
        .with_blazecore_anytls_client()
        .with_singbox_anytls_server()
        .with_local_http_server()
}

pub(super) fn anytls_blazecore_blazecore() -> ProxyTestFixture {
    ProxyTestFixture::new()
        .with_blazecore_anytls_client()
        .with_blazecore_anytls_server()
        .with_local_http_server()
}

pub(super) fn anytls_https_singbox_blazecore() -> ProxyTestFixture {
    ProxyTestFixture::new()
        .with_singbox_anytls_client()
        .with_blazecore_anytls_server()
        .with_local_https_tls13_server()
}

pub(super) fn vmess_aes_blazecore_blazecore() -> ProxyTestFixture {
    ProxyTestFixture::new()
        .with_blazecore_vmess_client(VmessCipher::Aes128Gcm)
        .with_blazecore_vmess_server(VmessCipher::Aes128Gcm)
        .with_local_http_server()
}

pub(super) fn vmess_chacha_blazecore_blazecore() -> ProxyTestFixture {
    ProxyTestFixture::new()
        .with_blazecore_vmess_client(VmessCipher::ChaCha20Poly1305)
        .with_blazecore_vmess_server(VmessCipher::ChaCha20Poly1305)
        .with_local_http_server()
}

pub(super) fn reality_vision_https_blazecore_blazecore() -> ProxyTestFixture {
    ProxyTestFixture::new()
        .with_blazecore_reality_vision_client()
        .with_blazecore_reality_vision_server()
        .with_local_https_tls13_server()
}

pub(super) fn reality_vless_blazecore_blazecore() -> ProxyTestFixture {
    ProxyTestFixture::new()
        .with_blazecore_reality_client()
        .with_blazecore_reality_vless_server()
        .with_local_http_server()
}

pub(super) fn vmess_aes_singbox_blazecore() -> ProxyTestFixture {
    ProxyTestFixture::new()
        .with_singbox_vmess_client(VmessCipher::Aes128Gcm)
        .with_blazecore_vmess_server(VmessCipher::Aes128Gcm)
        .with_local_http_server()
}

pub(super) fn vmess_chacha_singbox_blazecore() -> ProxyTestFixture {
    ProxyTestFixture::new()
        .with_singbox_vmess_client(VmessCipher::ChaCha20Poly1305)
        .with_blazecore_vmess_server(VmessCipher::ChaCha20Poly1305)
        .with_local_http_server()
}

pub(super) fn reality_vision_https_singbox_blazecore() -> ProxyTestFixture {
    ProxyTestFixture::new()
        .with_singbox_reality_vision_client()
        .with_blazecore_reality_vision_server()
        .with_local_https_tls13_server()
}

pub(super) fn reality_vless_singbox_blazecore() -> ProxyTestFixture {
    ProxyTestFixture::new()
        .with_singbox_reality_vless_client()
        .with_blazecore_reality_vless_server()
        .with_local_http_server()
}
