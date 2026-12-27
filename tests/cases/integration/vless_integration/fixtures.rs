use super::*;
use common::test_servers::{generate_test_cert, start_local_http_server};

pub(super) async fn start_small_http_upload()
-> common::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = common::port_helper::PortHelper::new();
    let vless = port_helper.get_listener_port();
    let http_addr = port_helper.get_listener_port();
    let origin_http = port_helper.get_listener_port();
    let local_server = start_local_http_server(&origin_http.0, origin_http.1).await?;
    let (cert_temp_path, key_temp_path) = generate_test_cert()?;
    let blazecore_config = vision_tls_server_settings(&vless, (&cert_temp_path, &key_temp_path));
    let singbox_config = proxy_chain_to_https_singbox_settings(&http_addr, &vless);
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox = start_singbox_server(&singbox_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![singbox, blazecore],
        _certs: vec![key_temp_path, cert_temp_path],
        _echoes: vec![local_server],
    };
    Ok((servers, http_addr, origin_http))
}

pub(super) async fn start_small_https_tls13_upload()
-> common::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = common::port_helper::PortHelper::new();
    let vless = port_helper.get_listener_port();
    let http_addr = port_helper.get_listener_port();
    let origin_https = port_helper.get_listener_port();
    let (vless_cert, vless_key) = generate_test_cert()?;
    let (local_cert, local_key) = generate_test_cert()?;
    let origin = start_https(&origin_https, &local_cert, &local_key).await?;
    let blazecore_config = vision_tls_server_settings(&vless, (&vless_cert, &vless_key));
    let singbox_config = proxy_chain_to_https_singbox_settings(&http_addr, &vless);
    let servers = start_chain(
        blazecore_config,
        singbox_config,
        [local_key, local_cert, vless_key, vless_cert],
        origin,
    )?;
    port_helper.wait_for_all_ports().await?;
    Ok((servers, http_addr, origin_https))
}

pub(super) async fn start_proxy_chain_to_https()
-> common::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = common::port_helper::PortHelper::new();
    let vision_vless = port_helper.get_listener_port();
    let non_vision_vless = port_helper.get_listener_port();
    let http_proxy = port_helper.get_listener_port();
    let origin_https = port_helper.get_listener_port();
    let (vision_cert, vision_key) = generate_test_cert()?;
    let (https_cert, https_key) = generate_test_cert()?;
    let origin = start_https(&origin_https, &https_cert, &https_key).await?;
    let certs = (&vision_cert, &vision_key);
    let (core, peer) =
        proxy_chain_to_https_configs(&vision_vless, &http_proxy, &non_vision_vless, certs);
    let paths = [https_key, https_cert, vision_key, vision_cert];
    let servers = start_chain(core, peer, paths, origin)?;
    port_helper.wait_for_all_ports().await?;
    Ok((servers, http_proxy, origin_https))
}

pub(super) async fn start_server_with_singbox_detour_chain()
-> common::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = common::port_helper::PortHelper::new();
    let [vision_vless, non_vision_vless, http_proxy, origin_https] =
        std::array::from_fn(|_| port_helper.get_listener_port());
    let (vision_cert, vision_key) = generate_test_cert()?;
    let (https_cert, https_key) = generate_test_cert()?;
    let origin = start_https(&origin_https, &https_cert, &https_key).await?;
    let certs = (&vision_cert, &vision_key);
    let (core, peer) = server_with_singbox_detour_chain_configs(
        &vision_vless,
        &http_proxy,
        &non_vision_vless,
        certs,
    );
    let paths = [https_key, https_cert, vision_key, vision_cert];
    let servers = start_chain(core, peer, paths, origin)?;
    port_helper.wait_for_all_ports().await?;
    Ok((servers, http_proxy, origin_https))
}

pub(super) async fn start_server_with_http_detour_chain()
-> common::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = common::port_helper::PortHelper::new();
    let vision_vless = port_helper.get_listener_port();
    let http_proxy = port_helper.get_listener_port();
    let peer_http = port_helper.get_listener_port();
    let origin_https = port_helper.get_listener_port();
    let (vision_cert, vision_key) = generate_test_cert()?;
    let (https_cert, https_key) = generate_test_cert()?;
    let origin = start_https(&origin_https, &https_cert, &https_key).await?;
    let certs = (&vision_cert, &vision_key);
    let (core, peer) =
        server_with_http_detour_chain_configs(&vision_vless, &http_proxy, &peer_http, certs);
    let paths = [https_key, https_cert, vision_key, vision_cert];
    let servers = start_chain(core, peer, paths, origin)?;
    port_helper.wait_for_all_ports().await?;
    Ok((servers, peer_http, origin_https))
}

async fn start_https(
    addr: &RelayAddress,
    cert: &tempfile::TempPath,
    key: &tempfile::TempPath,
) -> std::io::Result<common::test_servers::TestServer> {
    use common::test_servers::{TlsVersion, start_local_https_server};
    start_local_https_server(
        &addr.0,
        addr.1,
        AsRef::<Path>::as_ref(cert),
        AsRef::<Path>::as_ref(key),
        TlsVersion::Tls13Only,
    )
    .await
}
fn start_chain(
    core: String,
    peer: String,
    certs: [tempfile::TempPath; 4],
    origin: common::test_servers::TestServer,
) -> Result<Servers, Box<dyn std::error::Error>> {
    let blazecore = start_blazecore_server(&core)?;
    let singbox = start_singbox_server(&peer)?;
    Ok(Servers {
        _proxies: vec![singbox, blazecore],
        _certs: certs.into(),
        _echoes: vec![origin],
    })
}

fn proxy_chain_to_https_configs(
    vision_vless: &RelayAddress,
    http_proxy: &RelayAddress,
    non_vision_vless: &RelayAddress,
    certs: (&tempfile::TempPath, &tempfile::TempPath),
) -> (String, String) {
    let blazecore_config =
        proxy_chain_to_https_blazecore_settings(non_vision_vless, vision_vless, certs);
    let singbox_config = build_proxy_chain_to_https_singbox_settings(http_proxy, vision_vless);
    (blazecore_config, singbox_config)
}

fn server_with_singbox_detour_chain_configs(
    vision_vless: &RelayAddress,
    http_proxy: &RelayAddress,
    non_vision_vless: &RelayAddress,
    certs: (&tempfile::TempPath, &tempfile::TempPath),
) -> (String, String) {
    let blazecore_config =
        server_with_singbox_detour_chain_blazecore_settings(non_vision_vless, vision_vless, certs);
    let singbox_config = server_with_singbox_detour_chain_singbox_settings(
        http_proxy,
        non_vision_vless,
        vision_vless,
    );
    (blazecore_config, singbox_config)
}

fn server_with_http_detour_chain_configs(
    vision_vless: &RelayAddress,
    http_proxy: &RelayAddress,
    peer_http: &RelayAddress,
    certs: (&tempfile::TempPath, &tempfile::TempPath),
) -> (String, String) {
    let blazecore_config =
        server_with_http_detour_chain_blazecore_settings(http_proxy, vision_vless, certs);
    let singbox_config =
        server_with_http_detour_chain_singbox_settings(peer_http, http_proxy, vision_vless);
    (blazecore_config, singbox_config)
}

pub(super) fn vision_proxy() -> ProxyTestFixture {
    ProxyTestFixture::new()
        .with_singbox_vision_client()
        .with_blazecore_vision_server()
}
