/// Integration tests for SOCKS protocol
///
/// Tests SOCKS5 server/client implementations
/// Tests interoperability with sing-box
use blazecore_test_support as common;
use common::test_fixture::ProxyTestFixture;

// SOCKS Server Tests (blazecore as server, sing-box as client)

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn test_blazecore_socks_server() -> Result<(), Box<dyn std::error::Error>> {
    ProxyTestFixture::new()
        .with_singbox_socks_client()
        .with_blazecore_socks_server()
        .test_local_http_hostname(1024)
        .await
}

// SOCKS Client Tests (blazecore as client, sing-box as server)

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn test_blazecore_socks_client() -> Result<(), Box<dyn std::error::Error>> {
    ProxyTestFixture::new()
        .with_blazecore_socks_client()
        .with_singbox_socks_server()
        .test_local_http_hostname(1024)
        .await
}

// SOCKS to SOCKS Tests (blazecore client -> blazecore server)

#[tokio::test]
async fn test_blazecore_socks_to_socks() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = ProxyTestFixture::new()
        .with_blazecore_socks_client()
        .with_blazecore_socks_server()
        .with_local_http_server()
        .build()
        .await?;

    let body = fixture.test_local_server("/bytes/1024", false).await?;
    assert_eq!(body, vec![b'X'; 1024]);
    Ok(())
}

// SOCKS client chains with credentials or inside ShadowTLS, where each negotiation
// reply must reach the client before it sends the next request.

const SOCKS_TEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// Opens a tunnel through a blazecore SOCKS inbound to an echo server and checks the echo.
async fn echo_through_socks_inbound(
    inbound_port: u16,
    echo_port: u16,
) -> Result<(), Box<dyn std::error::Error>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut socket = tokio::net::TcpStream::connect(("127.0.0.1", inbound_port)).await?;
    socket.write_all(&[5, 1, 0]).await?;
    let mut method = [0; 2];
    socket.read_exact(&mut method).await?;
    assert_eq!(method, [5, 0]);

    let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&echo_port.to_be_bytes());
    socket.write_all(&request).await?;
    let mut reply = [0; 10];
    socket.read_exact(&mut reply).await?;
    assert_eq!(&reply[..2], &[5, 0], "CONNECT through the chain failed");

    socket.write_all(b"ping").await?;
    let mut echoed = [0; 4];
    socket.read_exact(&mut echoed).await?;
    assert_eq!(&echoed, b"ping");
    Ok(())
}

/// SOCKS listener that routes every connection through the requested outbound.
fn socks_chain_document(
    inbound_port: u16,
    upstream_port: u16,
    protocol: serde_json::Value,
) -> serde_json::Value {
    serde_json::json!({
        "version":1,
        "inbounds":{"entry":{"listen":format!("127.0.0.1:{inbound_port}"),
                             "protocol":{"type":"socks"},"routing":"main"}},
        "outbounds":{"upstream":{"server":format!("127.0.0.1:{upstream_port}"),"protocol":protocol}},
        "routing":{
            "main":{"default":{"type":"route","target":"upstream"}},
            "direct":{"default":{"type":"route","target":"direct"}}
        }
    })
}

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn test_blazecore_socks_client_with_auth_to_singbox() -> Result<(), Box<dyn std::error::Error>>
{
    let mut ports = common::port_helper::PortHelper::new();
    let (_, singbox_port) = ports.get_localhost_listener_port();
    let (_, inbound_port) = ports.get_localhost_listener_port();
    let (_, echo_port) = ports.get_localhost_listener_port();
    let _echo = common::test_servers::start_tcp_stream_echo_server("127.0.0.1", echo_port).await?;
    let (_singbox, _singbox_config) = start_authenticated_peer(singbox_port)?;
    let config = socks_chain_document(
        inbound_port,
        singbox_port,
        serde_json::json!({"type":"socks","username":"user","password":"pass"}),
    );
    let (_blazecore, _blazecore_config) =
        common::test_fixture::start_blazecore_server(&config.to_string())?;
    ports.wait_for_all_ports().await?;

    tokio::time::timeout(
        SOCKS_TEST_TIMEOUT,
        echo_through_socks_inbound(inbound_port, echo_port),
    )
    .await?
}

#[cfg(feature = "optional-peer-tests")]
fn start_authenticated_peer(
    singbox_port: u16,
) -> common::TestResult<(common::process::ProcessGuard, tempfile::NamedTempFile)> {
    let (_singbox, _singbox_config) = common::test_fixture::start_singbox_server(&format!(
        include_str!("socks_integration/blazecore_socks_client_with_auth_to_singbox.json.in"),
        singbox_port = singbox_port
    ))?;
    Ok((_singbox, _singbox_config))
}

#[tokio::test]
async fn test_blazecore_socks_to_socks_with_auth() -> Result<(), Box<dyn std::error::Error>> {
    let mut ports = common::port_helper::PortHelper::new();
    let (_, server_port) = ports.get_localhost_listener_port();
    let (_, inbound_port) = ports.get_localhost_listener_port();
    let (_, echo_port) = ports.get_localhost_listener_port();
    let _echo = common::test_servers::start_tcp_stream_echo_server("127.0.0.1", echo_port).await?;
    let protocol = serde_json::json!({"type":"socks","username":"user","password":"pass"});
    let mut config = socks_chain_document(inbound_port, server_port, protocol.clone());
    config["inbounds"]["upstream"] = serde_json::json!({
        "listen":format!("127.0.0.1:{server_port}"), "protocol":protocol, "routing":"direct"
    });
    let (_blazecore, _blazecore_config) =
        common::test_fixture::start_blazecore_server(&config.to_string())?;
    ports.wait_for_all_ports().await?;

    tokio::time::timeout(
        SOCKS_TEST_TIMEOUT,
        echo_through_socks_inbound(inbound_port, echo_port),
    )
    .await?
}

/// The configuration that regressed when the client first waited for each reply: the
/// blazecore SOCKS server did not flush its replies inside ShadowTLS.
#[tokio::test]
async fn test_blazecore_socks_over_shadowtls() -> Result<(), Box<dyn std::error::Error>> {
    let (cert_path, key_path) = common::certs::generate_test_cert_files()?;
    for authenticated in [false, true] {
        shadowtls_case(authenticated, &cert_path, &key_path).await?;
    }
    Ok(())
}

async fn shadowtls_case(
    authenticated: bool,
    cert_path: &tempfile::TempPath,
    key_path: &tempfile::TempPath,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut ports = common::port_helper::PortHelper::new();
    let (_, server_port) = ports.get_localhost_listener_port();
    let (_, inbound_port) = ports.get_localhost_listener_port();
    let (_, echo_port) = ports.get_localhost_listener_port();
    let _echo = common::test_servers::start_tcp_stream_echo_server("127.0.0.1", echo_port).await?;
    let (mut config, socks) = shadowtls_chain(authenticated, inbound_port, server_port);
    set_shadowtls_target(&mut config, socks, server_port, cert_path, key_path);
    let (_blazecore, _blazecore_config) =
        common::test_fixture::start_blazecore_server(&config.to_string())?;
    ports.wait_for_all_ports().await?;

    tokio::time::timeout(
        SOCKS_TEST_TIMEOUT,
        echo_through_socks_inbound(inbound_port, echo_port),
    )
    .await??;
    Ok(())
}

fn shadowtls_chain(
    authenticated: bool,
    inbound_port: u16,
    server_port: u16,
) -> (serde_json::Value, serde_json::Value) {
    let mut socks = serde_json::json!({"type":"socks"});
    if authenticated {
        socks["username"] = "user".into();
        socks["password"] = "pass".into();
    }
    let config = socks_chain_document(
        inbound_port,
        server_port,
        serde_json::json!({
            "type":"shadowtls","password":"shadowtls-pass","sni_hostname":"test.local",
            "protocol":socks
        }),
    );
    (config, socks)
}

fn set_shadowtls_target(
    config: &mut serde_json::Value,
    socks: serde_json::Value,
    server_port: u16,
    cert_path: &tempfile::TempPath,
    key_path: &tempfile::TempPath,
) {
    config["inbounds"]["upstream"] = serde_json::json!({
        "listen":format!("127.0.0.1:{server_port}"),
        "routing":"direct",
        "protocol":{
            "type":"tls",
            "shadowtls_targets":{
                "test.local":{
                    "password":"shadowtls-pass",
                    "handshake":{
                        "cert":AsRef::<std::path::Path>::as_ref(cert_path),
                        "key":AsRef::<std::path::Path>::as_ref(key_path)
                    },
                    "protocol":socks
                }
            }
        }
    });
}
