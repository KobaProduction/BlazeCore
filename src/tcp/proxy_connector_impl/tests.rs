use super::*;
use crate::config::ResolvedClientProxyConfig;
use crate::resolver::NativeResolver;
use crate::tcp::carrier_dialer::RouteKey;
use std::net::{IpAddr, Ipv4Addr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn mock_resolver() -> Arc<dyn Resolver> {
    Arc::new(NativeResolver::new())
}

mod naive;
#[derive(Debug)]
struct UnopenedDialer(RouteKey);

#[async_trait]
impl CarrierDialer for UnopenedDialer {
    fn route_key(&self) -> &RouteKey {
        &self.0
    }

    async fn open_stream(&self) -> std::io::Result<Box<dyn AsyncStream>> {
        panic!("pool hit must not open a carrier")
    }
}

#[derive(Debug)]
struct PoolProbe {
    open_transport: bool,
}

const PROBE_PAYLOAD: &[u8] = b"cleartext probe";

impl PoolProbe {
    async fn probe(&self, transport: ClientTransport<'_>) -> std::io::Result<()> {
        assert_eq!(transport.route.route_key(), &RouteKey(vec![1]));
        if self.open_transport {
            let mut stream = transport.open.await?;
            stream.write_all(PROBE_PAYLOAD).await?;
            stream.flush().await?;
        }
        Ok(())
    }
}

#[async_trait]
impl TcpClientHandler for PoolProbe {
    fn has_session_pool(&self) -> bool {
        true
    }

    async fn connect_client_tcp(
        &self,
        transport: ClientTransport<'_>,
        _: ResolvedLocation,
    ) -> std::io::Result<TcpClientSetupResult> {
        self.probe(transport).await?;
        Err(std::io::Error::other("TCP pool reached"))
    }

    async fn connect_client_udp(
        &self,
        transport: ClientTransport<'_>,
        _: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        self.probe(transport).await?;
        Err(std::io::Error::other("UDP pool reached"))
    }

    async fn setup_client_tcp_stream(
        &self,
        _: Box<dyn AsyncStream>,
        _: ResolvedLocation,
    ) -> std::io::Result<TcpClientSetupResult> {
        panic!("pool hit must use the lazy connect path")
    }
}

async fn assert_pool_forwarding(connector: &ProxyConnectorImpl) {
    assert!(connector.client_handler.has_session_pool());
    assert!(connector.needs_carrier_dialer());
    let dialer = Arc::new(UnopenedDialer(RouteKey(vec![1])));
    let target = NetLocation::from_str("example.com:443", None)
        .unwrap()
        .into();
    let tcp = connector
        .connect_tcp_with_dialer(dialer.clone(), &target)
        .await;
    assert_eq!(tcp.err().unwrap().to_string(), "TCP pool reached");
    let udp = connector.connect_udp_with_dialer(dialer, target).await;
    assert_eq!(udp.err().unwrap().to_string(), "UDP pool reached");
}
type Handler = Box<dyn TcpClientHandler>;
fn wrapper_handlers(open_transport: bool) -> Vec<(&'static str, Handler)> {
    let tls = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
    );
    let inner = || Box::new(PoolProbe { open_transport }) as Handler;
    vec![
        ("tls", wrap_tls(tls.clone(), inner())),
        ("reality", wrap_reality(inner())),
        ("shadowtls", wrap_shadowtls(tls, inner())),
        ("websocket", wrap_websocket(inner())),
        ("sudoku", wrap_sudoku(inner())),
    ]
}
fn wrap_tls(tls: Arc<rustls::ClientConfig>, inner: Handler) -> Handler {
    Box::new(crate::tls_client_handler::TlsClientHandler::new(
        tls,
        None,
        "localhost".try_into().unwrap(),
        inner,
    ))
}
fn wrap_reality(inner: Handler) -> Handler {
    let mut public_key = [0; 32];
    public_key[0] = 9;
    Box::new(crate::reality::RealityClientHandler::new(
        public_key,
        [0; 8],
        "localhost".try_into().unwrap(),
        vec![],
        inner,
    ))
}
fn wrap_shadowtls(tls: Arc<rustls::ClientConfig>, inner: Handler) -> Handler {
    Box::new(crate::shadow_tls::ShadowTlsClientHandler::new(
        "test".into(),
        tls,
        "localhost".try_into().unwrap(),
        inner,
    ))
}
fn wrap_websocket(inner: Handler) -> Handler {
    Box::new(crate::websocket::WebsocketTcpClientHandler::new(
        "localhost:443".into(),
        None,
        None,
        Default::default(),
        inner,
    ))
}
fn wrap_sudoku(inner: Handler) -> Handler {
    let sudoku: crate::sudoku_mask::SudokuMaskConfig<()> =
        serde_json::from_value(serde_json::json!({"protocol": null})).unwrap();
    Box::new(crate::sudoku_mask::handler::ClientHandler {
        config: sudoku.prepare().unwrap(),
        inner,
    })
}
#[tokio::test]
async fn every_wrapper_forwards_pool_hits_without_opening_the_transport() {
    for (_, client_handler) in wrapper_handlers(false) {
        let connector = ProxyConnectorImpl {
            target_strategy: Default::default(),
            location: NetLocation::from_str("localhost:443", None).unwrap(),
            client_handler,
            xhttp: None,
            requires_udp_carrier: false,
        };
        assert_pool_forwarding(&connector).await;
    }
}

#[tokio::test]
async fn every_wrapper_wraps_the_transport_on_pool_misses() {
    for udp in [false, true] {
        for (name, handler) in wrapper_handlers(true) {
            tokio::time::timeout(
                std::time::Duration::from_secs(2),
                check_wrapper(name, handler, udp),
            )
            .await
            .unwrap_or_else(|_| panic!("wrapper did not emit bytes: {name}, udp={udp}"));
        }
    }
}

async fn check_wrapper(name: &str, handler: Handler, udp: bool) {
    let (client, peer) = tokio::io::duplex(4096);
    let transport = ClientTransport {
        route: Arc::new(UnopenedDialer(RouteKey(vec![1]))),
        open: Box::pin(async { Ok(Box::new(client) as Box<dyn AsyncStream>) }),
    };
    let target = NetLocation::from_str("example.com:443", None)
        .unwrap()
        .into();
    let connect = async {
        if udp {
            let _ = handler.connect_client_udp(transport, target).await;
        } else {
            let _ = handler.connect_client_tcp(transport, target).await;
        }
    };
    tokio::join!(connect, inspect_prefix(peer, name));
}
async fn inspect_prefix(mut peer: tokio::io::DuplexStream, name: &str) {
    let mut prefix = [0; 4];
    peer.read_exact(&mut prefix).await.unwrap();
    match name {
        "websocket" => assert_eq!(&prefix, b"GET "),
        "sudoku" => assert_ne!(&prefix, &PROBE_PAYLOAD[..4]),
        _ => assert_eq!(&prefix[..2], &[0x16, 0x03]),
    }
}
#[tokio::test]
async fn xhttp_pool_hits_do_not_open_the_transport() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let config = crate::config::test_support::from_json(serde_json::json!({
        "address": "localhost:443",
        "protocol": {"type": "xhttp", "mode": "stream-one", "protocol": {"type": "socks"}}
    }))
    .unwrap();
    let mut connector = ProxyConnectorImpl::from_config(config, mock_resolver(), &resources)
        .unwrap()
        .unwrap();
    assert!(connector.xhttp.is_some());
    connector.client_handler = Box::new(PoolProbe {
        open_transport: false,
    });
    assert_pool_forwarding(&connector).await;
}

#[test]
fn malformed_protocol_settings_return_errors_without_validation() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    for protocol in [
        serde_json::json!({"type": "reality", "public_key": "invalid", "sni_hostname": "example.com", "protocol": {"type": "socks"}}),
        serde_json::json!({"type": "reality", "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "protocol": {"type": "socks"}}),
        serde_json::json!({"type": "anytls", "password": "test", "padding_scheme": ["stop=invalid"]}),
        serde_json::json!({"type": "reality", "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "sni_hostname": "127.0.0.1", "protocol": {"type": "socks"}}),
        serde_json::json!({"type": "reality", "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "sni_hostname": "::1", "protocol": {"type": "socks"}}),
        serde_json::json!({"type": "reality", "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "sni_hostname": "example.com", "protocol": {"type": "direct"}}),
        serde_json::json!({"type": "tls", "protocol": {"type": "direct"}}),
        serde_json::json!({"type": "shadowtls", "password": "test", "protocol": {"type": "direct"}}),
        serde_json::json!({"type": "websocket", "protocol": {"type": "direct"}}),
    ] {
        let config = crate::config::test_support::from_json(serde_json::json!({
            "address": "127.0.0.1:443", "protocol": protocol
        }))
        .unwrap();
        assert!(ProxyConnectorImpl::from_config(config, mock_resolver(), &resources).is_err());
    }
}

#[test]
fn test_from_direct_config_returns_none() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let config = ResolvedClientConfig::default();
    assert!(config.protocol.is_direct());
    assert!(
        ProxyConnectorImpl::from_config(config, mock_resolver(), &resources)
            .unwrap()
            .is_none()
    );
}

#[test]
fn test_from_proxy_config_returns_some() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let config = ResolvedClientConfig {
        address: NetLocation::from_ip_addr(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 1080),
        protocol: ResolvedClientProxyConfig::Socks {
            username: None,
            password: None,
            udp_mode: Default::default(),
        },
        ..Default::default()
    };
    let connector = ProxyConnectorImpl::from_config(config, mock_resolver(), &resources).unwrap();
    assert!(connector.is_some());
    let connector = connector.unwrap();
    assert_eq!(connector.proxy_location().port(), 1080);
}
