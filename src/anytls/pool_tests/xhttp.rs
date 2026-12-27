use super::*;
use crate::{
    address::NetLocationMask,
    client_proxy_chain::{ClientChainGroup, ClientProxyChain, InitialHopEntry},
    client_proxy_selector::{ClientProxySelector, ConnectAction, ConnectRule},
    resolver::{NativeResolver, Resolver},
    tcp::{
        proxy_connector::ProxyConnector,
        proxy_connector_impl::ProxyConnectorImpl,
        socket_connector_impl::SocketConnectorImpl,
        tcp_handler::{TcpServerHandler, TcpServerSetupResult},
        tcp_server_handler_factory::create_tcp_server_handler,
    },
};
use serde_json::json;
use tokio::{
    net::{TcpListener, UdpSocket},
    task::JoinSet,
};

#[tokio::test]
async fn h1_stream_one_reuses_a_live_carrier_for_tcp_and_uot() {
    tokio::time::timeout(Duration::from_secs(15), async {
        for disable_reuse in [false, true] {
            check_reuse(disable_reuse).await;
        }
    })
    .await
    .expect("AnyTLS-over-XHTTP exchange stalled");
}

use crate::resources::ResourceScope;
struct Fixture {
    dialer: Arc<NetworkDialer>,
    proxy: ProxyConnectorImpl,
    accepted: Arc<AtomicUsize>,
}

async fn check_reuse(disable_reuse: bool) {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let mut tasks = JoinSet::new();
    let fixture = fixture(&mut tasks, &resources, disable_reuse).await;
    let tcp_target = tcp_echo(&mut tasks).await;
    let udp_target = udp_echo(&mut tasks).await;

    let exchange = fixture.exchange(tcp_target, udp_target, disable_reuse);
    tokio::select! {
        () = exchange => {}
        _result = tasks.join_next() => panic!("fixture ended early: {_result:?}"),
    }
    tasks.shutdown().await;
}

async fn fixture(
    tasks: &mut JoinSet<()>,
    resources: &Arc<ResourceScope>,
    disable_reuse: bool,
) -> Fixture {
    let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());

    let server = server(&resolver, resources);
    let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let address = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    let dialer = Arc::new(NetworkDialer {
        address: address.clone(),
        calls: AtomicUsize::new(0),
        key: RouteKey(vec![1]),
    });
    let proxy = proxy(&address, disable_reuse, resolver, resources);
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = accepted.clone();
    tasks.spawn(serve(listener, server, count));
    Fixture {
        dialer,
        proxy,
        accepted,
    }
}
fn selector() -> Arc<ClientProxySelector> {
    Arc::new(ClientProxySelector::new(vec![ConnectRule::new(
        vec![NetLocationMask::ANY],
        ConnectAction::new_allow(
            None,
            ClientChainGroup::new(vec![ClientProxyChain::new(
                vec![InitialHopEntry::Direct(Arc::new(
                    SocketConnectorImpl::new_tcp(None, true),
                ))],
                vec![],
            )]),
        ),
    )]))
}
fn server(
    resolver: &Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
) -> Arc<dyn TcpServerHandler> {
    let selector = selector();
    create_tcp_server_handler(
        crate::config::test_support::from_json(json!({
            "type": "xhttp",
            "http_version": "h1",
            "path": "/anytls",
            "protocol": {
                "type": "anytls",
                "users": [{"name": "test", "password": "test"}],
                "padding_scheme": ["stop=1", "0=0-0"]
            }
        }))
        .unwrap(),
        &selector,
        resolver,
        None,
        resources,
    )
    .unwrap()
    .into()
}
fn proxy(
    address: &str,
    disable_reuse: bool,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
) -> ProxyConnectorImpl {
    let config = crate::config::test_support::from_json(json!({
        "address": address,
        "protocol": {
            "type": "xhttp",
            "http_version": "h1",
            "mode": "stream-one",
            "path": "/anytls",
            "protocol": {
                "type": "anytls",
                "password": "test",
                "disable_reuse": disable_reuse,
                "padding_scheme": ["stop=1", "0=0-0"]
            }
        }
    }))
    .unwrap();
    ProxyConnectorImpl::from_config(config, resolver, resources)
        .unwrap()
        .unwrap()
}
async fn serve(listener: TcpListener, server: Arc<dyn TcpServerHandler>, count: Arc<AtomicUsize>) {
    let mut sessions = JoinSet::new();
    loop {
        tokio::select! {
                        _socket = listener.accept() => {
                            let (socket, _) = _socket.unwrap();
                            count.fetch_add(1, Ordering::Relaxed);
                            let server = server.clone();
        sessions.spawn(run_session(socket,server));
                        }
                        _result = sessions.join_next(), if !sessions.is_empty() => {
                            _result.unwrap().unwrap();
                        }
                    }
    }
}
async fn run_session(socket: tokio::net::TcpStream, server: Arc<dyn TcpServerHandler>) {
    let result = server.setup_server_stream(Box::new(socket)).await.unwrap();
    let TcpServerSetupResult::Session(run) = result else {
        panic!("expected XHTTP session");
    };
    run.await;
}
async fn tcp_echo(tasks: &mut JoinSet<()>) -> ResolvedLocation {
    let echo = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let tcp_target: ResolvedLocation = NetLocation::from_str(
        &format!("127.0.0.1:{}", echo.local_addr().unwrap().port()),
        None,
    )
    .unwrap()
    .into();
    tasks.spawn(serve_echo(echo));
    tcp_target
}
async fn serve_echo(echo: TcpListener) {
    let mut clients = JoinSet::new();
    loop {
        tokio::select! {
            _socket = echo.accept() => {
                let (mut socket, _) = _socket.unwrap();
                clients.spawn(async move {
                    let (mut reader, mut writer) = socket.split();
                    tokio::io::copy(&mut reader, &mut writer).await.unwrap();
                });
            }
            _result = clients.join_next(), if !clients.is_empty() => {
                _result.unwrap().unwrap();
            }
        }
    }
}
async fn udp_echo(tasks: &mut JoinSet<()>) -> ResolvedLocation {
    let echo = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let udp_target: ResolvedLocation = NetLocation::from_str(
        &format!("127.0.0.1:{}", echo.local_addr().unwrap().port()),
        None,
    )
    .unwrap()
    .into();
    tasks.spawn(async move {
        let mut buffer = [0; 2048];
        loop {
            let (size, source) = echo.recv_from(&mut buffer).await.unwrap();
            assert_eq!(echo.send_to(&buffer[..size], source).await.unwrap(), size);
        }
    });
    udp_target
}
impl Fixture {
    async fn exchange(
        &self,
        tcp_target: ResolvedLocation,
        udp_target: ResolvedLocation,
        disable_reuse: bool,
    ) {
        self.exchange_tcp(&tcp_target).await;
        let mut udp = self.exchange_udp(udp_target).await;
        let expected = if disable_reuse { 5 } else { 1 };
        assert_eq!(self.accepted.load(Ordering::Relaxed), expected);
        assert_eq!(self.dialer.calls.load(Ordering::Relaxed), expected);
        let mut busy = self.busy(&tcp_target).await;
        assert_eq!(self.accepted.load(Ordering::Relaxed), expected + 1);
        udp.shutdown_message().await.unwrap();
        busy.shutdown().await.unwrap();
    }
    async fn exchange_tcp(&self, tcp_target: &ResolvedLocation) {
        for marker in 0..4 {
            let mut tcp = self
                .proxy
                .connect_tcp_with_dialer(self.dialer.clone(), tcp_target)
                .await
                .unwrap()
                .client_stream;
            let payload = vec![marker; 8192];
            tcp.write_all(&payload).await.unwrap();
            tcp.flush().await.unwrap();
            let mut response = vec![0; payload.len()];
            tcp.read_exact(&mut response).await.unwrap();
            assert_eq!(response, payload);
            tcp.shutdown().await.unwrap();
        }
    }
    async fn exchange_udp(&self, udp_target: ResolvedLocation) -> Box<dyn AsyncMessageStream> {
        let mut udp = self
            .proxy
            .connect_udp_with_dialer(self.dialer.clone(), udp_target)
            .await
            .unwrap();
        for marker in 0..4 {
            let payload = [marker; 32];
            let mut bytes = [0; 64];
            assert_message_echo(&mut *udp, &payload, &mut bytes).await;
        }
        udp
    }
    async fn busy(&self, tcp_target: &ResolvedLocation) -> Box<dyn AsyncStream> {
        let mut busy = self
            .proxy
            .connect_tcp_with_dialer(self.dialer.clone(), tcp_target)
            .await
            .unwrap()
            .client_stream;
        busy.write_all(b"busy").await.unwrap();
        let mut response = [0; 4];
        busy.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"busy");
        busy
    }
}
