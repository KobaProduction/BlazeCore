use super::*;
use crate::resolver::Resolver;
use crate::resources::ResourceScope;
use crate::{
    address::NetLocationMask,
    client_proxy_chain::{ClientChainGroup, ClientProxyChain, InitialHopEntry},
    client_proxy_selector::{ClientProxySelector, ConnectAction, ConnectRule},
    tcp::{
        proxy_connector_impl::ProxyConnectorImpl,
        tcp_handler::{TcpServerHandler, TcpServerSetupResult},
    },
};
use tokio::io::DuplexStream;
type Peers = mpsc::UnboundedReceiver<DuplexStream>;
type Config = Arc<rustls::ServerConfig>;
type TlsPeer = Peer<tokio_rustls::server::TlsStream<DuplexStream>>;
type Task = tokio::task::JoinHandle<()>;

pub(super) async fn reuse() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let server_config = tls_config();
    for chained in [false, true] {
        check_reuse(&resources, &server_config, chained).await;
    }
}
fn tls_config() -> Config {
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(
                    certificate.signing_key.serialize_der(),
                )
                .into(),
            )
            .unwrap(),
    )
}
async fn check_reuse(resources: &Arc<ResourceScope>, server_config: &Config, chained: bool) {
    let (a, peers_a) = dialer(1);
    let (b, peers_b) = dialer(2);
    let handshakes = Arc::new(AtomicUsize::new(0));

    let servers = [peers_a, peers_b]
        .map(|peers| tokio::spawn(serve(peers, server_config.clone(), handshakes.clone())));
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let chain = chain(&a, &b, chained, tls_proxy(&resolver, resources));
    tokio::time::timeout(Duration::from_secs(10), exchange(&chain, &resolver))
        .await
        .unwrap();
    check_counts(&a, &b, &handshakes, chained);
    for server in servers {
        server.abort();
        let _ = server.await;
    }
}
fn check_counts(a: &Dialer, b: &Dialer, handshakes: &AtomicUsize, chained: bool) {
    assert_eq!(a.calls.load(Ordering::Relaxed), 1);
    assert_eq!(b.calls.load(Ordering::Relaxed), usize::from(chained));
    assert_eq!(
        handshakes.load(Ordering::Relaxed),
        if chained { 2 } else { 1 }
    );
}
async fn serve(mut peers: Peers, config: Config, handshakes: Arc<AtomicUsize>) {
    let mut sessions = tokio::task::JoinSet::new();
    while let Some(io) = peers.recv().await {
        sessions.spawn(tls_session(io, config.clone(), handshakes.clone()));
    }
}
async fn tls_session(io: DuplexStream, config: Config, handshakes: Arc<AtomicUsize>) {
    let tls = tokio_rustls::TlsAcceptor::from(config)
        .accept(io)
        .await
        .unwrap();
    handshakes.fetch_add(1, Ordering::Relaxed);
    let mut peer = Peer::new(tls).await;
    assert_eq!(peer.frame().await.cmd, Command::Settings);
    peer.send(Command::ServerSettings, 0, b"v=2").await;
    echo(peer).await;
}
async fn echo(mut peer: TlsPeer) {
    let mut destination = false;
    let mut uot_header = false;
    loop {
        let frame = peer.frame().await;
        match frame.cmd {
            Command::Syn => destination = true,
            Command::Psh if destination => {
                destination = false;
                uot_header = read_destination(&mut peer, frame).await;
            }
            Command::Psh if uot_header => uot_header = read_uot(&mut peer, frame).await,
            Command::Psh => peer.send(Command::Psh, frame.stream_id, &frame.data).await,
            _ => {}
        }
    }
}
async fn read_uot(peer: &mut TlsPeer, frame: Frame) -> bool {
    // The current client writes connect flag and destination separately.
    if frame.data.len() <= 1 {
        return true;
    }
    peer.send(Command::SynAck, frame.stream_id, b"").await;
    false
}
async fn read_destination(peer: &mut TlsPeer, frame: Frame) -> bool {
    let uot_header = frame
        .data
        .windows(crate::uot::UOT_V2_MAGIC_ADDRESS.len())
        .any(|bytes| bytes == crate::uot::UOT_V2_MAGIC_ADDRESS.as_bytes());
    if !uot_header {
        peer.send(Command::SynAck, frame.stream_id, b"").await;
    }
    uot_header
}
fn tls_proxy(resolver: &Arc<dyn Resolver>, resources: &Arc<ResourceScope>) -> ProxyConnectorImpl {
    let config = crate::config::test_support::from_json(serde_json::json!({
        "address": "localhost:443",
        "protocol": {
            "type": "tls",
            "sni_hostname": "localhost",
            "verify": false,
            "protocol": {
                "type": "anytls",
                "password": "test",
                "padding_scheme": ["stop=1", "0=0-0"]
            }
        }
    }))
    .unwrap();
    ProxyConnectorImpl::from_config(config, resolver.clone(), resources)
        .unwrap()
        .unwrap()
}
fn chain(
    a: &Arc<Dialer>,
    b: &Arc<Dialer>,
    chained: bool,
    proxy: ProxyConnectorImpl,
) -> ClientProxyChain {
    if chained {
        ClientProxyChain::new(
            vec![
                InitialHopEntry::Direct(a.clone()),
                InitialHopEntry::Direct(b.clone()),
            ],
            vec![vec![Box::new(proxy)]],
        )
    } else {
        ClientProxyChain::new(
            vec![InitialHopEntry::Proxy {
                socket: a.clone(),
                proxy: Box::new(proxy),
            }],
            vec![],
        )
    }
}
async fn exchange(chain: &ClientProxyChain, resolver: &Arc<dyn Resolver>) {
    tcp(chain, resolver).await;
    udp(chain, resolver).await;
}
async fn tcp(chain: &ClientProxyChain, resolver: &Arc<dyn Resolver>) {
    for _ in 0..4 {
        let mut stream = chain
            .connect_tcp(target(), resolver)
            .await
            .unwrap()
            .client_stream;
        stream.write_all(b"tcp").await.unwrap();
        let mut response = [0; 3];
        stream.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"tcp");
        stream.shutdown().await.unwrap();
        drop(stream);
    }
}
async fn udp(chain: &ClientProxyChain, resolver: &Arc<dyn Resolver>) {
    for _ in 0..4 {
        let mut udp = chain
            .connect_udp_bidirectional(resolver, target())
            .await
            .unwrap();
        let mut response = [0; 3];
        assert_message_echo(&mut *udp, b"udp", &mut response).await;
        udp.shutdown_message().await.unwrap();
    }
}
pub(super) async fn close() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for two_hops in [false, true] {
            check_close(two_hops).await;
        }
    })
    .await
    .expect("idle chain retained a carrier after drop");
}

async fn check_close(two_hops: bool) {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let resolver: Arc<dyn crate::resolver::Resolver> =
        Arc::new(crate::resolver::NativeResolver::new());
    let (socket, sockets) = dialer(1);
    let (inner, inner_peers) = dialer(2);

    let handler = two_hops.then(|| server_handler(&inner, &resolver, &resources));
    let (mut peers, server) = start_server(handler, sockets, inner_peers);
    let chain = idle_chain(&socket, &resolver, &resources, two_hops);
    let mut peer = use_chain(&chain, &resolver, &mut peers).await;
    assert_eq!(socket.calls.load(Ordering::Relaxed), 1);
    assert_eq!(inner.calls.load(Ordering::Relaxed), usize::from(two_hops));
    drop(chain);
    assert_eq!(peer.io.read(&mut [0; 1]).await.unwrap(), 0);
    if let Some(server) = server {
        server.await.unwrap();
    }
}

fn start_server(
    handler: Option<super::super::AnyTlsServerHandler>,
    sockets: Peers,
    inner_peers: Peers,
) -> (Peers, Option<Task>) {
    if let Some(handler) = handler {
        (
            inner_peers,
            Some(tokio::spawn(run_server(handler, sockets))),
        )
    } else {
        (sockets, None)
    }
}
fn server_handler(
    inner: &Arc<Dialer>,
    resolver: &Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
) -> super::super::AnyTlsServerHandler {
    let chain = ClientProxyChain::new(vec![InitialHopEntry::Direct(inner.clone())], vec![]);
    let selector = Arc::new(ClientProxySelector::new(vec![ConnectRule::new(
        vec![NetLocationMask::ANY],
        ConnectAction::new_allow(None, ClientChainGroup::new(vec![chain])),
    )]));
    super::super::AnyTlsServerHandler::new(
        vec![("test".into(), "test".into())],
        Arc::new(PaddingFactory::new(b"stop=1\n0=0-0").unwrap()),
        super::super::ServerRoutes::new(resolver.clone(), selector, false),
        None,
        resources,
    )
}
async fn run_server(handler: super::super::AnyTlsServerHandler, mut sockets: Peers) {
    let io = sockets.recv().await.unwrap();
    let TcpServerSetupResult::Session(run) =
        handler.setup_server_stream(Box::new(io)).await.unwrap()
    else {
        panic!()
    };
    run.await;
}
fn proxy(resolver: &Arc<dyn Resolver>, resources: &Arc<ResourceScope>) -> ProxyConnectorImpl {
    let config = crate::config::test_support::from_json(serde_json::json!({
        "address": "127.0.0.1:443",
        "protocol": {
            "type": "anytls",
            "password": "test",
            "padding_scheme": ["stop=1", "0=0-0"],
            "min_idle_session": 1
        }
    }))
    .unwrap();
    ProxyConnectorImpl::from_config(config, resolver.clone(), resources)
        .unwrap()
        .unwrap()
}
fn idle_chain(
    socket: &Arc<Dialer>,
    resolver: &Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
    two_hops: bool,
) -> ClientProxyChain {
    let proxy = || proxy(resolver, resources);
    let initial = if two_hops {
        InitialHopEntry::Proxy {
            socket: socket.clone(),
            proxy: Box::new(proxy()),
        }
    } else {
        InitialHopEntry::Direct(socket.clone())
    };
    ClientProxyChain::new(vec![initial], vec![vec![Box::new(proxy())]])
}
async fn use_chain(
    chain: &ClientProxyChain,
    resolver: &Arc<dyn Resolver>,
    peers: &mut Peers,
) -> Peer {
    let mut stream = connect_stream(chain, resolver).await;
    let mut peer = Peer::new(peers.recv().await.unwrap()).await;
    for id in 1..=4 {
        peer.opened(id).await;
        peer.send(Command::Psh, id, b"ok").await;
        stream.read_exact(&mut [0; 2]).await.unwrap();
        stream.shutdown().await.unwrap();
        assert_eq!(peer.frame().await.cmd, Command::Fin);
        if id < 4 {
            stream = connect_stream(chain, resolver).await;
        }
    }
    drop(stream);
    peer
}
async fn connect_stream(
    chain: &ClientProxyChain,
    resolver: &Arc<dyn Resolver>,
) -> Box<dyn AsyncStream> {
    chain
        .connect_tcp(target(), resolver)
        .await
        .unwrap()
        .client_stream
}
