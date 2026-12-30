use std::{sync::Arc, time::Duration};

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{
    client_proxy_chain::{ClientProxyChain, InitialHopEntry},
    config::Config,
    resolver::{NativeResolver, Resolver},
    tcp::{proxy_connector_impl::ProxyConnectorImpl, socket_connector_impl::SocketConnectorImpl},
};

mod routed_cookie;

#[tokio::test]
async fn all_modes_and_carriers_exchange_data_before_upload_eof() {
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut targets = Targets::new().await;
    let tls = Tls {
        cert: certificate.cert.pem(),
        key: certificate.signing_key.serialize_pem(),
    };
    for (version, peer_limit, local_limit) in cases() {
        for mode in ["packet-up", "stream-up", "stream-one"] {
            let case = Case {
                version,
                mode,
                peer_limit,
                local_limit,
            };
            case.check(&mut targets, &tls).await;
        }
    }
}
fn cases() -> [(&'static str, usize, usize); 7] {
    [
        ("h1", 128, 128),
        ("h2", 128, 128),
        ("h3", 128, 128),
        ("h2", 1, 128),
        ("h3", 1, 128),
        ("h2", 128, 1),
        ("h3", 128, 1),
    ]
}
use crate::{async_stream::AsyncStream, resources::ResourceScope};
use tokio::{sync::mpsc::Receiver, task::JoinSet};
type Stream = Box<dyn AsyncStream>;
type Handles = Vec<tokio::task::JoinHandle<()>>;
type Value = serde_json::Value;
struct Tls {
    cert: String,
    key: String,
}
struct Targets {
    target: String,
    half_close_target: String,
    sink_target: String,
    uploads: Receiver<Vec<u8>>,
    transfers: Receiver<usize>,
    _tasks: JoinSet<()>,
    resolver: Arc<dyn Resolver>,
}
impl Targets {
    async fn new() -> Self {
        let mut tasks = JoinSet::new();
        let target = echo(&mut tasks).await;
        let (half_close_target, uploads) = half_close(&mut tasks).await;
        let (sink_target, transfers) = sink(&mut tasks).await;
        Self {
            target,
            half_close_target,
            sink_target,
            uploads,
            transfers,
            _tasks: tasks,
            resolver: Arc::new(NativeResolver::new()),
        }
    }
}
async fn echo(echo_tasks: &mut JoinSet<()>) -> String {
    let echo = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let target = format!("127.0.0.1:{}", echo.local_addr().unwrap().port());
    echo_tasks.spawn(async move {
        let mut clients = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _result = echo.accept() => {
                    let (mut socket, _) = _result.unwrap();
                    clients.spawn(async move {
                        let (mut read, mut write) = socket.split();
                        let _ = tokio::io::copy(&mut read, &mut write).await;
                    });
                }
                _ = clients.join_next(), if !clients.is_empty() => {}
            }
        }
    });
    target
}
async fn half_close(echo_tasks: &mut JoinSet<()>) -> (String, Receiver<Vec<u8>>) {
    let half_close = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let half_close_target = format!("127.0.0.1:{}", half_close.local_addr().unwrap().port());
    let (received, uploads) = tokio::sync::mpsc::channel(1);
    echo_tasks.spawn(async move {
        while let Ok((mut socket, _)) = half_close.accept().await {
            socket.write_all(b"fin").await.unwrap();
            socket.shutdown().await.unwrap();
            let mut upload = Vec::new();
            socket.read_to_end(&mut upload).await.unwrap();
            received.send(upload).await.unwrap();
        }
    });
    (half_close_target, uploads)
}
async fn read_upload(socket: &mut tokio::net::TcpStream, buffer: &mut [u8]) -> usize {
    let mut total = 0;
    while total < 8 * 1024 * 1024 {
        let size = socket.read(buffer).await.unwrap();
        assert_ne!(size, 0, "packet upload was cut off after {total} bytes");
        assert!(buffer[..size].iter().all(|byte| *byte == 83));
        total += size;
        tokio::time::sleep(Duration::from_millis(4)).await;
    }
    total
}
async fn sink(echo_tasks: &mut JoinSet<()>) -> (String, Receiver<usize>) {
    let sink = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let sink_target = format!("127.0.0.1:{}", sink.local_addr().unwrap().port());
    let (finished, transfers) = tokio::sync::mpsc::channel(1);
    echo_tasks.spawn(async move {
        while let Ok((mut socket, _)) = sink.accept().await {
            let mut buffer = [0; 16 * 1024];
            let total = read_upload(&mut socket, &mut buffer).await;
            finished.send(total).await.unwrap();
            let _ = socket.read(&mut buffer).await;
        }
    });
    (sink_target, transfers)
}
#[derive(Clone, Copy)]
struct Case {
    version: &'static str,
    mode: &'static str,
    peer_limit: usize,
    local_limit: usize,
}
struct Runtime {
    resolver: Arc<dyn Resolver>,
    resources: Arc<ResourceScope>,
}
impl Case {
    fn describe(self) {
        let Self {
            version,
            mode,
            peer_limit,
            local_limit,
        } = self;
        eprintln!("testing {version} {mode}, peer limit {peer_limit}, local limit {local_limit}");
    }
    async fn check(self, targets: &mut Targets, tls: &Tls) {
        let runtime = Runtime {
            resolver: targets.resolver.clone(),
            resources: crate::resources::test_support::new_scope(Default::default()),
        };
        self.describe();
        let Self { version, mode, .. } = self;
        let (chain, handles) = self.start(&runtime, tls).await;
        tokio::time::timeout(Duration::from_secs(15), self.exchange(targets, &chain))
            .await
            .unwrap_or_else(|_| panic!("{version} {mode} stalled"));
        drop(chain);
        for handle in handles {
            handle.abort();
            let _ = handle.await;
        }
    }
    fn concurrent(self) -> bool {
        let Self {
            version,
            mode,
            peer_limit,
            local_limit,
        } = self;
        version == "h3" && peer_limit == 1 && local_limit == 128 && mode == "packet-up"
    }
    fn protocols(self) -> (Value, Value) {
        let Self {
            version,
            mode,
            peer_limit,
            local_limit,
        } = self;
        let concurrent_packets = self.concurrent();
        let server_protocol = json!({"type":"xhttp", "path":"/tunnel", "http_version":version,
                "matching_headers":{"X-Tunnel-Key":"test-secret"},
                "limits":{"max_requests_per_connection":peer_limit},
                "protocol":{"type":"vless","user_id":"550e8400-e29b-41d4-a716-446655440000"}});
        let client_protocol = json!({"type":"xhttp", "path":"/tunnel", "http_version":version, "mode":mode,
                "headers":{"x-tunnel-key":"test-secret"},
                "limits":{"max_requests_per_connection":local_limit}, "pool":{"max_connections":if concurrent_packets { 3 } else { 2 }},
                "protocol":{"type":"vless","user_id":"550e8400-e29b-41d4-a716-446655440000"}});
        (server_protocol, client_protocol)
    }
    fn configs(self, port: u16, tls: &Tls) -> (Value, Value) {
        let (server_protocol, client_protocol) = self.protocols();
        let version = self.version;
        let address = format!("127.0.0.1:{port}");
        if version == "h3" {
            (
                json!({"address":format!("0.0.0.0:{port}"), "transport":"quic", "quic_settings":{"cert":tls.cert,"key":tls.key}, "protocol":server_protocol}),
                json!({"address":address,"transport":"quic","quic_settings":{"verify":false,"sni_hostname":"localhost"},"protocol":client_protocol}),
            )
        } else {
            (
                json!({"address":format!("0.0.0.0:{port}"),"protocol":{"type":"tls","default_target":{"cert":tls.cert,"key":tls.key,"protocol":server_protocol}}}),
                json!({"address":address,"protocol":{"type":"tls","verify":false,"sni_hostname":"localhost","protocol":client_protocol}}),
            )
        }
    }
    async fn start(self, runtime: &Runtime, tls: &Tls) -> (ClientProxyChain, Handles) {
        let (port, tcp, udp) = reserve(self.version);
        let (server, client) = self.configs(port, tls);
        let mut handles = runtime.listen(server, (tcp, udp)).await;
        let chain = ClientProxyChain::new(vec![runtime.entry(client.clone())], vec![]);
        if self.version == "h3" {
            return (chain, handles);
        }
        let (chain, upstream) = runtime.upstream(client).await;
        handles.extend(upstream);
        (chain, handles)
    }
    async fn exchange(self, targets: &mut Targets, chain: &ClientProxyChain) {
        let route = Route {
            chain,
            resolver: &targets.resolver,
        };
        route.echo(&targets.target, self.mode).await;
        if self.concurrent() {
            route.concurrent(&targets.target).await;
        }
        let Self { mode, version, .. } = self;
        // H1 stream-one ends its connection with the response, not an independent FIN.
        if mode != "packet-up" && !(mode == "stream-one" && version == "h1") {
            let stream = route.connect(&targets.half_close_target).await;
            send_tail(stream, &mut targets.uploads).await;
        }
        if mode == "packet-up" {
            route
                .upload(&targets.sink_target, &mut targets.transfers)
                .await;
        }
    }
}
type Tcp = Option<std::net::TcpListener>;
type Udp = Option<std::net::UdpSocket>;
fn reserve(version: &str) -> (u16, Tcp, Udp) {
    if version == "h3" {
        let reserved = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        (reserved.local_addr().unwrap().port(), None, Some(reserved))
    } else {
        let reserved = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        (reserved.local_addr().unwrap().port(), Some(reserved), None)
    }
}
impl Runtime {
    async fn listen(&self, server_value: Value, reserved: (Tcp, Udp)) -> Handles {
        let configs: Vec<Config> = serde_json::from_value(json!([server_value])).unwrap();
        let server = crate::config::create_server_configs(configs)
            .unwrap()
            .configs
            .into_iter()
            .next()
            .unwrap();
        drop(reserved);
        crate::tcp::tcp_server::start_servers(server, self.resolver.clone(), &self.resources)
            .await
            .unwrap()
    }
    fn entry(&self, client_value: Value) -> InitialHopEntry {
        let config: crate::config::ResolvedClientConfig =
            crate::config::test_support::from_json(client_value.clone()).unwrap();
        let socket =
            SocketConnectorImpl::from_config(&config, Some(&config.address), &self.resources)
                .unwrap();
        let proxy = ProxyConnectorImpl::from_config(config, self.resolver.clone(), &self.resources)
            .unwrap()
            .unwrap();
        InitialHopEntry::Proxy {
            socket: Arc::new(socket),
            proxy: Box::new(proxy),
        }
    }
    async fn upstream(&self, client_value: Value) -> (ClientProxyChain, Handles) {
        let listener = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = json!({"address":format!("0.0.0.0:{port}"),"protocol":{"type":"socks"}});
        let handles = self.listen(server, (Some(listener), None)).await;
        let upstream =
            self.entry(json!({"address":format!("127.0.0.1:{port}"),"protocol":{"type":"socks"}}));
        let config: crate::config::ResolvedClientConfig =
            crate::config::test_support::from_json(client_value).unwrap();
        let xhttp = ProxyConnectorImpl::from_config(config, self.resolver.clone(), &self.resources)
            .unwrap()
            .unwrap();
        (
            ClientProxyChain::new(vec![upstream], vec![vec![Box::new(xhttp)]]),
            handles,
        )
    }
}
struct Route<'a> {
    chain: &'a ClientProxyChain,
    resolver: &'a Arc<dyn Resolver>,
}
async fn echo_byte(stream: &mut Stream, byte: u8) {
    stream.write_all(&[byte]).await.unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), byte);
}
impl Route<'_> {
    async fn upload(&self, target: &str, transfers: &mut Receiver<usize>) {
        let mut stream = self.connect(target).await;
        stream.write_all(&vec![83; 8 * 1024 * 1024]).await.unwrap();
        stream.shutdown().await.unwrap();
        assert_eq!(transfers.recv().await.unwrap(), 8 * 1024 * 1024);
    }
    async fn echo(&self, target: &str, mode: &str) {
        for _ in 0..2 {
            let mut stream = self.connect(target).await;
            echo_data(&mut stream).await;
            read_tail(&mut stream, mode).await;
        }
    }
    async fn connect(&self, target: &str) -> Stream {
        let target: crate::address::ResolvedLocation =
            crate::address::NetLocation::from_str(target, None)
                .unwrap()
                .into();
        loop {
            match self.chain.connect_tcp(target.clone(), self.resolver).await {
                Ok(connection) => break connection.client_stream,
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                    // Stream drop cancels workers asynchronously, including pool leases.
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                Err(error) => panic!("{error}"),
            }
        }
    }
    async fn open(&self, target: crate::address::NetLocation) -> Stream {
        self.chain
            .connect_tcp(target.into(), self.resolver)
            .await
            .unwrap()
            .client_stream
    }
    async fn concurrent(&self, target: &str) {
        let destination = crate::address::NetLocation::from_str(target, None).unwrap();
        let mut first = self.open(destination.clone()).await;
        echo_byte(&mut first, b'a').await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut second = self.open(destination).await;
        echo_byte(&mut second, b'b').await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        echo_byte(&mut first, b'c').await;
        echo_byte(&mut second, b'd').await;
        shutdown(&mut first, &mut second).await;
        drop((first, second));
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
async fn shutdown(first: &mut Stream, second: &mut Stream) {
    tokio::try_join!(first.shutdown(), second.shutdown()).unwrap();
    let (mut first_tail, mut second_tail) = (Vec::new(), Vec::new());
    assert!(
        tokio::time::timeout(Duration::from_millis(50), async {
            tokio::try_join!(
                first.read_to_end(&mut first_tail),
                second.read_to_end(&mut second_tail),
            )
        })
        .await
        .is_err()
    );
    assert!(first_tail.is_empty() && second_tail.is_empty());
}
async fn send_tail(mut stream: Stream, uploads: &mut Receiver<Vec<u8>>) {
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    assert_eq!(response, b"fin");
    let payload = vec![71; 2 * 1024 * 1024];
    stream.write_all(&payload).await.unwrap();
    stream.shutdown().await.unwrap();
    assert_eq!(uploads.recv().await.unwrap(), payload);
}
async fn echo_data(stream: &mut Stream) {
    for marker in [42, 43] {
        let payload = vec![marker; 32 * 1024];
        stream.write_all(&payload).await.unwrap();
        stream.flush().await.unwrap();
        let mut response = vec![0; payload.len()];
        stream.read_exact(&mut response).await.unwrap();
        assert_eq!(response, payload);
    }
}
async fn read_tail(stream: &mut Stream, mode: &str) {
    stream.shutdown().await.unwrap();
    let mut tail = Vec::new();
    if mode == "packet-up" {
        assert!(
            tokio::time::timeout(Duration::from_millis(50), stream.read_to_end(&mut tail))
                .await
                .is_err()
        );
    } else {
        stream.read_to_end(&mut tail).await.unwrap();
    }
    assert!(tail.is_empty());
}
