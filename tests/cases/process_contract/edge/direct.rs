//! Independent client, so the server budget covers only the real ingress connection.
use super::*;
use blazecore_test_support::{
    test_fixture::{TEST_UUID, vless_protocol},
    vless::parse_uuid,
};
use config::{Reservations, connector, identity, inbound};
use std::time::Instant;

#[derive(Clone, Copy, Debug)]
enum Transport {
    Tls,
    Xhttp,
}

#[derive(Clone, Copy, Debug)]
enum Delivery {
    Direct,
    Loopback,
}

impl Transport {
    fn protocols(self, mut certificate: Value, target: Value) -> (Value, Value) {
        match self {
            Self::Tls => {
                certificate["protocol"] = vless_protocol();
                let edge = json!({"type":"tls","passthrough_targets":{"site.test":target}});
                (edge, json!({"type":"tls","default_tls_target":certificate}))
            }
            Self::Xhttp => web(certificate, target),
        }
    }

    fn limits(self) -> Value {
        let streams = match self {
            Self::Tls => 1,
            Self::Xhttp => 2,
        };
        json!({"max_connections":1,"max_connections_per_ip":1,"max_streams":streams})
    }

    fn alpn(self) -> &'static [u8] {
        match self {
            Self::Tls => b"http/1.1",
            Self::Xhttp => b"h2",
        }
    }
}

fn web(mut certificate: Value, mut target: Value) -> (Value, Value) {
    target["type"] = json!("forward");
    certificate["protocol"] = json!({"type":"http_router","routes":[
        {"path_prefix":"/t","action":target}
    ],"default":{"type":"error","status":404}});
    let edge = json!({"type":"tls","tls_targets":{"site.test":certificate}});
    let leaf = json!({
        "type":"xhttp","path":"/t","host":"site.test","http_version":"h2",
        "mode":"stream-one","protocol":vless_protocol()
    });
    (edge, leaf)
}

fn document(
    edge: SocketAddr,
    protocol: Transport,
    cert: Value,
    backend: Option<SocketAddr>,
) -> Value {
    let mut target = json!({"inbound":"child"});
    if backend.is_some() {
        target["send_proxy_protocol"] = json!("v2");
    }
    let (parent, child) = protocol.protocols(cert, target);
    let mut listener = inbound(edge, parent, "block-all");
    listener["dns"] = dns("127.0.0.2");
    let mut doc = json!({"version":1,"inbounds":{"edge":listener}});
    let mut leaf = json!({"protocol":child,"routing":"allow-all-direct","dns":dns("127.0.0.1")});
    if let Some(address) = backend {
        leaf["listen"] = json!(address);
        leaf["tcp_settings"] = doc["inbounds"]["edge"]["tcp_settings"].clone();
        doc["inbounds"]["child"] = leaf;
    } else {
        doc["inbounds"]["edge"]["internal_inbounds"]["child"] = leaf;
    }
    doc
}

fn dns(ip: &str) -> Value {
    json!({"servers":"udp://127.0.0.1:1","hosts":{"echo.invalid":ip}})
}

fn prepare(
    ports: &mut Reservations,
    transport: Transport,
    delivery: Delivery,
) -> (SocketAddr, TlsConnector, Value) {
    let address = ports.next();
    let backend = match delivery {
        Delivery::Direct => None,
        Delivery::Loopback => Some(ports.next()),
    };
    let (roots, cert) = identity();
    let client = connector(roots, transport.alpn());
    (address, client, document(address, transport, cert, backend))
}

struct Server {
    core: Process,
    files: tempfile::TempDir,
    document: Value,
    address: SocketAddr,
    client: TlsConnector,
}

impl Server {
    async fn start(transport: Transport, delivery: Delivery, settings: Value) -> Self {
        let mut ports = Reservations::default();
        let (address, client, mut document) = prepare(&mut ports, transport, delivery);
        document["settings"] = settings;
        let files = tempfile::tempdir().unwrap();
        let path = files.path().join("edge.json");
        save(&path, &document);
        drop(ports);
        let mut core = Process::start(&path, &[]);
        core.wait_for("Servers ready").await;
        Self {
            core,
            files,
            document,
            address,
            client,
        }
    }

    async fn replace_path(&mut self) {
        let edge = &mut self.document["inbounds"]["edge"];
        let tls = &mut edge["protocol"]["tls_targets"]["site.test"];
        tls["protocol"]["routes"][0]["path_prefix"] = json!("/new");
        edge["internal_inbounds"]["child"]["protocol"]["path"] = json!("/new");
        save(&self.files.path().join("edge.json"), &self.document);
        self.core.wait_for("Servers ready").await;
    }

    async fn round_trip(&self, transport: Transport, frame: Bytes) {
        let mut stream = tls_stream(self.address, &self.client, "site.test").await;
        match transport {
            Transport::Tls => {
                stream.write_all(&frame).await.unwrap();
                let mut reply = [0; 6];
                stream.read_exact(&mut reply).await.unwrap();
                assert_eq!(&reply, REPLY);
            }
            Transport::Xhttp => {
                let mut client = Carrier::new(stream).await;
                drop(client.open("/t/", frame).await);
            }
        }
    }
}

const REPLY: &[u8] = b"\0\0ping";

fn request_frame(port: u16) -> Bytes {
    let mut frame = vec![0];
    frame.extend(parse_uuid(TEST_UUID).unwrap());
    frame.extend([0, 1]); // No addons, TCP CONNECT.
    frame.extend(port.to_be_bytes());
    frame.extend([2, 12]); // Domain and its length.
    frame.extend(b"echo.invalid");
    frame.extend(b"ping");
    Bytes::from(frame)
}

struct Carrier {
    sender: h2::client::SendRequest<Bytes>,
    _driver: AbortOnDropHandle<Result<(), h2::Error>>,
}

impl Carrier {
    async fn new(stream: tokio_rustls::client::TlsStream<TcpStream>) -> Self {
        let (sender, connection) = h2::client::handshake(stream).await.unwrap();
        Self {
            sender,
            _driver: AbortOnDropHandle::new(tokio::spawn(connection)),
        }
    }

    fn post(&mut self, path: &str) -> (h2::client::ResponseFuture, h2::SendStream<Bytes>) {
        let request = Request::post(format!("https://site.test{path}"))
            .version(hyper::Version::HTTP_2)
            .header("referer", format!("/?x_padding={}", "X".repeat(100)))
            .body(())
            .unwrap();
        self.sender.send_request(request, false).unwrap()
    }

    async fn expect_status(&mut self, status: u16) {
        let (response, _tx) = self.post("/t/");
        assert_eq!(response.await.unwrap().status(), status);
    }

    async fn open(&mut self, path: &str, frame: Bytes) -> (h2::SendStream<Bytes>, h2::RecvStream) {
        let (response, mut tx) = self.post(path);
        tx.send_data(frame, false).unwrap();
        let response = response.await.unwrap();
        assert_eq!(response.status(), 200);
        let mut rx = response.into_body();
        expect_data(&mut rx, REPLY).await;
        (tx, rx)
    }
}

async fn expect_data(rx: &mut h2::RecvStream, expected: &[u8]) {
    let mut received = Vec::new();
    while received.len() < expected.len() {
        let bytes = rx.data().await.unwrap().unwrap();
        rx.flow_control().release_capacity(bytes.len()).unwrap();
        received.extend_from_slice(&bytes);
    }
    assert_eq!(received, expected);
}

#[tokio::test]
async fn internal_tls_and_xhttp_use_child_routing_and_dns_with_one_connection() {
    let echo = start_tcp_stream_echo_server("127.0.0.1", 0).await.unwrap();
    let frame = request_frame(echo.local_addr().port());
    for protocol in [Transport::Tls, Transport::Xhttp] {
        let server = Server::start(protocol, Delivery::Direct, protocol.limits()).await;
        let trip = server.round_trip(protocol, frame.clone());
        timeout(Duration::from_secs(8), trip)
            .await
            .unwrap_or_else(|_| panic!("no {protocol:?} reply with one connection"));
    }
}

#[tokio::test]
async fn reload_drains_the_old_internal_xhttp_stream_and_replaces_the_path() {
    timeout(Duration::from_secs(30), reload()).await.unwrap();
}

async fn reload() {
    let echo = start_tcp_stream_echo_server("127.0.0.1", 0).await.unwrap();
    let frame = request_frame(echo.local_addr().port());
    let settings = json!({"reload_grace_secs":60});
    let mut server = Server::start(Transport::Xhttp, Delivery::Direct, settings).await;
    let stream = tls_stream(server.address, &server.client, "site.test").await;
    let mut old = Carrier::new(stream).await;
    let (mut tx, mut rx) = old.open("/t/", frame.clone()).await;
    server.replace_path().await;
    tx.send_data(Bytes::from_static(b"after"), false).unwrap();
    expect_data(&mut rx, b"after").await;
    old.expect_status(503).await;
    let stream = tls_stream(server.address, &server.client, "site.test").await;
    let mut new = Carrier::new(stream).await;
    new.expect_status(404).await;
    drop(new.open("/new/", frame).await);
}

// Time fresh TCP + PROXY + TLS + VLESS handshakes through the first validated echo.
// Use identical one-worker CLI processes and alternate which server runs first.
const ROUNDS: usize = 6;
const BATCH: u32 = 20;

#[tokio::test]
#[ignore = "manual timing comparison, run in isolation with --nocapture"]
async fn compare_loopback_and_internal_inbounds() {
    let echo = start_tcp_stream_echo_server("127.0.0.1", 0).await.unwrap();
    let frame = request_frame(echo.local_addr().port());
    for protocol in [Transport::Tls, Transport::Xhttp] {
        timeout(Duration::from_secs(180), compare(protocol, &frame))
            .await
            .unwrap_or_else(|_| panic!("timed out measuring {protocol:?}"));
    }
}

async fn compare(protocol: Transport, frame: &Bytes) {
    let loopback = Server::start(protocol, Delivery::Loopback, json!({})).await;
    let direct = Server::start(protocol, Delivery::Direct, json!({})).await;
    let servers = [&loopback, &direct];
    for server in servers {
        series(server, protocol, frame, 5).await;
    }
    let mut samples = [[Duration::ZERO; 2]; ROUNDS];
    for (round, pair) in samples.iter_mut().enumerate() {
        for index in [round % 2, 1 - round % 2] {
            pair[index] = series(servers[index], protocol, frame, BATCH).await;
        }
    }
    report(protocol, Delivery::Loopback, samples.map(|pair| pair[0]));
    report(protocol, Delivery::Direct, samples.map(|pair| pair[1]));
}

async fn series(server: &Server, protocol: Transport, frame: &Bytes, count: u32) -> Duration {
    let start = Instant::now();
    for _ in 0..count {
        server.round_trip(protocol, frame.clone()).await;
    }
    start.elapsed() / count
}

fn report(protocol: Transport, delivery: Delivery, mut samples: [Duration; ROUNDS]) {
    println!("{protocol:?} {delivery:?} {ROUNDS} x {BATCH}, per-request means: {samples:?}");
    samples.sort_unstable();
    let mid = ROUNDS / 2;
    let median = (samples[mid - 1] + samples[mid]) / 2;
    println!("{protocol:?} {delivery:?} median of batch means: {median:?}");
}
