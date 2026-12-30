//! Exercise the public management transport, not just the provider tables.
use super::{amnezia_profile, config, support};
use blazecore_test_support::socks5::{Socks5UdpAssociation, SocksDestination, encode_udp_datagram};
use blazecore_test_support::{port_helper::PortHelper, wireguard::connect};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::{
    io,
    net::UdpSocket,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_util::task::AbortOnDropHandle;

const SECRET: &str = "local-wireguard-peer-test-secret-only-for-fixtures";
const ROOT: &str = "/v1/wireguard-peers";

#[path = "raw_management.rs"]
mod raw_management;
#[path = "traffic.rs"]
mod traffic;

fn control_path(_directory: &Path) -> PathBuf {
    #[cfg(windows)]
    return format!(r"\\.\pipe\blazecore-{:032x}", rand::random::<u128>()).into();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(_directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        _directory.join("admin.sock")
    }
}

fn control_request(uri: &str, body: Option<Value>) -> hyper::Request<Full<Bytes>> {
    hyper::Request::builder()
        .method(if body.is_some() { "POST" } else { "GET" })
        .uri(uri)
        .header("Host", "localhost")
        .header("Authorization", format!("Bearer {SECRET}"))
        .body(Full::new(Bytes::from(
            body.map(|b| b.to_string()).unwrap_or_default(),
        )))
        .unwrap()
}

#[cfg(windows)]
type ControlStream = tokio::net::windows::named_pipe::NamedPipeClient;
#[cfg(unix)]
type ControlStream = tokio::net::UnixStream;

async fn control_stream(path: &Path) -> ControlStream {
    loop {
        #[cfg(windows)]
        let result = tokio::net::windows::named_pipe::ClientOptions::new().open(path);
        #[cfg(unix)]
        let result = tokio::net::UnixStream::connect(path).await;
        if let Ok(stream) = result {
            break stream;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn request(path: &Path, uri: &str, body: Option<Value>) -> (u16, Value) {
    send_control(path, control_request(uri, body)).await
}

async fn send_control(path: &Path, req: hyper::Request<Full<Bytes>>) -> (u16, Value) {
    let stream = control_stream(path).await;
    let (mut client, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    let _task = AbortOnDropHandle::new(tokio::spawn(connection));
    let response = client.send_request(req).await.unwrap();
    let status = response.status().as_u16();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(!value.to_string().contains(&config::key(43)));
    (status, value)
}

async fn get(path: &Path, uri: &str) -> Value {
    let (status, data) = request(path, uri, None).await;
    assert_eq!(status, 200, "{data}");
    data
}

fn peer(n: u8, host: u8) -> Value {
    json!({"public_key":config::public(n),"pre_shared_key":config::key(43),
        "allowed_ips":[format!("10.77.0.{host}/32"), format!("fd77::{host}/128")]})
}

fn change(state: &Value, upsert: Value, revoke: Value) -> Value {
    json!({"generation":state["generation"],"epoch":state["epoch"],
        "server_id":state["server_id"],"revision":state["revision"],
        "upsert":upsert,"revoke":revoke})
}

async fn post(path: &Path, uri: &str, body: Value, expected: u16) -> Value {
    let (status, data) = request(path, uri, Some(body)).await;
    assert_eq!(status, expected, "{data}");
    data
}

async fn populate(path: &Path, uri: &str) -> Value {
    let state = get(path, uri).await;
    assert_eq!(state["revision"], 0);
    let initial = change(&state, json!([peer(42, 2), peer(44, 4)]), json!([]));
    let (a, b) = tokio::join!(
        request(path, uri, Some(initial.clone())),
        request(path, uri, Some(initial))
    );
    assert!(matches!((a.0, b.0), (200, 409) | (409, 200)), "{a:?} {b:?}");
    let state = get(path, uri).await;
    assert_eq!(state["revision"], 1);
    state
}

async fn update_second(path: &Path, uri: &str, state: &Value) -> Value {
    let update = change(state, json!([peer(44, 3)]), json!([]));
    let state = post(path, uri, update, 200).await;
    assert_eq!(state["revision"], 2);
    assert_eq!(state["peers"].as_array().unwrap().len(), 2);
    state
}

async fn stale_changes(path: &Path, uri: &str, state: &Value) {
    let mut stale = change(state, json!([]), json!([config::public(42)]));
    for (field, value) in [
        ("generation", json!(999999)),
        ("epoch", json!("old")),
        ("server_id", json!("wrong")),
    ] {
        stale[field] = value;
        post(path, uri, stale.clone(), 409).await;
        stale[field] = state[field].clone();
    }
}

async fn invalid_changes(path: &Path, uri: &str, state: &Value) {
    for prefix in ["10.77.0.2/31", "fd77::2/127", "10.77.0.1/32"] {
        let mut bad = peer(45, 5);
        bad["allowed_ips"] = json!([prefix]);
        let body = change(state, json!([bad]), json!([config::public(44)]));
        post(path, uri, body, 409).await;
    }
    let body = change(state, json!([peer(42, 2)]), json!([config::public(42)]));
    post(path, uri, body, 400).await;
    stale_changes(path, uri, state).await;
    let body = change(state, json!([peer(41, 5)]), json!([config::public(42)]));
    post(path, uri, body, 400).await;
    assert_eq!(&get(path, uri).await, state);
}

struct Flow {
    _process: support::Process,
    source: TcpStream,
    destination: TcpStream,
    udp: Socks5UdpAssociation,
    sink: tokio::net::UdpSocket,
}

impl Flow {
    async fn open_tcp(entry: u16) -> io::Result<(TcpStream, TcpStream)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let target = support::target(false, listener.local_addr()?.port());
        let mut source = connect(entry, target).await?;
        source.write_all(b"open").await?;
        let (mut destination, _) = listener.accept().await?;
        let mut bytes = [0; 4];
        destination.read_exact(&mut bytes).await?;
        assert_eq!(&bytes, b"open");
        Ok((source, destination))
    }

    fn client_config(port: u16, awg: bool, key: u8, host: u8) -> Value {
        let mut client = config::client(port);
        let protocol = &mut client["client_chains"][0]["protocol"];
        protocol["private_key"] = json!(config::key(key));
        protocol["addresses"] = peer(key, host)["allowed_ips"].clone();
        if awg {
            protocol["amnezia"] = amnezia_profile();
        }
        client
    }

    async fn start(port: u16, awg: bool, key: u8, host: u8) -> io::Result<Self> {
        let mut ports = PortHelper::new();
        let (_, entry) = ports.get_localhost_listener_port();
        let client = Self::client_config(port, awg, key, host);
        let process = support::start(&json!([client, config::socks(entry)]))?;
        ports.wait_for_all_ports().await?;
        let (source, destination) = Self::open_tcp(entry).await?;
        Ok(Self {
            _process: process,
            udp: Socks5UdpAssociation::connect("127.0.0.1", entry).await?,
            sink: tokio::net::UdpSocket::bind("127.0.0.1:0").await?,
            source,
            destination,
        })
    }

    async fn send_datagram(&self, n: u8) -> io::Result<()> {
        let target = support::target(false, self.sink.local_addr()?.port());
        let datagram = encode_udp_datagram(&SocksDestination::Ip(target), &[n])?;
        self.udp
            .socket()
            .send_to(&datagram, self.udp.relay_addr())
            .await?;
        Ok(())
    }

    async fn round_trip(&mut self, n: u8) -> io::Result<()> {
        self.send_datagram(n).await?;
        let mut bytes = [0; 8];
        let (size, _) = self.sink.recv_from(&mut bytes).await?;
        assert_eq!(&bytes[..size], &[n]);
        self.source.write_u8(n).await?;
        assert_eq!(self.destination.read_u8().await?, n);
        self.destination.write_u8(n + 1).await?;
        assert_eq!(self.source.read_u8().await?, n + 1);
        Ok(())
    }

    async fn assert_server_closed(&mut self) -> io::Result<()> {
        let read = timeout(Duration::from_secs(3), self.destination.read(&mut [0])).await?;
        match read {
            Ok(0) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => Ok(()),
            Err(error) => Err(error),
            Ok(_) => panic!("a retired TCP stream still forwarded client data"),
        }
    }

    async fn denied(&mut self) -> io::Result<()> {
        self.send_datagram(91).await?;
        self.source.write_all(b"after revoke").await?;
        self.assert_server_closed().await?;
        let mut bytes = [0; 8];
        let result = timeout(Duration::from_millis(800), async {
            tokio::select! {
                _packet = self.sink.recv_from(&mut bytes) => _packet.map(|_| 91),
                _packet = self.source.read_u8() => _packet,
            }
        })
        .await;
        assert!(result.is_err(), "revoked peer still has a live path");
        Ok(())
    }
}

fn server(port: u16, awg: bool) -> Value {
    let mut server = config::server(port);
    server["address"] = json!(format!("127.0.0.1:{port}"));
    server["name"] = json!(if awg { "west" } else { "east" });
    server["protocol"]["peers"] = json!([]);
    if awg {
        server["protocol"]["amnezia"] = amnezia_profile();
    }
    server
}

struct Connected {
    uri: String,
    port: u16,
    awg: bool,
    state: Value,
    a: Flow,
    b: Flow,
}

impl Connected {
    async fn start(path: &Path, ports: [u16; 2], server: &Value) -> io::Result<Self> {
        let awg = server["protocol"] == "amneziawg";
        assert_eq!(server["tag"], if awg { "west" } else { "east" });
        let port = ports[usize::from(awg)];
        let uri = format!("{ROOT}/{}", server["server_id"].as_str().unwrap());
        let (state, a, b) = Self::open_peers(path, &uri, port, awg).await?;
        Ok(Self {
            uri,
            port,
            awg,
            state,
            a,
            b,
        })
    }

    async fn open_peers(
        path: &Path,
        uri: &str,
        port: u16,
        awg: bool,
    ) -> io::Result<(Value, Flow, Flow)> {
        let state = populate(path, uri).await;
        let mut a = Flow::start(port, awg, 42, 2).await?;
        a.round_trip(9).await?;
        let state = update_second(path, uri, &state).await;
        a.round_trip(10).await?;
        let mut b = Flow::start(port, awg, 44, 3).await?;
        Self::verify_rejections(path, uri, &state, &mut a, &mut b).await?;
        Ok((state, a, b))
    }

    async fn verify_rejections(
        path: &Path,
        uri: &str,
        state: &Value,
        a: &mut Flow,
        b: &mut Flow,
    ) -> io::Result<()> {
        invalid_changes(path, uri, state).await;
        a.round_trip(11).await?;
        b.round_trip(12).await
    }

    async fn revoke(mut self, path: &Path) -> io::Result<()> {
        let body = change(&self.state, json!([]), json!([config::public(42)]));
        let next = post(path, &self.uri, body, 200).await;
        let (denied, other) = tokio::join!(self.a.denied(), self.b.round_trip(31));
        denied?;
        other?;
        self.b.round_trip(32).await?;
        let last = change(&next, json!([]), json!([config::public(44)]));
        let empty = post(path, &self.uri, last, 200).await;
        assert_eq!(empty["peers"], json!([]));
        let add = change(&empty, json!([peer(45, 5)]), json!([]));
        post(path, &self.uri, add, 200).await;
        Flow::start(self.port, self.awg, 45, 5)
            .await?
            .round_trip(60)
            .await
    }
}

async fn discover(path: &Path) -> Value {
    let listing = loop {
        let (status, value) = request(path, ROOT, None).await;
        if status != 503 {
            assert_eq!(status, 200, "{value}");
            break value;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(
        get(path, "/v1/runtime/capabilities").await["wireguard_peers"],
        1
    );
    listing
}

async fn exercise(path: &Path, ports: [u16; 2]) -> io::Result<()> {
    let listing = discover(path).await;
    let servers = listing["servers"].as_array().unwrap();
    assert_eq!(servers.len(), 2);
    let mut live = Vec::new();
    for server in servers {
        live.push(Connected::start(path, ports, server).await?);
    }
    while let Some(server) = live.pop() {
        server.revoke(path).await?;
        if let Some(other) = live.first_mut() {
            assert_eq!(get(path, &other.uri).await, other.state);
            other.a.round_trip(41).await?;
            other.b.round_trip(42).await?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn live_wireguard_and_amnezia_peer_batches_isolate_existing_connections() -> io::Result<()> {
    let directory = tempfile::tempdir()?;
    let path = control_path(directory.path());
    let sockets = [
        UdpSocket::bind("127.0.0.1:0")?,
        UdpSocket::bind("127.0.0.1:0")?,
    ];
    let ports = sockets.each_ref().map(|s| s.local_addr().unwrap().port());
    let config = json!([{"clash_api_path":path,"secret":SECRET,"management_api":true},
        server(ports[0],false),server(ports[1],true)]);
    drop(sockets);
    let _server = support::start(&config)?;
    timeout(Duration::from_secs(60), exercise(&path, ports)).await?
}
