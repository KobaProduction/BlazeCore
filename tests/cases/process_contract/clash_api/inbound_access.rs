use std::fmt::Write as _;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use blazecore_test_support::socks5::{Socks5UdpAssociation, SocksDestination, encode_udp_datagram};
use bytes::Bytes;
use h2::client::SendRequest;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket, UnixStream};
use tokio::time::timeout;
use tokio_util::task::AbortOnDropHandle;
use uuid::Uuid;

use super::{Process, request_io};

const ENDPOINT: &str = "/v1/inbound-access";
const AUTH: (&str, &str) = ("Authorization", "Bearer fixture-token");
const FIRST: &str = "963aad48-3783-43c0-947a-a30c81733cfc";
const SECOND: &str = "9a7cac52-f9f2-4c12-bd69-5fe35f8cafc8";
const FIRST_KEY: &str = "09099e39-6a7f-4ca6-9207-095bbbd17a09";
const SECOND_KEY: &str = "3204c50f-d825-4483-acda-1a58805ab310";
const NEW_KEY: &str = "3a51766d-599b-479d-999d-89ab33314f75";
const VMESS_KEY: &str = "02955e32-9ea1-4a75-a199-7a41d07d97ec";

struct Fixture {
    directory: tempfile::TempDir,
    config: PathBuf,
    socket: PathBuf,
    entry: SocketAddr,
    trojan: SocketAddr,
    vmess: SocketAddr,
    public_api: SocketAddr,
    reservations: Option<[std::net::TcpListener; 4]>,
}

impl Fixture {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket = directory.path().join("admin.sock");
        let config = directory.path().join("config.json");
        let entry = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let trojan = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let vmess = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let public_api = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let fixture = Self {
            entry: entry.local_addr().unwrap(),
            trojan: trojan.local_addr().unwrap(),
            vmess: vmess.local_addr().unwrap(),
            public_api: public_api.local_addr().unwrap(),
            reservations: Some([entry, trojan, vmess, public_api]),
            directory,
            config,
            socket,
        };
        fixture.write("managed");
        fixture
    }

    fn write(&self, name: &str) {
        self.write_entry(
            name,
            json!({"protocol":{"type":"vless","managed_users":true}}),
        );
    }

    fn reserve_udp_entry(&mut self) -> std::net::UdpSocket {
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        self.entry = socket.local_addr().unwrap();
        socket
    }

    fn write_managed_quic_entry(&mut self, protocol: &str) -> std::net::UdpSocket {
        let socket = self.reserve_udp_entry();
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        self.write_entry(
            protocol,
            json!({
                "transport":"quic",
                "quic_settings":{
                    "cert":certificate.cert.pem(),"key":certificate.signing_key.serialize_pem(),
                    "num_endpoints":1,"alpn_protocols":["h3"]
                },
                "protocol":{"type":protocol,"managed_users":true}
            }),
        );
        socket
    }

    fn write_entry(&self, name: &str, mut entry: Value) {
        entry["name"] = json!(name);
        entry["address"] = json!(self.entry.to_string());
        let config = json!([
            {"clash_api_path": self.socket, "secret": "fixture-token", "management_api": true},
            {"clash_api_address": self.public_api.to_string(), "secret": "fixture-token"},
            entry,
            {"name": "managed-trojan", "address": self.trojan.to_string(),
             "protocol": {"type": "trojan", "managed_users": true}},
            {"name": "managed-vmess", "address": self.vmess.to_string(),
             "protocol": {"type": "vmess", "cipher": "aes-128-gcm", "managed_users": true}}
        ]);
        std::fs::write(
            &self.config,
            blazecore_test_support::config::to_string(&config).unwrap(),
        )
        .unwrap();
    }

    async fn start(&mut self) -> Process {
        self.start_with_arguments(&["--no-reload"]).await
    }

    async fn start_with_arguments(&mut self, arguments: &[&str]) -> Process {
        drop(self.reservations.take());
        let mut process = Process::start(&self.config, arguments);
        process.wait_for("Servers ready").await;
        process
    }

    async fn get(&self) -> Value {
        let (status, body) = admin(&self.socket, "GET", Value::Null, &[AUTH]).await;
        assert_eq!(status, 200);
        body
    }

    async fn post(&self, body: Value) -> (u16, Value) {
        admin(&self.socket, "POST", body, &[AUTH]).await
    }
}

async fn admin(socket: &Path, method: &str, body: Value, headers: &[(&str, &str)]) -> (u16, Value) {
    admin_at(socket, method, ENDPOINT, body, headers).await
}

async fn admin_at(
    socket: &Path,
    method: &str,
    endpoint: &str,
    body: Value,
    headers: &[(&str, &str)],
) -> (u16, Value) {
    let stream = UnixStream::connect(socket).await.unwrap();
    let (status, _, value) = request_io(stream, method, endpoint, body, headers).await;
    (status, value)
}

fn grant(subject: &str, credential: &str) -> Value {
    grant_with_credentials(subject, json!([{"protocol":"vless","uuid":credential}]))
}

fn grant_with_credentials(subject: &str, credentials: Value) -> Value {
    let time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    json!({"subject":subject, "credentials": credentials, "expires_at":time.as_secs() + 120})
}

fn mutation(snapshot: &Value, change: Value) -> Value {
    json!({"epoch":snapshot["epoch"], "revision":snapshot["revision"], "change":change})
}

async fn echoes() -> (SocketAddr, SocketAddr, AbortOnDropHandle<()>) {
    let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addresses = (tcp.local_addr().unwrap(), udp.local_addr().unwrap());
    let task = tokio::spawn(echo_traffic(tcp, udp));
    (addresses.0, addresses.1, AbortOnDropHandle::new(task))
}

async fn vless(entry: SocketAddr, destination: SocketAddr, key: &str, command: u8) -> TcpStream {
    let mut stream = TcpStream::connect(entry).await.unwrap();
    let mut prefix = vec![0];
    prefix.extend_from_slice(Uuid::parse_str(key).unwrap().as_bytes());
    prefix.extend([0, command]);
    prefix.extend(destination.port().to_be_bytes());
    prefix.extend([1, 127, 0, 0, 1]);
    stream.write_all(&prefix).await.unwrap();
    stream
}

async fn exchange(stream: &mut TcpStream, request: &[u8], expected: &[u8]) {
    let mut result = vec![0; expected.len()];
    timeout(Duration::from_secs(3), async {
        stream.write_all(request).await.unwrap();
        stream.read_exact(&mut result).await.unwrap();
    })
    .await
    .unwrap();
    assert_eq!(result, expected);
}

async fn trojan(entry: SocketAddr, destination: SocketAddr, password: &str) -> TcpStream {
    let mut stream = TcpStream::connect(entry).await.unwrap();
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA224, password.as_bytes());
    let mut hash = String::with_capacity(56);
    for byte in digest.as_ref() {
        write!(&mut hash, "{byte:02x}").unwrap();
    }
    let mut request = hash.into_bytes();
    request.extend(b"\r\n\x01\x01");
    request.extend(Ipv4Addr::LOCALHOST.octets());
    request.extend(destination.port().to_be_bytes());
    request.extend(b"\r\n");
    stream.write_all(&request).await.unwrap();
    stream
}

async fn closed(stream: &mut TcpStream) {
    let result = timeout(Duration::from_secs(3), stream.read(&mut [0]))
        .await
        .unwrap();
    assert!(matches!(result, Ok(0) | Err(_)), "unexpected admitted data");
}

async fn assert_socks_denied(proxy: SocketAddr, destination: SocketAddr) {
    if let Some(mut pending) = socks_attempt(proxy, destination).await {
        let _ = pending.write_all(b"denied").await;
        closed(&mut pending).await;
    }
}

async fn start_proxy_client(
    directory: &Path,
    upstream: SocketAddr,
    mut outbound: Value,
) -> (SocketAddr, Process) {
    let proxy = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = proxy.local_addr().unwrap();
    outbound["address"] = json!(upstream.to_string());
    let config = json!([{
        "address":address.to_string(), "protocol":{"type":"socks"},
        "rules":[{"mask":"0.0.0.0/0","action":"allow","client_chain":outbound}]
    }]);
    let path = directory.join("proxy-client.json");
    std::fs::write(
        &path,
        blazecore_test_support::config::to_string(&config).unwrap(),
    )
    .unwrap();
    drop(proxy);
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;
    (address, process)
}

async fn socks_attempt(proxy: SocketAddr, destination: SocketAddr) -> Option<TcpStream> {
    timeout(Duration::from_secs(3), async {
        let mut stream = TcpStream::connect(proxy).await.unwrap();
        stream.write_all(&[5, 1, 0]).await.unwrap();
        let mut auth = [0; 2];
        stream.read_exact(&mut auth).await.unwrap();
        assert_eq!(auth, [5, 0]);
        let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
        request.extend(destination.port().to_be_bytes());
        stream.write_all(&request).await.unwrap();
        let mut reply = [0; 10];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[0], 5);
        (reply[1] == 0).then_some(stream)
    })
    .await
    .unwrap()
}

async fn assert_tcp_rejects_large_body(address: SocketAddr, size: usize) {
    let mut socket = TcpStream::connect(address).await.unwrap();
    let (auth, token) = AUTH;
    let head = format!(
        "POST {ENDPOINT} HTTP/1.1\r\nHost: localhost\r\n{auth}: {token}\r\nContent-Length: {size}\r\n\r\n"
    );
    socket.write_all(head.as_bytes()).await.unwrap();
    let mut status = [0; 12];
    timeout(Duration::from_secs(3), socket.read_exact(&mut status))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&status, b"HTTP/1.1 413");
}

#[tokio::test]
async fn managed_vmess_uses_a_live_grant_and_revokes_its_relay() {
    session::vmess().await
}

#[tokio::test]
async fn managed_anytls_attributes_tcp_and_udp_and_revokes_live_sessions() {
    session::anytls().await
}

#[tokio::test]
async fn managed_hysteria2_revokes_one_quic_connection_and_its_tcp_and_udp_flows() {
    quic::hysteria2().await
}

#[tokio::test]
async fn managed_tuic_rotates_the_password_and_preserves_the_other_connection() {
    quic::tuic().await
}

#[tokio::test]
async fn managed_vless_attributes_and_revokes_h2mux_children() {
    http2::multiplexed().await
}

#[tokio::test]
async fn managed_naiveproxy_revokes_only_the_subjects_connect_streams() {
    http2::naive().await
}

fn assert_subject_totals(snapshot: &Value, first: &str, second: &str) {
    let subjects = snapshot["subjects"].as_array().unwrap();
    assert_eq!(subjects.len(), 2);
    for (account, (subject, bytes)) in subjects.iter().zip([(FIRST, first), (SECOND, second)]) {
        assert_eq!(account["subject"], subject);
        assert_eq!(account["upload"], bytes);
        assert_eq!(account["download"], bytes);
    }
}

#[tokio::test]
async fn managed_vless_attributes_and_revokes_reality_vision() {
    transport::vision().await
}

#[tokio::test]
async fn managed_vless_attributes_and_revokes_xhttp_over_tls_and_quic() {
    transport::xhttp().await
}

#[tokio::test]
async fn a_subject_shares_traffic_and_revocation_across_protocols() {
    session::shared().await
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn managed_api_keeps_credentials_out_of_responses_logs_and_arguments() {
    directory::credentials().await
}

#[tokio::test]
async fn private_api_can_replace_a_full_directory_in_one_request() {
    directory::replace().await
}

#[tokio::test]
async fn live_revoke_and_rotation_preserve_other_subject_and_its_totals() {
    directory::rotate().await
}

#[path = "inbound_access/session.rs"]
mod session;

#[path = "inbound_access/transport.rs"]
mod transport;

#[path = "inbound_access/quic.rs"]
mod quic;

#[path = "inbound_access/http2.rs"]
mod http2;

#[path = "inbound_access/proxy.rs"]
mod proxy;

#[path = "inbound_access/directory.rs"]
mod directory;

fn write_tagged_vless_pair(fixture: &Fixture) {
    let source = std::fs::read(&fixture.config).unwrap();
    let mut document: Value = serde_json::from_slice(&source).unwrap();
    let first = document["inbounds"]["managed"].clone();
    document["managed_access"] = json!("tagged");
    let mut second = first.clone();
    // Reuse the second reserved local socket as another VLESS inbound.
    second["listen"] = json!(fixture.trojan.to_string());
    document["inbounds"] = json!({"scope-a": first, "scope-b": second});
    std::fs::write(&fixture.config, serde_json::to_string(&document).unwrap()).unwrap();
}

async fn grant_tagged_vless(fixture: &Fixture, tag: &str, subject: &str, key: &str) {
    let endpoint = format!("{ENDPOINT}/{tag}");
    let (status, before) = admin_at(&fixture.socket, "GET", &endpoint, Value::Null, &[AUTH]).await;
    assert_eq!(status, 200, "read initial access scope {tag}");
    assert_eq!(before["tag"], tag);
    let mut write = mutation(
        &before,
        json!({"op":"replace","grants":[grant(subject,key)]}),
    );
    write["generation"] = before["generation"].clone();
    let (status, applied) = admin_at(&fixture.socket, "POST", &endpoint, write, &[AUTH]).await;
    assert_eq!(status, 200, "write access scope {tag}");
    assert_eq!(applied["tag"], tag);
}

#[tokio::test]
async fn scoped_vless_credentials_follow_only_their_own_listener() {
    let mut fixture = Fixture::new();
    write_tagged_vless_pair(&fixture);
    let (tcp, _, _echo) = echoes().await;
    let _core = fixture.start().await;
    grant_tagged_vless(&fixture, "scope-a", FIRST, FIRST_KEY).await;
    grant_tagged_vless(&fixture, "scope-b", SECOND, SECOND_KEY).await;

    let mut first = vless(fixture.entry, tcp, FIRST_KEY, 1).await;
    exchange(&mut first, b"a", b"\0\0a").await;
    let mut second = vless(fixture.trojan, tcp, SECOND_KEY, 1).await;
    exchange(&mut second, b"b", b"\0\0b").await;
    closed(&mut vless(fixture.trojan, tcp, FIRST_KEY, 1).await).await;
    closed(&mut vless(fixture.entry, tcp, SECOND_KEY, 1).await).await;
}

async fn echo_traffic(tcp: tokio::net::TcpListener, udp: tokio::net::UdpSocket) {
    let mut sessions = tokio::task::JoinSet::new();
    let mut bytes = [0; 1024];
    loop {
        tokio::select! {
            _inbound = tcp.accept() => {
                let (stream, _) = _inbound.unwrap();
                sessions.spawn(async move {
                    let (mut reader, mut writer) = stream.into_split();
                    let _ = tokio::io::copy(&mut reader, &mut writer).await;
                });
            }
            _datagram = udp.recv_from(&mut bytes) => {
                let (size, peer) = _datagram.unwrap();
                udp.send_to(&bytes[..size], peer).await.unwrap();
            }
            _ = sessions.join_next(), if !sessions.is_empty() => {}
        }
    }
}
