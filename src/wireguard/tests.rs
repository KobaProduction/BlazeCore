use super::super::test_support as config;
use super::*;
use crate::async_stream::{AsyncReadMessage, AsyncWriteMessage};
use crate::resolver::NativeResolver;
use crate::resources::ResourceScope;
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{pin::Pin, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, ReadBuf},
    net::{TcpListener, UdpSocket},
};

const CLIENT: usize = 0;
const SERVER: usize = 1;

fn key(byte: u8) -> String {
    STANDARD.encode([byte; 32])
}
fn public(byte: u8) -> String {
    STANDARD.encode(PublicKey::from(&StaticSecret::from([byte; 32])).as_bytes())
}

fn pair_config(port: u16) -> String {
    use serde_json::json;
    let mut server = config::server(port);
    server["rules"] = json!([{"masks": ["0.0.0.0/0", "::/0"], "action": "allow"}]);
    let mut client = config::client(port);
    client["client_group"] = json!("client");
    let mut socks = config::socks(0);
    socks["rules"][0]["client_chain"] = json!("client");
    serde_json::to_string(&json!([server, client, socks])).unwrap()
}
fn validate(yaml: &str) -> stdio::Result<ValidatedConfigs> {
    crate::config::create_server_configs(serde_json::from_str(yaml).map_err(stdio::Error::other)?)
}

fn validate_native(records: &serde_json::Value) -> stdio::Result<ValidatedConfigs> {
    let source = blazecore_test_support::config::to_string(records).map_err(stdio::Error::other)?;
    crate::config::load_config_str(&source).and_then(crate::config::create_server_configs)
}
async fn echo_servers(v6: bool) -> (SocketAddr, SocketAddr, JoinSet<()>) {
    let listener = TcpListener::bind(if v6 { "[::]:0" } else { "0.0.0.0:0" })
        .await
        .unwrap();
    let udp = UdpSocket::bind(if v6 { "[::]:0" } else { "0.0.0.0:0" })
        .await
        .unwrap();
    let ip: IpAddr = if v6 { "::1" } else { "127.0.0.1" }.parse().unwrap();
    let tcp_addr = SocketAddr::new(ip, listener.local_addr().unwrap().port());
    let udp_addr = SocketAddr::new(ip, udp.local_addr().unwrap().port());
    let mut tasks = JoinSet::new();
    tasks.spawn(echo_tcp(listener));
    tasks.spawn(echo_udp(udp));
    (tcp_addr, udp_addr, tasks)
}
async fn echo_tcp(listener: TcpListener) {
    let mut flows = JoinSet::new();
    loop {
        tokio::select! {
            _connection = listener.accept() => {
                let (mut stream, _) = _connection.unwrap();
                flows.spawn(async move {
                    let (mut read, mut write) = stream.split();
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                });
            }
            _ = flows.join_next(), if !flows.is_empty() => {}
        }
    }
}
async fn echo_udp(udp: UdpSocket) {
    let mut data = [0; 65536];
    loop {
        let (len, src) = udp.recv_from(&mut data).await.unwrap();
        udp.send_to(&data[..len], src).await.unwrap();
    }
}
async fn check_echo(connector: &dyn SocketConnector, tcp: SocketAddr, udp: SocketAddr) {
    let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
    let location = |addr: SocketAddr| {
        ResolvedLocation::from(NetLocation::from_ip_addr(addr.ip(), addr.port()))
    };
    let mut stream = connector.connect(&resolver, &location(tcp)).await.unwrap();
    stream.write_all(b"WireGuard TCP").await.unwrap();
    let mut data = [0; 13];
    stream.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"WireGuard TCP");
    let stream = connector
        .connect_udp_bidirectional(&resolver, location(udp))
        .await
        .unwrap();
    check_datagrams(stream).await;
}
async fn check_datagrams(mut stream: Box<dyn AsyncMessageStream>) {
    assert!(!stream.read_message_eof_on_empty());
    for bytes in [&b"WireGuard UDP"[..], &b""[..], &b"after empty"[..]] {
        futures::future::poll_fn(|cx| Pin::new(&mut stream).poll_write_message(cx, &[0; 1408]))
            .await
            .unwrap();
        futures::future::poll_fn(|cx| Pin::new(&mut stream).poll_write_message(cx, bytes))
            .await
            .unwrap();
        let mut data = [0; 2048];
        let mut buf = ReadBuf::new(&mut data);
        futures::future::poll_fn(|cx| Pin::new(&mut stream).poll_read_message(cx, &mut buf))
            .await
            .unwrap();
        assert_eq!(buf.filled(), bytes);
    }
}

async fn start_prepared(
    prepared: &Prepared,
    resources: &Arc<crate::resources::ResourceScope>,
) -> Running {
    let mut running = Running::default();
    prepared
        .start(&mut DnsRegistry::new(resources), &mut running)
        .await
        .unwrap();
    running
}

fn dns_answer(bytes: &[u8]) -> Vec<u8> {
    use hickory_resolver::proto::{
        op::{Message, MessageType},
        rr::{RData, Record, rdata::A},
    };
    let mut response = Message::from_vec(bytes).unwrap();
    response.metadata.message_type = MessageType::Response;
    response.add_answer(Record::from_rdata(
        response.queries[0].name().clone(),
        0,
        RData::A(A::new(192, 0, 2, 42)),
    ));
    response.to_vec().unwrap()
}

#[test]
fn canonical_socket_addresses_preserve_native_ipv6_metadata() {
    for text in [
        "127.0.0.1:443",
        "[::]:443",
        "[::192.0.2.1]:443",
        "[fe80::1%3]:443",
    ] {
        let address: SocketAddr = text.parse().unwrap();
        assert_eq!(canonical_socket_addr(address), address);
    }
    let scoped = SocketAddr::V6(std::net::SocketAddrV6::new(
        "fe80::1".parse().unwrap(),
        443,
        123,
        3,
    ));
    assert_eq!(canonical_socket_addr(scoped), scoped);
    assert_eq!(
        canonical_socket_addr("[::ffff:192.0.2.1]:443".parse().unwrap()),
        "192.0.2.1:443".parse().unwrap(),
    );
}

#[derive(Debug)]
struct DualStackResolver(Vec<SocketAddr>);

impl Resolver for DualStackResolver {
    fn resolve_location(
        &self,
        _: &NetLocation,
    ) -> Pin<Box<dyn std::future::Future<Output = stdio::Result<Vec<SocketAddr>>> + Send>> {
        let addresses = self.0.clone();
        Box::pin(async move { Ok(addresses) })
    }
}

fn reserve_pair() -> (std::net::UdpSocket, ValidatedConfigs) {
    let reservation = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let configs = validate(&pair_config(reservation.local_addr().unwrap().port())).unwrap();
    (reservation, configs)
}
async fn echo_both(connector: &dyn SocketConnector) {
    for v6 in [false, true] {
        let (tcp, udp, _echoes) = echo_servers(v6).await;
        check_echo(connector, tcp, udp).await;
    }
}
#[tokio::test]
async fn wireguard_nested_outer_chain_and_reload() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    // Concurrent harness forks can retain even CLOEXEC sockets until exec completes.
    if std::env::var_os("BLAZECORE_WIREGUARD_NESTED_RELOAD_CHILD").is_none() {
        blazecore_test_support::isolated::run_isolated(
            "wireguard::flow::tests::wireguard_nested_outer_chain_and_reload",
            "BLAZECORE_WIREGUARD_NESTED_RELOAD_CHILD",
            "1",
        );
        return;
    }
    tokio::time::timeout(Duration::from_secs(30), chains::nested_reload(&resources))
        .await
        .unwrap();
}
#[path = "tests/certificates.rs"]
mod certificates;
#[path = "tests/chains.rs"]
mod chains;
#[path = "tests/dns_registry.rs"]
mod dns_registry;
#[path = "tests/dns_transport.rs"]
mod dns_transport;
#[path = "tests/fake_dns.rs"]
mod fake_dns;
#[path = "tests/guards.rs"]
mod guards;
#[path = "tests/peers.rs"]
mod peers;
#[path = "tests/transport.rs"]
mod transport;
#[path = "tests/validation.rs"]
mod validation;
