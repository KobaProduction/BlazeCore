use super::*;
use hickory_resolver::proto::op::{Query, ResponseCode};
use hickory_resolver::proto::rr::{Name, RData, Record, RecordType, rdata};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[test]
fn endpoint_pairing_requires_equal_ip_port_and_bind_address() {
    let mut udp = upstream("192.0.2.1".parse().unwrap(), ConnectionConfig::udp());
    let mut tcp = upstream(udp.ip, ConnectionConfig::tcp());
    assert!(udp.same_endpoint(&tcp));
    assert!(tcp.same_endpoint(&udp));

    tcp.ip = "192.0.2.2".parse().unwrap();
    assert!(!udp.same_endpoint(&tcp));
    tcp.ip = udp.ip;
    tcp.config.port = udp.config.port + 1;
    assert!(!udp.same_endpoint(&tcp));
    tcp.config.port = udp.config.port;
    tcp.config.bind_addr = Some("127.0.0.1:0".parse().unwrap());
    assert!(!udp.same_endpoint(&tcp));
    udp.config.bind_addr = tcp.config.bind_addr;
    assert!(udp.same_endpoint(&tcp));
    tcp.config.bind_addr = Some("127.0.0.2:0".parse().unwrap());
    assert!(!udp.same_endpoint(&tcp));
}
fn upstream(ip: IpAddr, config: ConnectionConfig) -> Upstream {
    Upstream {
        server_index: 0,
        ip,
        config,
        connection: Mutex::new(None),
    }
}
fn provider() -> ProxyRuntimeProvider {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let resolver = Arc::new(crate::resolver::NativeResolver::new());
    ProxyRuntimeProvider::with_bootstrap(
        Arc::new(crate::tcp::chain_builder::build_direct_chain_group(
            resolver.clone(),
            &resources,
        )),
        resolver,
        Duration::from_secs(1),
        &resources,
    )
}
fn exchange(addr: std::net::SocketAddr, tcp: bool) -> RawDnsExchange {
    let provider = provider();
    let mut config = if tcp {
        ConnectionConfig::tcp()
    } else {
        ConnectionConfig::udp()
    };
    config.port = addr.port();
    let mut options = ResolverOpts::default();
    options.timeout = Duration::from_secs(1);
    options.attempts = 1;
    RawDnsExchange::new(
        vec![NameServerConfig::new(addr.ip(), true, vec![config])],
        provider,
        options,
    )
}

fn request() -> Message {
    let mut message = Message::query();
    message.metadata.id = 17;
    message.metadata.checking_disabled = true;
    message.metadata.recursion_desired = false;
    message.add_query(Query::query(
        Name::from_ascii("Case.Example.").unwrap(),
        RecordType::TXT,
    ));
    message
}

mod encrypted;
#[tokio::test]
async fn fake_dns_raw_forwarding_over_verified_tls_preserves_and_guards_answers() {
    encrypted::forward().await;
}
async fn read_tcp(stream: &mut tokio::net::TcpStream) -> Message {
    let len = stream.read_u16().await.unwrap();
    let mut bytes = vec![0; len as usize];
    stream.read_exact(&mut bytes).await.unwrap();
    Message::from_vec(&bytes).unwrap()
}

async fn write_tcp(stream: &mut tokio::net::TcpStream, message: Message) {
    let bytes = message.to_vec().unwrap();
    stream.write_u16(bytes.len() as u16).await.unwrap();
    stream.write_all(&bytes).await.unwrap();
}

#[tokio::test]
async fn concurrent_tcp_ids_and_negative_replies_stay_independent() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let raw = exchange(listener.local_addr().unwrap(), true);
    let server = tokio::spawn(negative_pair(listener));
    let first = request();
    let mut second = request();
    second.queries[0].query_type = RecordType::HTTPS;
    let (a, b) = tokio::join!(
        raw.exchange(first.to_vec().unwrap()),
        raw.exchange(second.to_vec().unwrap())
    );
    let a = Message::from_vec(&a.unwrap()).unwrap();
    let b = Message::from_vec(&b.unwrap()).unwrap();
    assert_eq!(a.metadata.id, 17);
    assert_eq!(b.metadata.id, 17);
    assert_eq!(a.queries, first.queries);
    assert_eq!(b.queries, second.queries);
    assert_eq!(a.metadata.response_code, ResponseCode::Refused);
    assert_eq!(b.metadata.response_code, ResponseCode::ServFail);
    server.await.unwrap();
}
async fn negative_pair(listener: tokio::net::TcpListener) {
    let (mut stream, _) = listener.accept().await.unwrap();
    let first = read_tcp(&mut stream).await;
    let second = read_tcp(&mut stream).await;
    assert_ne!(first.metadata.id, second.metadata.id);
    for query in [second, first] {
        let mut answer = query.into_response();
        answer.metadata.response_code = if answer.queries[0].query_type == RecordType::TXT {
            ResponseCode::Refused
        } else {
            ResponseCode::ServFail
        };
        write_tcp(&mut stream, answer).await;
    }
}
#[tokio::test]
async fn rejects_tcp_question_mismatch() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let raw = exchange(listener.local_addr().unwrap(), true);
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut reply = read_tcp(&mut stream).await.into_response();
        reply.queries[0].query_type = RecordType::MX;
        write_tcp(&mut stream, reply).await;
    });
    assert_eq!(
        raw.exchange(request().to_vec().unwrap())
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    server.await.unwrap();
}

#[tokio::test]
async fn dead_tcp_handle_reconnects_without_spinning() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let raw = exchange(listener.local_addr().unwrap(), true);
    let server = tokio::spawn(reconnect(listener));
    for _ in 0..2 {
        tokio::time::timeout(
            Duration::from_secs(3),
            raw.exchange(request().to_vec().unwrap()),
        )
        .await
        .unwrap()
        .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    server.await.unwrap();
}
async fn reconnect(listener: tokio::net::TcpListener) {
    for _ in 0..2 {
        let (mut stream, _) = listener.accept().await.unwrap();
        let reply = read_tcp(&mut stream).await.into_response();
        write_tcp(&mut stream, reply).await;
        stream.shutdown().await.unwrap();
    }
}
#[tokio::test]
async fn udp_only_configuration_returns_truncation_without_new_transport() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let raw = exchange(socket.local_addr().unwrap(), false);
    let server = tokio::spawn(async move {
        let mut bytes = [0; 2048];
        let (len, peer) = socket.recv_from(&mut bytes).await.unwrap();
        let mut reply = Message::from_vec(&bytes[..len]).unwrap().into_response();
        reply.metadata.truncation = true;
        socket
            .send_to(&reply.to_vec().unwrap(), peer)
            .await
            .unwrap();
    });
    let reply = raw.exchange(request().to_vec().unwrap()).await.unwrap();
    assert!(Message::from_vec(&reply).unwrap().metadata.truncation);
    server.await.unwrap();
}

mod failover;
#[tokio::test]
async fn separately_configured_tcp_remains_a_primary_when_udp_is_silent() {
    failover::primary().await;
}

#[tokio::test]
async fn silent_first_server_does_not_starve_healthy_second_server() {
    failover::healthy().await;
}

#[tokio::test]
async fn unused_tcp_fallback_does_not_mark_udp_timeout_as_setup_pending() {
    failover::pending().await;
}
mod slow_setup;
#[tokio::test]
async fn slow_connection_setup_survives_refreshing_resolver_timeout() {
    slow_setup::refresh().await;
}

#[tokio::test]
async fn concurrent_query_completing_setup_preserves_canceled_wait_retry() {
    slow_setup::concurrent().await;
}

#[tokio::test]
async fn later_bind_failure_preserves_canceled_setup_retry() {
    slow_setup::bind().await;
}
#[tokio::test]
async fn dropping_connection_cache_cancels_pending_setup() {
    let marker = Arc::new(());
    let owned = marker.clone();
    let setup = connection_setup(
        Box::pin(async move {
            let _owned = owned;
            futures::future::pending().await
        }),
        tokio::time::Instant::now() + Duration::from_secs(30),
    );
    tokio::task::yield_now().await;
    assert_eq!(Arc::strong_count(&marker), 2);
    drop(setup);
    tokio::task::yield_now().await;
    assert_eq!(Arc::strong_count(&marker), 1);
}

#[tokio::test]
async fn stalled_tcp_exchange_has_a_complete_deadline() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut raw = exchange(listener.local_addr().unwrap(), true);
    raw.context.options.timeout = Duration::from_millis(50);
    let server = tokio::spawn(async move {
        let (_stream, _) = listener.accept().await.unwrap();
        std::future::pending::<()>().await;
    });
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        raw.exchange(request().to_vec().unwrap()),
    )
    .await
    .unwrap();
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn udp_preserves_negative_sections_and_flags() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let raw = exchange(socket.local_addr().unwrap(), false);
    let server = tokio::spawn(negative(socket));
    let response =
        Message::from_vec(&raw.exchange(request().to_vec().unwrap()).await.unwrap()).unwrap();
    assert_eq!(response.metadata.id, 17);
    assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(response.queries[0].name.to_ascii(), "Case.Example.");
    assert_eq!(response.authorities.len(), 1);
    server.await.unwrap();
}
async fn negative(socket: tokio::net::UdpSocket) {
    let mut bytes = [0; 2048];
    let (len, peer) = socket.recv_from(&mut bytes).await.unwrap();
    let query = Message::from_vec(&bytes[..len]).unwrap();
    assert!(query.metadata.checking_disabled);
    assert!(!query.metadata.recursion_desired);
    let mut response = query.into_response();
    response.metadata.response_code = ResponseCode::NXDomain;
    response.add_authority(Record::from_rdata(
        Name::from_ascii("example.").unwrap(),
        60,
        RData::TXT(rdata::TXT::new(vec!["negative metadata".into()])),
    ));
    socket
        .send_to(&response.to_vec().unwrap(), peer)
        .await
        .unwrap();
}
mod truncation;
#[tokio::test]
async fn truncated_udp_survives_failed_or_timed_out_tcp_fallback() {
    truncation::survives().await;
}

#[tokio::test]
async fn udp_truncation_retries_the_same_configured_server_over_tcp() {
    truncation::retries().await;
}
