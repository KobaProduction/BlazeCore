use super::*;
use hickory_resolver::proto::op::{Message, Query, ResponseCode};
use hickory_resolver::proto::rr::{Name, RecordType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
pub(super) async fn fallback() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut groups = fake_groups(true);
    groups[0].specs = vec![make_spec(&format!(
        "udp://{}",
        socket.local_addr().unwrap()
    ))];
    let registry = build_dns_registry(groups, &resources).await.unwrap();
    let server = tokio::spawn(answer_mx(socket));
    let response = query(&registry).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);
    server.await.unwrap();
}
async fn answer_mx(socket: tokio::net::UdpSocket) {
    let mut bytes = [0; 2048];
    let (len, peer) = socket.recv_from(&mut bytes).await.unwrap();
    let mut answer = Message::from_vec(&bytes[..len]).unwrap().into_response();
    assert_eq!(answer.queries[0].query_type, RecordType::MX);
    answer.metadata.response_code = ResponseCode::NXDomain;
    socket
        .send_to(&answer.to_vec().unwrap(), peer)
        .await
        .unwrap();
}
async fn query(registry: &DnsRegistry) -> Message {
    let context = registry
        .get_by_name("fake")
        .unwrap()
        .fake_dns_context()
        .unwrap();
    let mut request = Message::query();
    request.add_query(Query::query(
        Name::from_ascii("mail.test").unwrap(),
        RecordType::MX,
    ));
    let bytes = context
        .exchange(request.to_vec().unwrap(), true)
        .await
        .unwrap()
        .unwrap();
    Message::from_vec(&bytes).unwrap()
}
pub(super) async fn heterogeneous() {
    let (tcp, udp) = crate::dns::bind_tcp_and_udp().await;
    assert_full_dns_reply_after_udp_truncation(tcp, udp, 2).await;
}

pub(super) async fn pooled() {
    let (_paired_tcp, udp) = crate::dns::bind_tcp_and_udp().await;
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    assert_full_dns_reply_after_udp_truncation(tcp, udp, 1).await;
}

async fn assert_full_dns_reply_after_udp_truncation(
    tcp: tokio::net::TcpListener,
    udp: tokio::net::UdpSocket,
    tcp_attempts: usize,
) {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let udp_address = udp.local_addr().unwrap();
    let tcp_address = tcp.local_addr().unwrap();
    let mut groups = fake_groups(true);
    let mut tcp_spec = make_spec(&format!("tcp://{tcp_address}"));
    tcp_spec.attempts = tcp_attempts;
    groups[0].specs = vec![make_spec(&format!("udp://{udp_address}")), tcp_spec];
    let registry = build_dns_registry(groups, &resources).await.unwrap();
    let server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(serve_truncated(
        udp,
        tcp,
        tcp_address != udp_address,
    )));
    let response = query(&registry).await;
    assert!(!response.metadata.truncation);
    assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);
    server.await.unwrap();
}
async fn truncate(udp: tokio::net::UdpSocket) {
    let mut bytes = [0; 2048];
    let (length, peer) = udp.recv_from(&mut bytes).await.unwrap();
    let mut answer = Message::from_vec(&bytes[..length]).unwrap().into_response();
    answer.metadata.truncation = true;
    udp.send_to(&answer.to_vec().unwrap(), peer).await.unwrap();
}
async fn retry(tcp: tokio::net::TcpListener) {
    let (mut stream, _) = tcp.accept().await.unwrap();
    let length = stream.read_u16().await.unwrap() as usize;
    let mut bytes = vec![0; length];
    stream.read_exact(&mut bytes).await.unwrap();
    let mut answer = Message::from_vec(&bytes).unwrap().into_response();
    answer.metadata.response_code = ResponseCode::NXDomain;
    let bytes = answer.to_vec().unwrap();
    stream.write_u16(bytes.len() as u16).await.unwrap();
    stream.write_all(&bytes).await.unwrap();
}

async fn serve_truncated(udp: tokio::net::UdpSocket, tcp: tokio::net::TcpListener, pooled: bool) {
    truncate(udp).await;
    if pooled {
        // Give the pooled query time to receive the UDP reply before TCP can answer.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    retry(tcp).await;
}
