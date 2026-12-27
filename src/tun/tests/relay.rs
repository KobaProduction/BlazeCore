use super::*;
use crate::{resources::ResourceScope, routing::PacketRoute, tcp::ingress::tests::FakeTcpCase};
use tokio::net::TcpListener;
pub(super) fn socks_route(proxy: &TcpListener, resources: &Arc<ResourceScope>) -> PacketRoute {
    let rule: crate::config::ResolvedRuleConfig =
        crate::config::test_support::from_json(serde_json::json!({
            "masks":"0.0.0.0/0",
            "client_chain":{"address":proxy.local_addr().unwrap(),"protocol":{"type":"socks"}}
        }))
        .unwrap();
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let selector = Arc::new(
        crate::tcp::tcp_client_handler_factory::create_test_selector(
            vec![rule],
            resolver.clone(),
            resources,
        )
        .unwrap(),
    );
    PacketRoute::new(selector, resolver)
}
pub(super) async fn serve(proxy: TcpListener, released: oneshot::Receiver<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (mut socket, _) = proxy.accept().await.unwrap();
    let mut greeting = [0; 3];
    socket.read_exact(&mut greeting).await.unwrap();
    socket.write_all(&[5, 0]).await.unwrap();
    let mut request = [0; 10];
    socket.read_exact(&mut request).await.unwrap();
    socket
        .write_all(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00greeting")
        .await
        .unwrap();
    released.await.unwrap();
    socket.write_all(b"later").await.unwrap();
    std::future::pending::<()>().await;
}
pub(super) async fn forward(
    connection: tcp_conn::TcpConnection,
    target: NetLocation,
    route: PacketRoute,
    resources: Arc<ResourceScope>,
) {
    handle_tcp_connection(connection, target, route, None, &resources)
        .await
        .unwrap();
}
pub(super) async fn check_replay(resources: Arc<ResourceScope>) {
    let mut tasks = JoinSet::new();
    let hello = crate::sniff::tests::hello(&rustls::version::TLS13, true);
    let (selector, resolver) =
        crate::tcp::ingress::tests::socks_target(hello.clone(), &mut tasks, &resources).await;
    let target = NetLocation::from_str(crate::tcp::ingress::tests::TARGET, None).unwrap();
    let control = Arc::new(tcp_conn::TcpConnectionControl::new(8192, 8192));
    let (wake, _wake_rx) = wake::Wake::new().unwrap();
    let connection = tcp_conn::TcpConnection::new(control.clone(), wake);
    assert_eq!(control.enqueue_recv_data(&hello), hello.len());
    control.set_recv_state(tcp_conn::TcpSocketState::Closed);
    let route = PacketRoute::new(selector, resolver);
    tasks.spawn(forward(connection, target, route, resources));
    let mut received = Vec::new();
    receive_tun_bytes(&control, &mut received, b"greetinglater").await;
    control.set_send_state(tcp_conn::TcpSocketState::Closing);
    control.wake_sender();
    finish(tasks).await;
}
async fn finish(mut tasks: JoinSet<()>) {
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
}
pub(super) async fn check_case(case: FakeTcpCase) {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let mut tasks = JoinSet::new();
    let (selector, resolver, target, payload) = case.fixture(&mut tasks, &resources).await;
    let control = Arc::new(tcp_conn::TcpConnectionControl::new(8192, 8192));
    let (wake, _wake_rx) = wake::Wake::new().unwrap();
    let connection = tcp_conn::TcpConnection::new(control.clone(), wake);
    assert_eq!(control.enqueue_recv_data(&payload), payload.len());
    control.set_recv_state(tcp_conn::TcpSocketState::Closed);
    let route = PacketRoute::new(selector, resolver);
    let task = tokio::spawn(async move {
        handle_tcp_connection(connection, target, route, None, &resources).await
    });
    let received = drain(&control, case, &task).await;
    let result = task.await.unwrap();
    assert_reply(case, &received, result.is_err());
    finish(tasks).await;
}
async fn drain<T>(
    control: &tcp_conn::TcpConnectionControl,
    case: FakeTcpCase,
    task: &tokio::task::JoinHandle<T>,
) -> Vec<u8> {
    let mut received = Vec::new();
    loop {
        let mut bytes = [0; 2048];
        let count = control.dequeue_send_data(&mut bytes);
        received.extend_from_slice(&bytes[..count]);
        control.wake_sender();
        if task.is_finished() {
            break;
        }
        if complete(case, &received) {
            control.set_send_state(tcp_conn::TcpSocketState::Closing);
            control.wake_sender();
        }
        tokio::task::yield_now().await;
    }
    received
}
fn complete(case: FakeTcpCase, received: &[u8]) -> bool {
    match case {
        FakeTcpCase::Unknown => false,
        FakeTcpCase::Dns => {
            received.len() >= 2
                && received.len() == 2 + u16::from_be_bytes([received[0], received[1]]) as usize
        }
        _ => received == b"greetinglater",
    }
}
fn assert_reply(case: FakeTcpCase, received: &[u8], failed: bool) {
    assert_eq!(failed, case == FakeTcpCase::Unknown);
    if case == FakeTcpCase::Unknown {
        assert!(received.is_empty());
    } else {
        case.assert_reply(received);
    }
}
