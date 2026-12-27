use super::*;

fn single_stream_scope() -> Arc<crate::resources::ResourceScope> {
    let limits = crate::config::GlobalLimits {
        max_streams: Some(1),
        ..Default::default()
    };
    crate::resources::test_support::new_scope(limits)
}

#[tokio::test]
async fn runtime_scopes_isolate_association_admission_and_release() {
    let first = single_stream_scope();
    let second = single_stream_scope();
    let selector = Arc::new(ClientProxySelector::new(Vec::new()));
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let open_first = routed_association_opener(selector.clone(), resolver.clone(), &first);
    let open_second = routed_association_opener(selector, resolver, &second);
    let peer = SocketAddr::from(([127, 0, 0, 1], 12345));
    let a = open_first(peer).unwrap();
    assert!(open_first(peer).is_err());
    let b = open_second(peer).unwrap();
    assert_eq!(first.snapshot().streams.active, 1);
    assert_eq!(second.snapshot().streams.active, 1);
    drop(a);
    assert_eq!(first.snapshot().streams.active, 0);
    assert_eq!(second.snapshot().streams.active, 1);
    let retry = open_first(peer).unwrap();
    drop(retry);
    drop(b);
    assert_eq!(first.snapshot().streams.active, 0);
    assert_eq!(second.snapshot().streams.active, 0);
}

use crate::client_proxy_selector::{ConnectAction, ConnectRule};
use std::future::Future;

#[derive(Debug)]
struct NoHostnameResolver;

impl Resolver for NoHostnameResolver {
    fn resolve_location(
        &self,
        _: &NetLocation,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>> {
        Box::pin(async { Err(io::ErrorKind::NotFound.into()) })
    }
}

type RelayInput = mpsc::Receiver<(Bytes, NetLocation)>;

fn pending_relay() -> (UdpAssociation, RelayInput) {
    let (tx, input) = mpsc::channel(QUEUE_SIZE);
    let (_output, rx) = mpsc::channel(QUEUE_SIZE);
    let relay = UdpAssociation {
        _permit: crate::resources::test_support::new_scope(Default::default())
            .try_stream()
            .unwrap(),
        tx,
        rx: Mutex::new(rx),
        task: tokio::spawn(std::future::pending::<()>()).abort_handle(),
        last_activity: parking_lot::Mutex::new(Instant::now()),
    };
    (relay, input)
}
#[tokio::test]
async fn owned_input_preserves_allocation_and_queue_drop_policy() {
    let (relay, mut input) = pending_relay();
    let target = NetLocation::from_str("127.0.0.1:53", None).unwrap();
    let data = Bytes::from(vec![42; 128]);
    let pointer = data.as_ptr();
    relay.send_to(data, target.clone()).unwrap();
    let (received, received_target) = input.recv().await.unwrap();
    assert_eq!(received.as_ptr(), pointer);
    assert_eq!(received_target, target);
    check_queue(&relay, input, target).await;
}
async fn check_queue(
    relay: &UdpAssociation,
    mut input: mpsc::Receiver<(Bytes, NetLocation)>,
    target: NetLocation,
) {
    for i in 0..=QUEUE_SIZE {
        relay
            .send_to(Bytes::from(vec![i as u8]), target.clone())
            .unwrap();
    }
    assert_eq!(input.len(), QUEUE_SIZE);
    for i in 0..QUEUE_SIZE {
        assert_eq!(input.recv().await.unwrap().0.as_ref(), &[i as u8]);
    }
    drop(input);
    assert_eq!(
        relay.send_to(Bytes::new(), target).unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
}

fn reply_stream() -> (ChannelStream, mpsc::Receiver<Reply>) {
    let (_tx, input) = mpsc::channel(QUEUE_SIZE);
    let (output, rx) = mpsc::channel(QUEUE_SIZE);
    let stream = ChannelStream {
        input,
        output,
        peer: None,
    };
    (stream, rx)
}
#[test]
fn replies_keep_full_queue_drops_and_closed_queue_errors() {
    let (mut stream, mut rx) = reply_stream();
    let source = NetLocation::from_str("[::1]:53", None).unwrap();
    let mut cx = Context::from_waker(futures::task::noop_waker_ref());
    for i in 0..=QUEUE_SIZE {
        assert!(matches!(
            Pin::new(&mut stream).poll_write_sourced_message(&mut cx, &[i as u8], &source),
            Poll::Ready(Ok(()))
        ));
    }
    assert_eq!(rx.len(), QUEUE_SIZE);
    for i in 0..QUEUE_SIZE {
        assert_eq!(rx.try_recv().unwrap(), (vec![i as u8], source.clone()));
    }
    drop(rx);
    assert!(matches!(
        Pin::new(&mut stream).poll_write_sourced_message(&mut cx, b"", &source),
        Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::BrokenPipe
    ));
}

fn open_override(mask: &str, target: NetLocation, resolver: Arc<dyn Resolver>) -> UdpAssociation {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let selector = Arc::new(ClientProxySelector::new(vec![ConnectRule::new(
        vec![crate::address::NetLocationMask::from(mask).unwrap()],
        ConnectAction::new_allow(
            Some(target),
            crate::tcp::chain_builder::build_direct_chain_group(resolver.clone(), &resources),
        ),
    )]));
    UdpAssociation::open(
        selector,
        resolver,
        None,
        &crate::resources::test_support::new_scope(Default::default()),
    )
    .unwrap()
}

#[tokio::test]
async fn relay_honors_route_override_and_empty_datagrams() {
    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let target = NetLocation::from_ip_addr(
        "127.0.0.1".parse().unwrap(),
        socket.local_addr().unwrap().port(),
    );
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let relay = open_override("0.0.0.0/0", target, resolver);
    let original = NetLocation::from_str("192.0.2.1:53", None).unwrap();
    for payload in [b"".as_slice(), b"query".as_slice()] {
        relay
            .send_to(Bytes::from_static(payload), original.clone())
            .unwrap();
        echo(&socket, payload).await;
        let (reply, source) = receive(&relay).await;
        assert_eq!(reply, payload);
        assert_eq!(source, original);
    }
    assert_stopped(relay).await;
}
async fn assert_stopped(relay: UdpAssociation) {
    let task = relay.task.clone();
    drop(relay);
    tokio::task::yield_now().await;
    assert!(task.is_finished());
}
async fn receive(relay: &UdpAssociation) -> Reply {
    tokio::time::timeout(std::time::Duration::from_secs(1), relay.recv())
        .await
        .unwrap()
        .unwrap()
}
async fn echo(socket: &tokio::net::UdpSocket, payload: &[u8]) {
    let mut buf = [0; 64];
    let (n, peer) = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        socket.recv_from(&mut buf),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(&buf[..n], payload);
    socket.send_to(payload, peer).await.unwrap();
}

#[tokio::test]
async fn relay_applies_override_before_resolving_original_hostname() {
    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let address = SocketAddr::from(([127, 0, 0, 1], socket.local_addr().unwrap().port()));
    let target = NetLocation::from_ip_addr(address.ip(), address.port());
    let resolver: Arc<dyn Resolver> = Arc::new(NoHostnameResolver);
    for mask in ["0.0.0.0/0", "unknown.invalid"] {
        let relay = open_override(mask, target.clone(), resolver.clone());
        check_hostname(&relay, &socket, address).await;
    }
}
async fn check_hostname(
    relay: &UdpAssociation,
    socket: &tokio::net::UdpSocket,
    address: SocketAddr,
) {
    relay
        .send_to(
            Bytes::from_static(b"query"),
            NetLocation::from_str("unknown.invalid:53", None).unwrap(),
        )
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(1), async {
        let mut buf = [0; 64];
        let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"query");
        socket.send_to(b"answer", peer).await.unwrap();
        let (reply, source) = relay.recv().await.unwrap();
        assert_eq!(reply, b"answer");
        assert_eq!(source.to_socket_addr_nonblocking(), Some(address));
    })
    .await
    .expect("an overridden hostname must not require its own DNS record");
}
