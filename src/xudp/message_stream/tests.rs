use super::*;
use crate::address::Address;
use futures::task::noop_waker;
use std::collections::HashSet;
use std::io;
use std::sync::{Arc, Mutex};

struct PendingOnceWriter {
    output: Arc<Mutex<Vec<u8>>>,
    pending: bool,
}

impl AsyncRead for PendingOnceWriter {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for PendingOnceWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.pending {
            self.pending = false;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        self.output.lock().unwrap().extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncPing for PendingOnceWriter {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncStream for PendingOnceWriter {}

#[derive(Debug)]
struct FixedResolver;
impl crate::resolver::Resolver for FixedResolver {
    fn resolve_location(&self, _: &NetLocation) -> crate::resolver::ResolveFuture {
        Box::pin(async { Ok(vec!["203.0.113.9:443".parse().unwrap()]) })
    }
}
fn idle() -> PendingOnceWriter {
    PendingOnceWriter {
        output: Arc::new(Mutex::new(Vec::new())),
        pending: false,
    }
}
#[test]
fn disabled_fake_dns_keeps_ip_routing_and_logical_reply_identity() {
    let original = NetLocation::from_str("original.example:443", None).unwrap();
    let inner = idle();
    let mut stream = XudpMessageStream::new(Box::new(inner))
        .with_legacy_resolution(Some(Arc::new(FixedResolver)));
    stream.start_wire_session(3, original.clone());
    stream.incoming_message = Some((vec![1], original.clone(), 3));
    let mut data = [0; 8];
    let mut buf = ReadBuf::new(&mut data);
    let mut cx = Context::from_waker(futures::task::noop_waker_ref());
    let Poll::Ready(Ok((id, target))) =
        Pin::new(&mut stream).poll_read_session_message(&mut cx, &mut buf)
    else {
        panic!()
    };
    assert_eq!(
        target,
        NetLocation::from_str("203.0.113.9:443", None).unwrap()
    );
    assert_eq!(stream.routes[&id].original_destination, original);
}

#[test]
fn hostname_destination_reaches_router_without_native_resolution() {
    let destination = NetLocation::from_str("unresolvable.invalid:53", None).unwrap();
    let encoded = frame(destination.clone());
    let mut stream = XudpMessageStream::new(Box::new(idle()));
    stream.feed_initial_read_data(&encoded).unwrap();
    let mut storage = [0; 8];
    let mut buffer = ReadBuf::new(&mut storage);
    let mut cx = Context::from_waker(futures::task::noop_waker_ref());
    let Poll::Ready(Ok((_, target))) =
        Pin::new(&mut stream).poll_read_session_message(&mut cx, &mut buffer)
    else {
        panic!("hostname must reach preparation synchronously");
    };
    assert_eq!(target, destination);
    assert_eq!(buffer.filled(), b"x");
}
fn frame(destination: NetLocation) -> BytesMut {
    let mut encoded = BytesMut::new();
    FrameMetadata {
        session_id: 8,
        status: SessionStatus::New,
        option: FrameOption::new().with_data(),
        target: Some(destination),
        network: Some(TargetNetwork::Udp),
    }
    .encode(&mut encoded)
    .unwrap();
    encoded.put_u16(1);
    encoded.extend_from_slice(b"x");
    encoded
}

#[test]
fn buffered_response_is_accepted_once_when_output_blocks() {
    let output = Arc::new(Mutex::new(Vec::new()));
    let inner = PendingOnceWriter {
        output: Arc::clone(&output),
        pending: true,
    };
    let mut stream = XudpMessageStream::new(Box::new(inner));
    let route_id = route(&mut stream, 10, 53);
    blocked(&mut stream, route_id);
    assert_eq!(
        *output.lock().unwrap(),
        [0, 12, 0, 10, 2, 1, 2, 0, 53, 1, 127, 0, 0, 1, 0, 1, b'x']
    );
}
fn blocked(stream: &mut XudpMessageStream, route_id: MessageSessionId) {
    let source = NetLocation::from_str("127.0.0.1:53", None).unwrap();
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);

    assert!(matches!(
        Pin::new(&mut *stream).poll_write_session_message(&mut cx, route_id, b"x", &source),
        Poll::Ready(Ok(()))
    ));
    assert!(matches!(
        Pin::new(&mut *stream).poll_flush_message(&mut cx),
        Poll::Pending
    ));
    assert!(matches!(
        Pin::new(&mut *stream).poll_flush_message(&mut cx),
        Poll::Ready(Ok(()))
    ));
}
fn route(stream: &mut XudpMessageStream, id: u16, port: u16) -> MessageSessionId {
    let destination = loopback(port);
    stream.start_wire_session(id, destination.clone());
    stream
        .get_or_create_route(id, &destination)
        .unwrap()
        .unwrap()
}
fn loopback(port: u16) -> NetLocation {
    NetLocation::new(Address::Ipv4("127.0.0.1".parse().unwrap()), port)
}

#[test]
fn whole_frame_parser_enforces_metadata_before_payload() {
    let mut stream = XudpMessageStream::new(Box::new(idle()));
    for length in [0u16, 3, 513, u16::MAX] {
        stream.read_buffer = BytesMut::from(length.to_be_bytes().as_slice());
        assert_eq!(
            stream.try_decode_one_frame().unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
    }
    let valid = [0, 12, 0, 1, 1, 1, 2, 0, 53, 1, 127, 0, 0, 1, 0, 1, b'x'];
    for split in 0..valid.len() {
        stream.read_buffer = BytesMut::from(&valid[..split]);
        let original = stream.read_buffer.clone();
        assert!(stream.try_decode_one_frame().unwrap().is_none());
        assert_eq!(stream.read_buffer, original);
    }
    malformed(&mut stream, &valid);
}
fn malformed(stream: &mut XudpMessageStream, valid: &[u8]) {
    for malformed in [
        &[0, 5, 0, 1, 1, 0, 2][..],
        &[0, 9, 0, 1, 1, 0, 2, 0, 53, 2, 255][..],
    ] {
        stream.read_buffer = BytesMut::from(malformed);
        stream.read_buffer.extend_from_slice(valid);
        assert!(stream.try_decode_one_frame().is_err());
        assert_eq!(&stream.read_buffer[..], valid);
        assert_eq!(stream.try_decode_one_frame().unwrap().unwrap().0, b"x");
    }
}

#[test]
fn closed_routes_cannot_emit_or_reuse_internal_ids() {
    let output = Arc::new(Mutex::new(Vec::new()));
    let inner = PendingOnceWriter {
        output: Arc::clone(&output),
        pending: false,
    };
    let mut stream = XudpMessageStream::new(Box::new(inner));
    let old_route = route(&mut stream, 0, 53);
    stream.close_wire_session(0);
    assert_eq!(stream.take_closed_session(), Some(old_route));
    assert_eq!(stream.take_closed_session(), None);

    late(&mut stream, old_route);
    assert!(output.lock().unwrap().is_empty());

    let new_route = route(&mut stream, 0, 53);
    assert_ne!(new_route, old_route);
}

fn late(stream: &mut XudpMessageStream, old_route: MessageSessionId) {
    let source = NetLocation::from_str("127.0.0.1:53", None).unwrap();
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    assert!(matches!(
        Pin::new(stream).poll_write_session_message(&mut cx, old_route, b"late", &source),
        Poll::Ready(Ok(()))
    ));
}

#[test]
fn route_limit_preserves_existing_routes_and_releases_closed_routes() {
    let mut stream = XudpMessageStream::new(Box::new(idle()));
    let first_route = route(&mut stream, 10, 1);
    let preserved_route = route(&mut stream, 20, u16::MAX);
    let first_destination = loopback(1);
    assert_eq!(
        stream.get_or_create_route(10, &first_destination).unwrap(),
        Some(first_route)
    );

    fill_routes(&mut stream);
    check_existing(&mut stream, first_route, preserved_route);
    let rejected_destination = loopback(u16::MAX - 1);
    reject(&mut stream, &rejected_destination);

    stream.close_wire_session(10);
    assert_closed_routes(&mut stream, first_route, preserved_route);

    retry_route(&mut stream, &rejected_destination);
}

fn retry_route(stream: &mut XudpMessageStream, rejected_destination: &NetLocation) {
    assert!(
        stream
            .get_or_create_route(20, rejected_destination)
            .unwrap()
            .is_some()
    );
}

fn assert_closed_routes(
    stream: &mut XudpMessageStream,
    first_route: MessageSessionId,
    preserved_route: MessageSessionId,
) {
    assert_eq!(stream.routes.len(), 1);
    assert!(stream.routes.contains_key(&preserved_route));
    let closed_routes: HashSet<_> = std::iter::from_fn(|| stream.take_closed_session()).collect();
    assert_eq!(closed_routes.len(), MAX_XUDP_ROUTES - 1);
    assert!(closed_routes.contains(&first_route));
    assert!(!closed_routes.contains(&preserved_route));
    assert_eq!(stream.take_closed_session(), None);
}
fn fill_routes(stream: &mut XudpMessageStream) {
    for port in 2..MAX_XUDP_ROUTES as u16 {
        let destination = loopback(port);
        assert!(
            stream
                .get_or_create_route(10, &destination)
                .unwrap()
                .is_some()
        );
    }
    assert_eq!(stream.routes.len(), MAX_XUDP_ROUTES);
}
fn check_existing(
    stream: &mut XudpMessageStream,
    first_route: MessageSessionId,
    preserved_route: MessageSessionId,
) {
    let first_destination = loopback(1);
    let preserved_destination = loopback(u16::MAX);
    assert_eq!(
        stream.get_or_create_route(10, &first_destination).unwrap(),
        Some(first_route)
    );
    assert_eq!(
        stream
            .get_or_create_route(20, &preserved_destination)
            .unwrap(),
        Some(preserved_route)
    );
}
fn reject(stream: &mut XudpMessageStream, rejected_destination: &NetLocation) {
    let error = stream
        .get_or_create_route(20, rejected_destination)
        .unwrap();
    assert_eq!(error, None);
    assert_eq!(stream.routes.len(), MAX_XUDP_ROUTES);
}
