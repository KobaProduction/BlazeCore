use super::*;
use crate::control::{flows, tracked_stream::TrackedMessageStream};
use blazecore_domain::anti_dpi::{QuicUdpProfile, RepeatDelay, UdpProfiles};
use tokio::net::UdpSocket;
fn discord() -> UdpProtocolProfiles {
    UdpProtocolProfiles::new(None, Some(Default::default()), UnmatchedProtocol::Reject).unwrap()
}
fn pending_read(
    stream: &mut dyn AsyncMessageStream,
    cx: &mut Context<'_>,
    buffer: &mut ReadBuf<'_>,
) {
    assert!(Pin::new(stream).poll_read_message(cx, buffer).is_pending());
}
pub(super) fn rejected() {
    let quic = QuicRepeatBudget::default().with_repeat_delay(RepeatDelay::from_millis(20).unwrap());
    let operations = Arc::new(Mutex::new(Vec::new()));
    let protocols = UdpProtocolProfiles::new(Some(quic), None, UnmatchedProtocol::Reject).unwrap();
    let mut stream = QuicInitialRepeat::with_protocols(socket(&operations, []), protocols, None);
    let cx = &mut Context::from_waker(Waker::noop());
    let mut storage = [0; 128];
    let mut buffer = ReadBuf::new(&mut storage);
    pending_read(&mut stream, cx, &mut buffer);
    assert!(stream.paced.is_none());
    let initial = blazecore_test_support::quic::rfc9369_v2_client_initial();
    for packet in [b"unmatched".as_slice(), initial.as_slice()] {
        write(&mut stream, packet);
    }
    assert!(stream.paced.is_none());
    assert!(matches!(stream.window, RepeatWindow::Closed));
    pending_read(&mut stream, cx, &mut buffer);
    assert_rejected_stream_lifecycle(&mut stream, cx);
    assert_eq!(*operations.lock().unwrap(), [Operation::Drop]);
}

fn assert_rejected_stream_lifecycle(stream: &mut QuicInitialRepeat, cx: &mut Context<'_>) {
    assert!(matches!(
        Pin::new(&mut *stream).poll_flush_message(cx),
        Poll::Ready(Ok(()))
    ));
    assert!(matches!(
        Pin::new(&mut *stream).poll_shutdown_message(cx),
        Poll::Ready(Ok(()))
    ));
    assert!(!stream.supports_ping());
    assert!(matches!(
        Pin::new(&mut *stream).poll_write_ping(cx),
        Poll::Ready(Ok(false))
    ));
    assert!(stream.flow().is_none());
}

pub(super) async fn release() {
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(origin.local_addr().unwrap()).await.unwrap();
    let address = socket.local_addr().unwrap();
    let tracked = TrackedMessageStream::new(Box::new(socket), flows::test_guard());
    let mut stream = QuicInitialRepeat::with_protocols(Box::new(tracked), discord(), None);
    assert!(stream.flow().is_some());
    assert_eq!(
        UdpSocket::bind(address).await.unwrap_err().kind(),
        io::ErrorKind::AddrInUse
    );
    write(&mut stream, b"unmatched");
    let _rebound = UdpSocket::bind(address).await.unwrap();
    assert!(stream.flow().is_none());
    write(&mut stream, &discord_discovery_request());
}
fn rejecting(operations: &Log, registry: &Arc<FlowRegistry>) -> Box<dyn AsyncMessageStream> {
    let protocols = UdpProtocolProfiles::with_branches(
        Some(ProtocolBranch::Profile(QuicRepeatBudget::default())),
        Some(ProtocolBranch::Reject),
        UnmatchedProtocol::Pass,
    )
    .unwrap();
    crate::anti_dpi::wrap_udp(
        socket(operations, []),
        Some(UdpProfiles::ByProtocol(protocols)),
        Some(registry),
    )
}
pub(super) fn explicit() {
    let operations = Arc::new(Mutex::new(Vec::new()));
    let registry = Arc::new(FlowRegistry::default());
    let mut stream = rejecting(&operations, &registry);
    let cx = &mut Context::from_waker(Waker::noop());
    let mut storage = [0; 128];
    let mut buffer = ReadBuf::new(&mut storage);
    pending_read(&mut *stream, cx, &mut buffer);
    for bytes in [&discord_discovery_request()[..], b"unclassified"] {
        write(&mut *stream, bytes);
    }
    pending_read(&mut *stream, cx, &mut buffer);
    assert_eq!(*operations.lock().unwrap(), [Operation::Drop]);
    let snapshot = serde_json::to_value(registry.snapshot(0)).unwrap();
    assert_eq!(
        snapshot["blazecoreAntiDpiRejects"],
        serde_json::json!({"tcpFlows": 0, "udpDestinations": 1})
    );
}

pub(super) fn wakes() {
    let operations = Log::default();
    let writes = [Poll::Pending, Poll::Ready(Ok(())), Poll::Ready(Ok(()))];
    let mut stream =
        QuicInitialRepeat::with_protocols(socket(&operations, writes), discord(), None);
    let reader = Arc::new(ReaderWake::default());
    let read_waker = Waker::from(Arc::clone(&reader));
    let read_cx = &mut Context::from_waker(&read_waker);
    let mut storage = [0; 128];
    let mut buffer = ReadBuf::new(&mut storage);
    pending_read(&mut stream, read_cx, &mut buffer);
    let packet = discord_discovery_request();
    pending(&mut stream, &packet);
    assert!(!reader.0.load(Ordering::Relaxed));
    write(&mut stream, &packet);
    assert!(reader.0.load(Ordering::Relaxed));
    pending_read(&mut stream, read_cx, &mut buffer);
    check_writes(&operations, packet);
}
fn check_writes(operations: &Log, packet: [u8; 74]) {
    assert_eq!(
        *operations.lock().unwrap(),
        [
            Operation::Write(packet.into()),
            Operation::Write(packet.into()),
            Operation::Write(packet.into()),
            Operation::Read
        ]
    );
}

fn expect_message_poll_error(result: Poll<io::Result<()>>) -> io::Error {
    match result {
        Poll::Ready(Err(error)) => error,
        other => panic!("expected a completed message error, got {other:?}"),
    }
}

fn pending(stream: &mut QuicInitialRepeat, packet: &[u8]) {
    let cx = &mut Context::from_waker(Waker::noop());
    assert!(Pin::new(stream).poll_write_message(cx, packet).is_pending());
}
fn failing(operations: &Log) -> Box<RecordedSocket> {
    socket(
        operations,
        [
            Poll::Pending,
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::NetworkUnreachable,
                "controlled outbound UDP failure",
            ))),
        ],
    )
}
fn terminal(stream: &mut QuicInitialRepeat, packet: &[u8]) {
    let cx = &mut Context::from_waker(Waker::noop());
    let error = expect_message_poll_error(Pin::new(stream).poll_write_message(cx, packet));
    assert_eq!(error.kind(), io::ErrorKind::NetworkUnreachable);
    assert_eq!(error.to_string(), "controlled outbound UDP failure");
    assert!(crate::async_stream::is_terminal_datagram_write(&error));
}
fn broken(
    stream: &mut QuicInitialRepeat,
    cx: &mut Context<'_>,
    buffer: &mut ReadBuf<'_>,
    packet: &[u8],
) {
    let read = Pin::new(&mut *stream).poll_read_message(cx, buffer);
    assert_eq!(
        expect_message_poll_error(read).kind(),
        io::ErrorKind::BrokenPipe
    );
    let write = Pin::new(&mut *stream).poll_write_message(cx, packet);
    assert_eq!(
        expect_message_poll_error(write).kind(),
        io::ErrorKind::BrokenPipe
    );
}
fn reorder_protocols() -> UdpProtocolProfiles {
    let branches = blazecore_domain::anti_dpi::UdpBranches {
        quic: Some(ProtocolBranch::Profile(QuicUdpProfile::Reorder(
            QuicReorderBudget::default(),
        ))),
        ..Default::default()
    };
    UdpProtocolProfiles::with_quic_profile(branches, UnmatchedProtocol::Reject).unwrap()
}
pub(super) fn reorder() {
    let packet = blazecore_test_support::quic::rfc9369_v2_client_initial();
    assert!(crate::sniff::udp::InitialReorderFlight::start(&packet).is_none());
    let operations = Log::default();
    let mut stream =
        QuicInitialRepeat::with_protocols(failing(&operations), reorder_protocols(), None);
    pending(&mut stream, &packet);
    terminal(&mut stream, &packet);
    let cx = &mut Context::from_waker(Waker::noop());
    let mut storage = [0; 128];
    let mut buffer = ReadBuf::new(&mut storage);
    broken(&mut stream, cx, &mut buffer, &packet);
    assert_eq!(
        *operations.lock().unwrap(),
        [Operation::Write(packet.clone()), Operation::Write(packet)]
    );
}
pub(super) fn strict() {
    let operations = Arc::new(Mutex::new(Vec::new()));
    let registry = Arc::new(FlowRegistry::default());
    let mut stream = QuicInitialRepeat::with_protocols(
        failing(&operations),
        discord(),
        Some(Arc::downgrade(&registry)),
    );
    let reader = Arc::new(ReaderWake::default());
    let read_waker = Waker::from(Arc::clone(&reader));
    let read_cx = &mut Context::from_waker(&read_waker);

    let mut storage = [0; 128];
    let mut buffer = ReadBuf::new(&mut storage);
    pending_read(&mut stream, read_cx, &mut buffer);
    let packet = check_failure(&mut stream, &registry, &reader);
    check_broken_read(&mut stream, read_cx, &mut buffer);
    let write_cx = &mut Context::from_waker(Waker::noop());
    check_closed(&mut stream, write_cx, &packet, &operations);
}

fn check_failure(
    stream: &mut QuicInitialRepeat,
    registry: &FlowRegistry,
    reader: &ReaderWake,
) -> [u8; 74] {
    let packet = discord_discovery_request();
    pending(stream, &packet);
    assert!(!reader.0.load(Ordering::Relaxed));
    terminal(stream, &packet);
    assert!(reader.0.load(Ordering::Relaxed));
    no_rejections(registry);
    packet
}
fn check_broken_read(
    stream: &mut QuicInitialRepeat,
    read_cx: &mut Context<'_>,
    buffer: &mut ReadBuf<'_>,
) {
    let read = Pin::new(stream).poll_read_message(read_cx, buffer);
    assert_eq!(
        expect_message_poll_error(read).kind(),
        io::ErrorKind::BrokenPipe
    );
    assert!(buffer.filled().is_empty());
}
fn no_rejections(registry: &FlowRegistry) {
    assert!(
        serde_json::to_value(registry.snapshot(0))
            .unwrap()
            .get("blazecoreAntiDpiRejects")
            .is_none()
    );
}
fn check_closed(
    stream: &mut QuicInitialRepeat,
    write_cx: &mut Context<'_>,
    packet: &[u8; 74],
    operations: &Log,
) {
    let write = Pin::new(stream).poll_write_message(write_cx, packet);
    assert_eq!(
        expect_message_poll_error(write).kind(),
        io::ErrorKind::BrokenPipe
    );
    assert_eq!(
        *operations.lock().unwrap(),
        [
            Operation::Write((*packet).into()),
            Operation::Write((*packet).into()),
            Operation::Drop
        ]
    );
}
