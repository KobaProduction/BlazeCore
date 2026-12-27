use super::*;
use blazecore_domain::anti_dpi::{
    OneShotRepeatBudget, RepeatCopies, RepeatDelay, RepeatPayloadLimit,
};

struct Session {
    stream: QuicInitialRepeat,
    reader: Arc<ReaderWake>,
    operations: Log,
}
impl Session {
    fn new() -> Self {
        let budget = QuicRepeatBudget::default()
            .with_copies(RepeatCopies::Two)
            .with_repeat_delay(RepeatDelay::from_millis(20).unwrap());
        let operations = Arc::new(Mutex::new(Vec::new()));
        let writes = [
            Poll::Ready(Ok(())),
            Poll::Pending,
            Poll::Ready(Ok(())),
            Poll::Ready(Ok(())),
            Poll::Ready(Ok(())),
        ];
        let stream = QuicInitialRepeat::with_discord(socket(&operations, writes), budget);
        Self {
            stream,
            reader: Arc::default(),
            operations,
        }
    }
    fn read(&mut self, buffer: &mut ReadBuf<'_>) {
        let waker = Waker::from(self.reader.clone());
        let cx = &mut Context::from_waker(&waker);
        assert!(
            Pin::new(&mut self.stream)
                .poll_read_message(cx, buffer)
                .is_pending()
        );
    }
    fn start(&mut self, buffer: &mut ReadBuf<'_>) {
        self.read(buffer);
        write(&mut self.stream, &discord_discovery_request());
        assert!(self.reader.0.load(Ordering::Relaxed));
        assert!(matches!(self.stream.window, RepeatWindow::Closed));
        assert_eq!(count(&self.operations), 1);
        let cx = &mut Context::from_waker(Waker::noop());
        assert!(
            Pin::new(&mut self.stream)
                .poll_write_message(cx, b"ordinary")
                .is_pending()
        );
    }
    async fn resume(&mut self, buffer: &mut ReadBuf<'_>) {
        tokio::time::advance(Duration::from_millis(20)).await;
        self.read(buffer);
        assert_eq!(count(&self.operations), 2);
        self.reader.0.store(false, Ordering::Relaxed);
        write(&mut self.stream, b"ordinary");
        assert!(self.reader.0.load(Ordering::Relaxed));
        self.read(buffer);
        assert_eq!(count(&self.operations), 4);
        tokio::time::advance(Duration::from_millis(19)).await;
        self.read(buffer);
        assert_eq!(count(&self.operations), 4);
        tokio::time::advance(Duration::from_millis(1)).await;
        self.read(buffer);
    }
}
fn count(operations: &Log) -> usize {
    operations
        .lock()
        .unwrap()
        .iter()
        .filter(|operation| matches!(operation, Operation::Write(_)))
        .count()
}
pub(super) async fn resume() {
    let mut session = Session::new();
    let mut bytes = [0; 128];
    let mut buffer = ReadBuf::new(&mut bytes);
    session.start(&mut buffer);
    session.resume(&mut buffer).await;
    check_writes(&session.operations);
}
fn check_writes(operations: &Log) {
    let discovery = discord_discovery_request();
    let writes: Vec<_> = operations
        .lock()
        .unwrap()
        .iter()
        .filter_map(|operation| match operation {
            Operation::Write(bytes) => Some(bytes.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        writes,
        [
            discovery.to_vec(),
            b"ordinary".to_vec(),
            b"ordinary".to_vec(),
            discovery.to_vec(),
            discovery.to_vec()
        ]
    );
}
pub(super) async fn final_copies() {
    let initial = blazecore_test_support::quic::rfc9369_v2_client_initial();
    let bytes = initial.len() as u32;
    for (window, limit, optional, remaining) in [
        (100, bytes, Poll::Ready(Ok(())), 0),
        (100, bytes, Poll::Pending, bytes),
        (40, 2 * bytes, Poll::Ready(Ok(())), bytes),
    ] {
        let budget = QuicRepeatBudget::new(1, window)
            .unwrap()
            .with_copies(RepeatCopies::Two)
            .with_repeat_delay(RepeatDelay::from_millis(20).unwrap())
            .with_max_repeat_payload_bytes(RepeatPayloadLimit::from_bytes(limit).unwrap());
        check_limit(&initial, budget, optional, limit, remaining).await;
    }
}
async fn check_limit(
    initial: &[u8],
    budget: QuicRepeatBudget,
    optional: Poll<io::Result<()>>,
    limit: u32,
    remaining: u32,
) {
    let operations = Log::default();
    let mut stream =
        QuicInitialRepeat::new(socket(&operations, [Poll::Ready(Ok(())), optional]), budget);
    write(&mut stream, initial);
    assert!(matches!(stream.window, RepeatWindow::Closed));
    assert_eq!(stream.remaining_repeat_payload_bytes, Some(limit));
    for _ in 0..2 {
        advance_reader(&mut stream, 20).await;
        assert_eq!(stream.remaining_repeat_payload_bytes, Some(remaining));
    }
    assert_eq!(count(&operations), 2);
}
async fn advance_reader(stream: &mut QuicInitialRepeat, elapsed: u64) {
    let cx = &mut Context::from_waker(Waker::noop());
    let mut storage = [0; 128];
    let mut buffer = ReadBuf::new(&mut storage);
    tokio::time::advance(Duration::from_millis(elapsed)).await;
    assert!(
        Pin::new(stream)
            .poll_read_message(cx, &mut buffer)
            .is_pending()
    );
}
pub(super) async fn stun() {
    let request = crate::sniff::udp::tests::stun_packet();
    let payload = request.len() as u32;
    let (profiles, stun) = budgets(payload);
    let operations = Log::default();
    let mut stream = QuicInitialRepeat::with_protocols(accepted(&operations, 2), profiles, None);
    assert!(stream.paced.is_none());
    write(&mut stream, &request);
    assert_eq!(stream.strategy, DatagramStrategy::StunBindingRepeat(stun));
    assert!(stream.protocols.is_none());
    for (elapsed, copies) in [(10, 0), (69, 0), (1, 1), (79, 1), (1, 1)] {
        advance_reader(&mut stream, elapsed).await;
        check_count(&operations, &request, copies);
        assert_eq!(
            stream.remaining_repeat_payload_bytes,
            Some((2 - copies as u32) * payload)
        );
    }
}
fn check_count(log: &Log, request: &[u8], copies: usize) {
    let operations = log.lock().unwrap();
    let sent = operations
        .iter()
        .filter(
            |operation| matches!(operation, Operation::Write(bytes) if bytes.as_slice() == request),
        )
        .count();
    assert_eq!(sent, 1 + copies);
}
fn budgets(payload: u32) -> (UdpProtocolProfiles, OneShotRepeatBudget) {
    let quic = QuicRepeatBudget::new(4, 20)
        .unwrap()
        .with_repeat_delay(RepeatDelay::from_millis(10).unwrap())
        .with_max_repeat_payload_bytes(RepeatPayloadLimit::from_bytes(1).unwrap());
    let stun = OneShotRepeatBudget::new(RepeatCopies::Two)
        .with_repeat_delay(RepeatDelay::from_millis(80).unwrap())
        .with_repeat_window_ms(160)
        .unwrap()
        .with_max_repeat_payload_bytes(RepeatPayloadLimit::from_bytes(2 * payload).unwrap());
    let profiles = UdpProtocolProfiles::with_budgets(
        Some(ProtocolBranch::Profile(quic)),
        None,
        Some(ProtocolBranch::Profile(stun)),
        UnmatchedProtocol::Reject,
    )
    .unwrap();
    (profiles, stun)
}

pub(super) fn immediate() {
    let request = crate::sniff::udp::tests::stun_packet();
    let strategy = DatagramStrategy::StunBindingRepeat(
        OneShotRepeatBudget::new(RepeatCopies::Two).with_max_repeat_payload_bytes(
            RepeatPayloadLimit::from_bytes(request.len() as u32).unwrap(),
        ),
    );
    let operations = Arc::new(Mutex::new(Vec::new()));
    let mut stream = crate::anti_dpi::wrap_udp(
        accepted(&operations, 2),
        Some(blazecore_domain::anti_dpi::UdpProfiles::Fixed(strategy)),
        None,
    );
    write(&mut *stream, &request);
    assert_eq!(
        *operations.lock().unwrap(),
        [Operation::Write(request.clone()), Operation::Write(request)]
    );
}
pub(super) async fn expires() {
    let strategy = DatagramStrategy::DiscordDiscoveryRepeat(
        OneShotRepeatBudget::new(RepeatCopies::One)
            .with_repeat_window_ms(20)
            .unwrap(),
    );
    let operations = Arc::new(Mutex::new(Vec::new()));
    let mut stream = QuicInitialRepeat::for_strategy(accepted(&operations, 1), strategy);
    let cx = &mut Context::from_waker(Waker::noop());
    let accepted_at = Instant::now();
    let request = discord_discovery_request();
    tokio::time::advance(Duration::from_millis(19)).await;
    stream.emit_one_shot(cx, &request, Some(accepted_at), true);
    tokio::time::advance(Duration::from_millis(1)).await;
    stream.emit_one_shot(cx, &request, Some(accepted_at), true);
    assert_eq!(
        *operations.lock().unwrap(),
        [Operation::Write(request.into())]
    );
}
