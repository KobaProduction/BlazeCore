use super::*;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Waker;

const REPEAT_WINDOW: Duration =
    Duration::from_millis(QuicRepeatBudget::MAX_REPEAT_WINDOW_MS as u64);
const MAX_INITIAL_DATAGRAMS: u8 = QuicRepeatBudget::MAX_INITIAL_DATAGRAMS;

fn cold_initial_header() -> Vec<u8> {
    let mut bytes = vec![0xc0, 0, 0, 0, 1, 8];
    // RFC 9001 Appendix A.2 original DCID and empty client SCID.
    bytes.extend_from_slice(&[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]);
    bytes.push(0);
    bytes.push(0);
    let payload = 1200 - bytes.len() - 2;
    bytes.extend_from_slice(&(0x4000 | payload as u16).to_be_bytes());
    bytes.resize(1200, 0);
    bytes
}

// RFC 9001 Appendix A.4.
const RETRY: &[u8] = &[
    0xff, 0, 0, 0, 1, 0, 8, 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5, 0x74, 0x6f, 0x6b, 0x65,
    0x6e, 0x04, 0xa2, 0x65, 0xba, 0x2e, 0xff, 0x4d, 0x82, 0x90, 0x58, 0xfb, 0x3f, 0x0f, 0x24, 0x96,
    0xba,
];

fn invalid_retry() -> Vec<u8> {
    let mut bytes = RETRY.to_vec();
    *bytes.last_mut().unwrap() ^= 1;
    bytes
}

fn version_negotiation(destination_id: &[u8]) -> Vec<u8> {
    let mut reply = vec![0x80, 0, 0, 0, 0, 0, destination_id.len() as u8];
    reply.extend_from_slice(destination_id);
    reply.extend_from_slice(&0x0a1a_2a3a_u32.to_be_bytes());
    reply.extend_from_slice(&0x6b33_43cf_u32.to_be_bytes());
    reply
}

#[test]
fn version_hint_needs_an_independently_validated_fresh_initial() {
    retry::version();
}

#[test]
fn retry_hint_can_arrive_before_the_tokenless_client_hello_is_complete() {
    retry::partial();
}

fn client_initial() -> Vec<u8> {
    let mut endpoint = quinn_proto::Endpoint::new(
        Arc::new(quinn_proto::EndpointConfig::default()),
        None,
        false,
        None,
    );
    let client =
        quinn_proto::ClientConfig::with_root_certificates(Arc::new(rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        }))
        .unwrap();
    let now = Instant::now().into_std();
    let (_, mut connection) = endpoint
        .connect(now, client, "127.0.0.1:4433".parse().unwrap(), "quic.test")
        .unwrap();
    let mut packet = Vec::new();
    let transmit = connection.poll_transmit(now, 1, &mut packet).unwrap();
    packet.truncate(transmit.size);
    packet
}

#[tokio::test(start_paused = true)]
async fn required_udp_repeats_a_real_initial_and_blocks_inapplicable_packets() {
    retry::required();
}

#[tokio::test(start_paused = true)]
async fn configured_quic_repeat_budget_starts_on_accepted_original() {
    retry::budget().await;
}

#[tokio::test(start_paused = true)]
async fn stale_token_initial_follows_retry_without_recopying_old_original() {
    retry::stale();
}

#[tokio::test(start_paused = true)]
async fn awaiting_retry_uses_the_same_accepted_datagram_budget_and_deadline() {
    retry::waiting().await;
}

#[derive(Debug, PartialEq, Eq)]
enum Operation {
    Write(Vec<u8>),
    Read,
    Flush,
    Shutdown,
    Drop,
}

#[tokio::test(start_paused = true)]
async fn quic_repeat_payload_budget_charges_only_accepted_copies_and_survives_retry() {
    retry::payload();
}

struct RecordedSocket {
    operations: Arc<Mutex<Vec<Operation>>>,
    writes: VecDeque<Poll<io::Result<()>>>,
}

impl Drop for RecordedSocket {
    fn drop(&mut self) {
        if let Ok(mut operations) = self.operations.lock() {
            operations.push(Operation::Drop);
        }
    }
}

impl AsyncWriteMessage for RecordedSocket {
    fn poll_write_message(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<()>> {
        self.operations
            .lock()
            .unwrap()
            .push(Operation::Write(bytes.into()));
        self.writes.pop_front().expect("unexpected write attempt")
    }
}

impl AsyncFlushMessage for RecordedSocket {
    fn poll_flush_message(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.operations.lock().unwrap().push(Operation::Flush);
        Poll::Ready(Ok(()))
    }
}

impl AsyncShutdownMessage for RecordedSocket {
    fn poll_shutdown_message(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.operations.lock().unwrap().push(Operation::Shutdown);
        Poll::Ready(Ok(()))
    }
}

impl AsyncReadMessage for RecordedSocket {
    fn poll_read_message(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.operations.lock().unwrap().push(Operation::Read);
        Poll::Pending
    }
}

impl AsyncPing for RecordedSocket {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncMessageStream for RecordedSocket {}

#[derive(Default)]
struct ReaderWake(AtomicBool);

impl std::task::Wake for ReaderWake {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

fn discord_discovery_request() -> [u8; 74] {
    let mut bytes = [0; 74];
    bytes[..8].copy_from_slice(&[0, 1, 0, 70, 0x12, 0x34, 0x56, 0x78]);
    bytes
}

mod pacing;
mod policy;
mod retry;

type Log = Arc<Mutex<Vec<Operation>>>;
type WritePoll = Poll<io::Result<()>>;
fn socket(log: &Log, writes: impl IntoIterator<Item = WritePoll>) -> Box<RecordedSocket> {
    Box::new(RecordedSocket {
        operations: log.clone(),
        writes: writes.into_iter().collect(),
    })
}
fn accepted(log: &Log, n: usize) -> Box<RecordedSocket> {
    socket(log, (0..n).map(|_| Poll::Ready(Ok(()))))
}
fn write(stream: &mut dyn AsyncMessageStream, bytes: &[u8]) {
    let cx = &mut Context::from_waker(Waker::noop());
    assert!(matches!(
        Pin::new(stream).poll_write_message(cx, bytes),
        Poll::Ready(Ok(()))
    ));
}

#[tokio::test(start_paused = true)]
async fn paced_repeats_wait_for_the_pending_original_and_resume_on_the_reader() {
    pacing::resume().await;
}

#[tokio::test(start_paused = true)]
async fn paced_final_quic_copies_debit_only_the_accepted_attempt() {
    pacing::final_copies().await;
}

#[tokio::test(start_paused = true)]
async fn paced_stun_map_uses_the_selected_budget_instead_of_the_quic_budget() {
    pacing::stun().await;
}

#[test]
fn immediate_one_shot_payload_limit_applies_without_a_window() {
    pacing::immediate();
}

#[tokio::test(start_paused = true)]
async fn immediate_one_shot_window_expires_from_original_acceptance() {
    pacing::expires().await;
}

#[test]
fn udp_protocol_map_rejects_before_native_reads_and_writes() {
    policy::rejected();
}

#[tokio::test]
async fn udp_protocol_map_releases_rejected_native_socket_immediately() {
    policy::release().await;
}

#[test]
fn udp_protocol_map_explicit_reject_never_polls_native_socket() {
    policy::explicit();
}

#[test]
fn udp_protocol_map_waits_for_acceptance_and_wakes_its_reader() {
    policy::wakes();
}

#[test]
fn strict_quic_reorder_first_passthrough_failure_is_terminal_after_pending() {
    policy::reorder();
}

#[test]
fn strict_udp_protocol_map_ends_both_sides_after_first_allowed_write_fails() {
    policy::strict();
}

#[test]
fn discord_repeat_waits_for_original_acceptance_and_never_queues_a_copy() {
    use blazecore_domain::anti_dpi::RepeatCopies;

    for strategy in [
        DatagramStrategy::DiscordDiscoveryRepeat(RepeatCopies::Two.into()),
        DatagramStrategy::UdpInitialRepeat(
            QuicRepeatBudget::default().with_copies(RepeatCopies::Two),
        ),
    ] {
        assert_one_shot_repeat_waits_for_acceptance(strategy, &discord_discovery_request());
    }
}

#[test]
fn stun_repeat_waits_for_original_acceptance_and_never_queues_a_copy() {
    assert_one_shot_repeat_waits_for_acceptance(
        DatagramStrategy::StunBindingRepeat(blazecore_domain::anti_dpi::RepeatCopies::Two.into()),
        &crate::sniff::udp::tests::stun_packet(),
    );
}

fn assert_one_shot_repeat_waits_for_acceptance(strategy: DatagramStrategy, bytes: &[u8]) {
    let failure = io::ErrorKind::NetworkUnreachable;
    for copy in [Poll::Pending, Poll::Ready(Err(failure.into()))] {
        let operations = Arc::new(Mutex::new(Vec::new()));
        let writes = [
            Poll::Pending,
            Poll::Ready(Err(failure.into())),
            Poll::Ready(Ok(())),
            copy,
            Poll::Ready(Ok(())),
        ];
        let mut stream = super::super::wrap_udp(
            socket(&operations, writes),
            Some(blazecore_domain::anti_dpi::UdpProfiles::Fixed(strategy)),
            None,
        );
        check_one_shot(&mut *stream, bytes, failure);
        check_operations(&operations, bytes);
    }
}
fn check_one_shot(stream: &mut dyn AsyncMessageStream, bytes: &[u8], failure: io::ErrorKind) {
    let cx = &mut Context::from_waker(Waker::noop());
    assert!(
        Pin::new(&mut *stream)
            .poll_write_message(cx, bytes)
            .is_pending()
    );
    assert!(matches!(
        Pin::new(&mut *stream).poll_write_message(cx, bytes),
        Poll::Ready(Err(error)) if error.kind() == failure
    ));
    write(stream, bytes);
    flush_and_send(stream, bytes);
}
fn flush_and_send(stream: &mut dyn AsyncMessageStream, bytes: &[u8]) {
    let cx = &mut Context::from_waker(Waker::noop());
    assert!(matches!(
        Pin::new(&mut *stream).poll_flush_message(cx),
        Poll::Ready(Ok(()))
    ));
    assert!(matches!(
        Pin::new(&mut *stream).poll_write_message(cx, bytes),
        Poll::Ready(Ok(()))
    ));
    assert!(matches!(
        Pin::new(&mut *stream).poll_shutdown_message(cx),
        Poll::Ready(Ok(()))
    ));
}
fn check_operations(operations: &Log, bytes: &[u8]) {
    assert_eq!(
        *operations.lock().unwrap(),
        [
            Operation::Write(bytes.into()),
            Operation::Write(bytes.into()),
            Operation::Write(bytes.into()),
            Operation::Write(bytes.into()),
            Operation::Flush,
            Operation::Write(bytes.into()),
            Operation::Shutdown,
        ]
    );
}

#[test]
fn discord_repeat_ignores_discovery_after_first_ordinary_datagram() {
    use blazecore_domain::anti_dpi::{OneShotRepeatBudget, RepeatDelay};

    let paced =
        OneShotRepeatBudget::default().with_repeat_delay(RepeatDelay::from_millis(20).unwrap());
    for strategy in [
        DatagramStrategy::DiscordDiscoveryRepeat(Default::default()),
        DatagramStrategy::DiscordDiscoveryRepeat(paced),
        DatagramStrategy::UdpInitialRepeat(QuicRepeatBudget::default()),
    ] {
        assert_discovery_repeat_ignores_later_request(strategy);
    }
}

fn assert_discovery_repeat_ignores_later_request(strategy: DatagramStrategy) {
    let operations = Arc::new(Mutex::new(Vec::new()));
    let mut stream = super::super::wrap_udp(
        accepted(&operations, 2),
        Some(blazecore_domain::anti_dpi::UdpProfiles::Fixed(strategy)),
        None,
    );
    let bytes = discord_discovery_request();
    for packet in [&bytes[..73], bytes.as_slice()] {
        write(&mut *stream, packet);
    }
    assert_eq!(
        *operations.lock().unwrap(),
        [
            Operation::Write(bytes[..73].into()),
            Operation::Write(bytes.into())
        ]
    );
}

#[test]
fn busy_optional_repeat_does_not_delay_next_original_flush_or_shutdown() {
    use blazecore_domain::anti_dpi::RepeatCopies;

    let operations = Arc::new(Mutex::new(Vec::new()));
    let writes = [Poll::Ready(Ok(())), Poll::Pending, Poll::Ready(Ok(()))];
    let mut stream = QuicInitialRepeat::new(
        socket(&operations, writes),
        QuicRepeatBudget::default().with_copies(RepeatCopies::Two),
    );
    let cx = &mut Context::from_waker(Waker::noop());
    let first = b"first original";
    write(&mut stream, first);
    // Simulate the eligible repeat attempt after the accepted original.
    stream.send_copies(cx, first, Some(Instant::now() + REPEAT_WINDOW));
    flush_and_send(&mut stream, b"next original");
    busy_operations(&operations, first);
}
fn busy_operations(operations: &Log, first: &[u8]) {
    assert_eq!(
        *operations.lock().unwrap(),
        [
            Operation::Write(first.to_vec()),
            Operation::Write(first.to_vec()),
            Operation::Flush,
            Operation::Write(b"next original".to_vec()),
            Operation::Shutdown,
        ]
    );
}

#[test]
fn original_send_failure_is_returned_without_an_extra_attempt() {
    let operations = Arc::new(Mutex::new(Vec::new()));
    let failure = io::ErrorKind::NetworkUnreachable;
    let mut stream = QuicInitialRepeat::new(
        Box::new(RecordedSocket {
            operations: Arc::clone(&operations),
            writes: [Poll::Ready(Err(failure.into()))].into(),
        }),
        QuicRepeatBudget::default(),
    );
    let cx = &mut Context::from_waker(Waker::noop());
    let result = Pin::new(&mut stream).poll_write_message(cx, b"original");
    assert!(matches!(result, Poll::Ready(Err(error)) if error.kind() == failure));
    assert_eq!(
        *operations.lock().unwrap(),
        [Operation::Write(b"original".to_vec())]
    );
}
