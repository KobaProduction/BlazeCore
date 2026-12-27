use super::*;
use blazecore_domain::anti_dpi::{RepeatPayloadLimit, UdpProfiles};
pub(super) fn version() {
    let mut cold = cold_initial_header();
    cold[6] ^= 1;
    let (Some(mut flight), _) = Flight::first(RepeatInitial::test_partial(&cold), &cold) else {
        panic!("expected an active tokenless flight");
    };
    let hint = version_negotiation(&cold[6..14]);
    check_invalid(&mut flight, &hint);
    assert!(flight.observe_reply(&hint));
    let flight = alternate(flight);
    let (Some(mut flight), false) = flight.sent(&cold) else {
        panic!("late old Initial should pass without restarting the current flight");
    };
    assert!(flight.observe_reply(&hint));
    check_previous(flight);
}

fn check_previous(flight: Flight) {
    assert!(matches!(
        flight,
        Flight::Retryable(RetryFlight {
            previous_version: Some(_),
            version_hint: None,
            ..
        })
    ));
}
fn check_invalid(flight: &mut Flight, hint: &[u8]) {
    let mut invalid = hint.to_vec();
    invalid.extend_from_slice(&1u32.to_be_bytes());
    assert!(flight.observe_reply(&invalid));
    invalid = hint.to_vec();
    invalid[7] ^= 1;
    assert!(flight.observe_reply(&invalid));
    assert!(matches!(
        &*flight,
        Flight::Retryable(RetryFlight {
            version_hint: None,
            ..
        })
    ));
}
fn alternate(flight: Flight) -> Flight {
    let alternate = blazecore_test_support::quic::rfc9369_v2_client_initial();
    let mut failed_protection = alternate.clone();
    *failed_protection.last_mut().unwrap() ^= 1;
    let (Some(flight), false) = flight.sent(&failed_protection) else {
        panic!("failed Initial protection must leave the hint untouched");
    };
    let (Some(flight), true) = flight.sent(&alternate) else {
        panic!("the independently validated alternate Initial should be eligible");
    };
    flight
}
pub(super) fn partial() {
    let cold = cold_initial_header();
    let (Some(mut flight), true) = Flight::first(RepeatInitial::test_partial(&cold), &cold) else {
        panic!("expected an active partial ClientHello");
    };
    assert!(flight.observe_reply(&RETRY[..5]));
    assert!(flight.observe_reply(&invalid_retry()));
    assert!(flight.observe_reply(&version_negotiation(&cold[6..14])));
    partial_hint(&mut flight);
    assert!(flight.observe_reply(b"ordinary server datagram"));
    assert!(matches!(flight, Flight::ClientHello { previous: None, .. }));
}
fn partial_hint(flight: &mut Flight) {
    assert!(matches!(
        &*flight,
        Flight::Retryable(RetryFlight {
            hello: Some(_),
            hint: None,
            version_hint: Some(_),
            ..
        })
    ));
    assert!(flight.observe_reply(RETRY));
    assert!(flight.observe_reply(&invalid_retry()));
    assert!(matches!(
        &*flight,
        Flight::Retryable(RetryFlight {
            hello: Some(_),
            hint: Some(_),
            ..
        })
    ));
}
pub(super) fn required() {
    let packet = client_initial();
    let quic = QuicRepeatBudget::default();
    let mapped = UdpProfiles::ByProtocol(
        UdpProtocolProfiles::new(Some(quic), None, UnmatchedProtocol::Pass).unwrap(),
    );
    let fixed = UdpProfiles::Fixed(DatagramStrategy::QuicInitialRepeat(quic));
    let reorder = UdpProfiles::Fixed(DatagramStrategy::QuicInitialReorder(
        QuicReorderBudget::default(),
    ));
    for profiles in [fixed, mapped, reorder] {
        check_required(&packet, profiles, reorder);
    }
}
fn check_required(packet: &[u8], profiles: UdpProfiles, reorder: UdpProfiles) {
    let operations = Log::default();
    let cx = &mut Context::from_waker(Waker::noop());
    let mut denied = crate::anti_dpi::wrap_required_udp(accepted(&operations, 2), profiles, None);
    for payload in [b"ordinary".as_slice(), packet] {
        assert!(matches!(
            Pin::new(&mut *denied).poll_write_message(cx, payload),
            Poll::Ready(Err(_))
        ));
    }
    assert_eq!(
        std::mem::take(&mut *operations.lock().unwrap()),
        [Operation::Drop]
    );
    if profiles != reorder {
        verify_acceptance(&operations, profiles, packet);
    }
}

fn verify_acceptance(operations: &Log, profiles: UdpProfiles, packet: &[u8]) {
    let mut stream = crate::anti_dpi::wrap_required_udp(accepted(operations, 2), profiles, None);
    write(&mut *stream, packet);
    assert_eq!(
        *operations.lock().unwrap(),
        [
            Operation::Write(packet.to_vec()),
            Operation::Write(packet.to_vec())
        ]
    );
}
pub(super) async fn budget() {
    let packet = client_initial();
    let mut stream = pending_stream();
    let cx = &mut Context::from_waker(Waker::noop());
    assert!(
        Pin::new(&mut stream)
            .poll_write_message(cx, &packet)
            .is_pending()
    );
    assert!(matches!(stream.window, RepeatWindow::First(None)));
    tokio::time::advance(Duration::from_millis(100)).await;
    let accepted_at = Instant::now();
    write(&mut stream, &packet);
    assert!(matches!(
        &stream.window,
        RepeatWindow::Open { expiry, remaining: 1, .. }
            if expiry.deadline() == accepted_at + Duration::from_millis(9)
    ));
    check_expiry(&mut stream, &packet, accepted_at).await;
}

fn pending_stream() -> QuicInitialRepeat {
    let writes = [
        Poll::Pending,
        Poll::Ready(Ok(())),
        Poll::Ready(Ok(())),
        Poll::Ready(Ok(())),
    ];
    QuicInitialRepeat::new(
        socket(&Log::default(), writes),
        QuicRepeatBudget::new(2, 9).unwrap(),
    )
}
async fn check_expiry(stream: &mut QuicInitialRepeat, packet: &[u8], accepted_at: Instant) {
    tokio::time::advance(Duration::from_millis(9)).await;
    let cx = &mut Context::from_waker(Waker::noop());
    assert!(matches!(
        Pin::new(&mut *stream).poll_write_message(cx, packet),
        Poll::Ready(Ok(()))
    ));
    assert!(matches!(stream.window, RepeatWindow::Closed));
    stream.window = RepeatWindow::First(None);
    assert!(stream.observe_sent(cx, packet, Some(accepted_at)).is_none());
    assert!(matches!(stream.window, RepeatWindow::Closed));
}
pub(super) fn stale() {
    let (cold, retry, after) = RetryOriginal::test_stale_token_retry_exchange();
    let copy_bytes = u32::try_from(cold.len() + after.len()).unwrap();
    let budget = QuicRepeatBudget::default()
        .with_max_repeat_payload_bytes(RepeatPayloadLimit::from_bytes(copy_bytes).unwrap());
    let operations = Arc::new(Mutex::new(Vec::new()));
    let mut stream = QuicInitialRepeat::new(accepted(&operations, 6), budget);
    let deadline = Instant::now() + REPEAT_WINDOW;
    write(&mut stream, &cold);
    assert_eq!(
        stream.remaining_repeat_payload_bytes,
        Some(after.len() as u32)
    );
    write(&mut stream, &cold);
    invalid_hint(&mut stream, retry.clone());
    stream.observe_reply(&retry);
    write(&mut stream, &cold);
    stale_window(&stream, deadline, after.len());
    write(&mut stream, &after);
    assert_eq!(stream.remaining_repeat_payload_bytes, Some(0));
    check_writes(&operations, &cold, &after);
}
fn invalid_hint(stream: &mut QuicInitialRepeat, mut damaged: Vec<u8>) {
    *damaged.last_mut().unwrap() ^= 1;
    stream.observe_reply(&damaged);
    assert!(matches!(
        &stream.window,
        RepeatWindow::Open {
            flight: Flight::Retryable(RetryFlight { hint: None, .. }),
            ..
        }
    ));
}
fn stale_window(stream: &QuicInitialRepeat, deadline: Instant, len: usize) {
    assert!(matches!(
        &stream.window,
        RepeatWindow::Open {
            expiry,
            remaining: 1,
            flight: Flight::Retryable(RetryFlight { hint: Some(_), .. }),
        } if expiry.deadline() == deadline
    ));
    assert_eq!(stream.remaining_repeat_payload_bytes, Some(len as u32));
}
fn check_writes(operations: &Log, cold: &[u8], after: &[u8]) {
    assert_eq!(
        *operations.lock().unwrap(),
        [cold, cold, cold, cold, after, after].map(|packet| Operation::Write(packet.to_vec()))
    );
}

pub(super) async fn waiting() {
    let cold = cold_initial_header();
    let mut stream =
        QuicInitialRepeat::new(socket(&Log::default(), []), QuicRepeatBudget::default());
    let cx = &mut Context::from_waker(Waker::noop());
    let deadline = Instant::now() + REPEAT_WINDOW;

    for should_expire in [false, true] {
        stream.window = open(&cold, deadline);
        stream.observe_reply(RETRY);
        stream.observe_reply(&invalid_retry());
        if should_expire {
            tokio::time::advance(REPEAT_WINDOW).await;
            stream.poll_expiry(cx);
            assert!(matches!(stream.window, RepeatWindow::Closed));
            break;
        }
        consume_budget(&mut stream, cx, &cold, deadline);
    }
}
fn open(cold: &[u8], deadline: Instant) -> RepeatWindow {
    RepeatWindow::Open {
        expiry: Box::pin(sleep_until(deadline)),
        remaining: MAX_INITIAL_DATAGRAMS - 1,
        flight: Flight::Retryable(RetryFlight {
            original: RepeatRetryOriginal::from_first(cold).unwrap(),
            hello: None,
            hint: None,
            version_hint: None,
            previous_version: None,
        }),
    }
}
fn consume_budget(
    stream: &mut QuicInitialRepeat,
    cx: &mut Context<'_>,
    cold: &[u8],
    deadline: Instant,
) {
    for expected_remaining in (1..MAX_INITIAL_DATAGRAMS - 1).rev() {
        assert!(stream.observe_sent(cx, cold, None).is_none());
        assert!(matches!(
            &stream.window,
            RepeatWindow::Open {
                expiry,
                remaining,
                flight: Flight::Retryable(RetryFlight { hint: Some(_), .. }),
            } if expiry.deadline() == deadline && *remaining == expected_remaining
        ));
    }
    assert!(stream.observe_sent(cx, cold, None).is_none());
    assert!(matches!(stream.window, RepeatWindow::Closed));
}
pub(super) fn payload() {
    let cold = cold_initial_header();
    let deadline = Instant::now() + REPEAT_WINDOW;
    let operations = Arc::new(Mutex::new(Vec::new()));
    let budget = QuicRepeatBudget::default()
        .with_max_repeat_payload_bytes(RepeatPayloadLimit::from_bytes(9).unwrap());
    let mut stream = payload_stream(&operations, budget);
    // Start after classification and exercise only optional sends on the native stream.
    stream.window = open(&cold, deadline);
    stream.remaining_repeat_payload_bytes = budget
        .max_repeat_payload_bytes()
        .map(|limit| limit.as_bytes());
    let cx = &mut Context::from_waker(Waker::noop());
    stream.send_copies(cx, b"large", Some(deadline));
    assert_eq!(stream.remaining_repeat_payload_bytes, Some(4));
    check_retry(&mut stream);
    optional(&mut stream, cx, deadline);
    check_payloads(&operations);
}

fn check_payloads(operations: &Log) {
    assert_eq!(
        *operations.lock().unwrap(),
        [b"large".as_slice(), b"busy", b"fail", b"fits"]
            .map(|bytes| Operation::Write(bytes.into()))
    );
}
fn payload_stream(operations: &Log, budget: QuicRepeatBudget) -> QuicInitialRepeat {
    let writes = [
        Poll::Ready(Ok(())),
        Poll::Pending,
        Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())),
        Poll::Ready(Ok(())),
    ];
    QuicInitialRepeat::new(socket(operations, writes), budget)
}
fn check_retry(stream: &mut QuicInitialRepeat) {
    stream.observe_reply(RETRY);
    assert!(matches!(
        &stream.window,
        RepeatWindow::Open {
            flight: Flight::Retryable(RetryFlight { hint: Some(_), .. }),
            ..
        }
    ));
}
fn optional(stream: &mut QuicInitialRepeat, cx: &mut Context<'_>, deadline: Instant) {
    for bytes in [b"large".as_slice(), b"busy", b"fail"] {
        stream.send_copies(cx, bytes, Some(deadline));
        assert_eq!(stream.remaining_repeat_payload_bytes, Some(4));
    }
    stream.send_copies(cx, b"fits", Some(deadline));
    stream.send_copies(cx, b"x", Some(deadline));
    assert_eq!(stream.remaining_repeat_payload_bytes, Some(0));
}
