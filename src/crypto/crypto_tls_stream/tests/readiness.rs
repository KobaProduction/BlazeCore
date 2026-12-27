use super::*;
use crate::sudoku_mask::{Prepared, Role, SudokuMaskConfig, SudokuStream};
type State = Arc<Mutex<WriteReadiness>>;
type Mask = (Arc<Prepared>, Role);
type Counts = (usize, usize, usize);
type Stream = CryptoTlsStream<SingleWriteWaiter>;
fn config() -> Arc<Prepared> {
    let config: SudokuMaskConfig<()> =
        serde_json::from_value(serde_json::json!({"protocol":null})).unwrap();
    config.prepare().unwrap()
}
fn sessions(reality: bool) -> (TlsConnection, TlsConnection) {
    if reality {
        let (client, server) = crate::reality::established_pair();
        (server, client)
    } else {
        completed_ordinary_connections()
    }
}
pub(super) fn plain(reality: bool) {
    for output_ready in [false, true] {
        for operation in [
            WriteOperation::Write,
            WriteOperation::WriteVectored,
            WriteOperation::Flush,
            WriteOperation::Shutdown,
            WriteOperation::DrainTls,
        ] {
            let state = Arc::new(Mutex::new(WriteReadiness::default()));
            let io = SingleWriteWaiter(state.clone());
            check(io, sessions(reality), state, None, output_ready, operation);
        }
    }
}
pub(super) fn masked(reality: bool) {
    for (role, peer_role) in [(Role::Client, Role::Server), (Role::Server, Role::Client)] {
        masked_operations(reality, role, peer_role);
    }
}
fn masked_operations(reality: bool, role: Role, peer_role: Role) {
    for output_ready in [false, true] {
        for operation in [
            WriteOperation::Write,
            WriteOperation::WriteVectored,
            WriteOperation::Flush,
            WriteOperation::Shutdown,
            WriteOperation::DrainTls,
            WriteOperation::Ping,
        ] {
            masked_case(sessions(reality), role, peer_role, output_ready, operation);
        }
    }
}

fn masked_case(
    pair: (TlsConnection, TlsConnection),
    role: Role,
    peer_role: Role,
    output_ready: bool,
    operation: WriteOperation,
) {
    let state = Arc::new(Mutex::new(WriteReadiness::default()));
    let config = config();
    let io = SudokuStream::new(
        Box::new(SingleWriteWaiter(state.clone())),
        config.clone(),
        role,
    );
    check(
        io,
        pair,
        state,
        Some((config, peer_role)),
        output_ready,
        operation,
    );
}
fn check<IO: AsyncStream>(
    io: IO,
    (session, mut peer): (TlsConnection, TlsConnection),
    state: State,
    mask: Option<Mask>,
    output_ready: bool,
    operation: WriteOperation,
) {
    let mut stream = CryptoTlsStream::new(io, session, None);
    let writer = Arc::new(WakeCount::default());
    let reader = Arc::new(WakeCount::default());
    let (write_waker, read_waker) = (writer.clone().into(), reader.clone().into());
    let mut write_cx = Context::from_waker(&write_waker);
    let mut read_cx = Context::from_waker(&read_waker);
    block(&mut stream, &mut write_cx, operation);
    assert_eq!(writer.0.load(Ordering::Relaxed), 0);
    let counts = incoming(&state, &mut peer, mask, output_ready);
    assert_incoming_tls_read(&mut stream, &mut read_cx);
    let readiness = ready(&state, counts);
    assert_eq!(writer.0.load(Ordering::Relaxed), 0);
    assert!(readiness.will_wake(&write_waker));
    // Cancel the reader; transport readiness must still reach only the writer.
    readiness.wake();
    assert_eq!(writer.0.load(Ordering::Relaxed), 1);
    assert_eq!(reader.0.load(Ordering::Relaxed), 0);
    state.lock().unwrap().allowance = usize::MAX;
    flush(stream, &mut write_cx);
}
fn flush<IO: AsyncStream>(mut stream: CryptoTlsStream<IO>, cx: &mut Context<'_>) {
    assert!(matches!(
        Pin::new(&mut stream).poll_flush(cx),
        Poll::Ready(Ok(()))
    ));
}
fn block<IO: AsyncStream>(
    stream: &mut CryptoTlsStream<IO>,
    cx: &mut Context<'_>,
    operation: WriteOperation,
) {
    saturate_tls_output(stream, cx);
    assert!(
        operation
            .poll(stream, cx, &BACKPRESSURE_PAYLOAD)
            .is_pending(),
        "expected {operation:?} to block"
    );
}
fn incoming(
    state: &State,
    peer: &mut TlsConnection,
    mask: Option<Mask>,
    output_ready: bool,
) -> Counts {
    peer.writer().write_all(b"incoming").unwrap();
    let mut state = state.lock().unwrap();
    if let Some((config, role)) = mask {
        let mut tls_wire = Vec::new();
        peer.write_tls(&mut tls_wire).unwrap();
        state.input = mask_wire(config, role, &tls_wire);
    } else {
        peer.write_tls(&mut state.input).unwrap();
    }
    if output_ready {
        state.allowance = usize::MAX;
    }
    (state.write_polls, state.flush_polls, state.output.len())
}
fn ready(state: &State, counts: Counts) -> Waker {
    let mut state = state.lock().unwrap();
    assert_eq!(
        (state.write_polls, state.flush_polls, state.output.len()),
        counts
    );
    state.waker.take().unwrap()
}
fn assert_incoming_tls_read<IO: AsyncStream>(
    stream: &mut CryptoTlsStream<IO>,
    cx: &mut Context<'_>,
) {
    let mut bytes = [0; 8];
    let mut buf = ReadBuf::new(&mut bytes);
    assert!(matches!(
        Pin::new(&mut *stream).poll_read(cx, &mut buf),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(buf.filled(), b"incoming");
    assert!(
        Pin::new(&mut *stream)
            .poll_read(cx, &mut ReadBuf::new(&mut [0]))
            .is_pending()
    );
}

fn mask_wire(
    config: Arc<crate::sudoku_mask::Prepared>,
    role: crate::sudoku_mask::Role,
    input: &[u8],
) -> Vec<u8> {
    let state = Arc::new(Mutex::new(WriteReadiness {
        allowance: usize::MAX,
        ..Default::default()
    }));
    let mut stream = crate::sudoku_mask::SudokuStream::new(
        Box::new(SingleWriteWaiter(state.clone())),
        config,
        role,
    );
    let mut cx = Context::from_waker(noop_waker_ref());
    assert!(
        matches!(Pin::new(&mut stream).poll_write(&mut cx, input), Poll::Ready(Ok(n)) if n == input.len())
    );
    assert!(matches!(
        Pin::new(&mut stream).poll_flush(&mut cx),
        Poll::Ready(Ok(()))
    ));
    std::mem::take(&mut state.lock().unwrap().output)
}
fn raw_stream(state: &State, raw_read: bool) -> Stream {
    let mut stream = CryptoTlsStream::new(
        SingleWriteWaiter(state.clone()),
        completed_reality_connection(),
        Some(TlsDeframer::new()),
    );
    stream.start_raw_write(b"last TLS bytes").unwrap();
    if raw_read {
        stream.start_raw_read().unwrap();
    }
    stream
}
pub(super) fn raw(raw_read: bool, operation: WriteOperation) {
    let state = Arc::new(Mutex::new(WriteReadiness::default()));
    let mut stream = raw_stream(&state, raw_read);
    let writer = Arc::new(WakeCount::default());
    let write_waker = writer.clone().into();
    let mut write_cx = Context::from_waker(&write_waker);
    let mut read_cx = Context::from_waker(noop_waker_ref());
    assert!(
        operation
            .poll(&mut stream, &mut write_cx, b"raw")
            .is_pending(),
        "expected {operation:?} to block"
    );
    let readiness = raw_reader(&mut stream, &state, &mut read_cx);
    assert!(readiness.will_wake(&write_waker));
    readiness.wake();
    assert!(writer.0.load(Ordering::Relaxed) > 0);
}
fn raw_reader(stream: &mut Stream, state: &State, cx: &mut Context<'_>) -> Waker {
    let polls = {
        let state = state.lock().unwrap();
        (state.write_polls, state.flush_polls)
    };
    assert!(
        Pin::new(stream)
            .poll_read(cx, &mut ReadBuf::new(&mut [0]))
            .is_pending()
    );
    let mut state = state.lock().unwrap();
    assert_eq!((state.write_polls, state.flush_polls), polls);
    state.waker.take().unwrap()
}
fn failing_io(state: &State, config: &Arc<Prepared>, masked: bool) -> Box<dyn AsyncStream> {
    let mut io: Box<dyn AsyncStream> = Box::new(SingleWriteWaiter(state.clone()));
    if masked {
        io = Box::new(crate::sudoku_mask::SudokuStream::new(
            io,
            config.clone(),
            crate::sudoku_mask::Role::Client,
        ));
    }
    io
}
pub(super) fn failure(masked: bool, session: TlsConnection) {
    let state = Arc::new(Mutex::new(WriteReadiness::default()));
    let config = config();
    let io = failing_io(&state, &config, masked);
    let mut stream = CryptoTlsStream::new(io, session, None);
    let writer = Arc::new(WakeCount::default());
    let waker = writer.clone().into();
    let mut write_cx = Context::from_waker(&waker);
    let mut read_cx = Context::from_waker(noop_waker_ref());
    saturate_tls_output(&mut stream, &mut write_cx);
    assert_eq!(writer.0.load(Ordering::Relaxed), 0);
    let invalid_record = vec![23, 3, 3, 0, 1, 0];
    state.lock().unwrap().input = if masked {
        mask_wire(config, crate::sudoku_mask::Role::Server, &invalid_record)
    } else {
        invalid_record
    };
    check_failure(stream, &writer, &mut write_cx, &mut read_cx);
    assert_eq!(state.lock().unwrap().allowance, 0);
}
fn check_failure(
    mut stream: CryptoTlsStream<Box<dyn AsyncStream>>,
    writer: &WakeCount,
    write_cx: &mut Context<'_>,
    read_cx: &mut Context<'_>,
) {
    assert!(
        matches!(Pin::new(&mut stream).poll_read(read_cx, &mut ReadBuf::new(&mut [0])),
            Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::InvalidData)
    );
    assert!(writer.0.load(Ordering::Relaxed) > 0);
    assert!(matches!(
        Pin::new(&mut stream).poll_write(write_cx, b"next"),
        Poll::Ready(Err(_))
    ));
}
pub(super) fn progress(raw: bool) {
    let state = Arc::new(Mutex::new(WriteReadiness {
        allowance: usize::MAX,
        ..Default::default()
    }));
    let mut stream = CryptoTlsStream::new(
        SingleWriteWaiter(state),
        completed_ordinary_connections().0,
        None,
    );
    if raw {
        stream.start_raw_write(b"last TLS bytes").unwrap();
    }
    let writer = Arc::new(WakeCount::default());
    let waker = writer.clone().into();
    let mut cx = Context::from_waker(&waker);
    write_all(&mut stream, &mut cx);
    assert_eq!(writer.0.load(Ordering::Relaxed), 0);
}
fn write_all(mut stream: &mut Stream, cx: &mut Context<'_>) {
    assert!(matches!(
        Pin::new(&mut *stream).poll_write(cx, b"data"),
        Poll::Ready(Ok(4))
    ));
    assert!(matches!(
        Pin::new(&mut *stream).poll_write_vectored(cx, &[io::IoSlice::new(b"more")]),
        Poll::Ready(Ok(4))
    ));
    assert!(matches!(
        Pin::new(&mut stream).poll_flush(cx),
        Poll::Ready(Ok(()))
    ));
    assert!(matches!(
        Pin::new(&mut stream).poll_shutdown(cx),
        Poll::Ready(Ok(()))
    ));
}
fn control_state(operation: WriteOperation) -> State {
    Arc::new(Mutex::new(WriteReadiness {
        allowance: usize::MAX,
        flush_blocked: matches!(operation, WriteOperation::Flush),
        shutdown_blocked: matches!(operation, WriteOperation::Shutdown),
        ..Default::default()
    }))
}
pub(super) fn control(operation: WriteOperation) {
    let state = control_state(operation);
    let mut stream = CryptoTlsStream::new(
        SingleWriteWaiter(state.clone()),
        completed_ordinary_connections().0,
        None,
    );
    let writer = Arc::new(WakeCount::default());
    let waker = writer.clone().into();
    let mut write_cx = Context::from_waker(&waker);
    assert!(matches!(
        Pin::new(&mut stream).poll_write(&mut write_cx, b"data"),
        Poll::Ready(Ok(4))
    ));
    assert!(operation.poll(&mut stream, &mut write_cx, &[]).is_pending());
    let readiness = cancel_reader(&state, &mut stream, &writer);
    resume(operation, stream, &writer, &mut write_cx, readiness);
}
fn cancel_reader(state: &State, stream: &mut Stream, writer: &WakeCount) -> Waker {
    let mut read_cx = Context::from_waker(noop_waker_ref());
    let flush_polls = state.lock().unwrap().flush_polls;
    assert!(
        Pin::new(stream)
            .poll_read(&mut read_cx, &mut ReadBuf::new(&mut [0]))
            .is_pending()
    );
    assert_eq!(writer.0.load(Ordering::Relaxed), 0);
    let mut state = state.lock().unwrap();
    assert_eq!(state.flush_polls, flush_polls);
    state.flush_blocked = false;
    state.shutdown_blocked = false;
    state.waker.take().unwrap()
}
fn resume(
    operation: WriteOperation,
    mut stream: Stream,
    writer: &WakeCount,
    write_cx: &mut Context<'_>,
    readiness: Waker,
) {
    readiness.wake();
    assert!(writer.0.load(Ordering::Relaxed) > 0);
    assert!(matches!(
        operation.poll(&mut stream, write_cx, &[]),
        Poll::Ready(Ok(()))
    ));
}
pub(super) fn raw_flush() {
    let state = blocked_flush();
    let mut stream = CryptoTlsStream::new(
        SingleWriteWaiter(state.clone()),
        completed_reality_connection(),
        None,
    );
    let mut cx = Context::from_waker(noop_waker_ref());
    assert!(matches!(
        Pin::new(&mut stream).poll_flush(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(state.lock().unwrap().flush_polls, 0);

    stream.start_raw_write(b"").unwrap();
    assert!(!stream.need_flush);
    assert!(Pin::new(&mut stream).poll_flush(&mut cx).is_pending());
    assert!(stream.raw_write_prefix.as_ref().unwrap().is_empty());
    finish_raw(stream, state, &mut cx);
}

fn blocked_flush() -> State {
    Arc::new(Mutex::new(WriteReadiness {
        flush_blocked: true,
        ..Default::default()
    }))
}
fn finish_raw(mut stream: Stream, state: State, cx: &mut Context<'_>) {
    state.lock().unwrap().flush_blocked = false;
    for expected_polls in [2, 3] {
        assert!(matches!(
            Pin::new(&mut stream).poll_flush(cx),
            Poll::Ready(Ok(()))
        ));
        assert!(stream.raw_write_prefix.is_none());
        assert!(!stream.need_flush);
        assert_eq!(state.lock().unwrap().flush_polls, expected_polls);
    }
}
