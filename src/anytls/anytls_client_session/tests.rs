use super::*;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

#[derive(Default)]
struct WriteLog {
    writes: Vec<Vec<u8>>,
    pending: Vec<u8>,
    flushed: Vec<Vec<u8>>,
}

struct RecordingWriter(Arc<Mutex<WriteLog>>);

impl tokio::io::AsyncWrite for RecordingWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut log = self.0.lock();
        log.writes.push(data.to_vec());
        log.pending.extend_from_slice(data);
        Poll::Ready(Ok(data.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut log = self.0.lock();
        let bytes = std::mem::take(&mut log.pending);
        log.flushed.push(bytes);
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}

fn writer_state() -> (Arc<ClientSessionState>, mpsc::Receiver<OutgoingMessage>) {
    let (outgoing_tx, rx) = mpsc::channel(STREAM_CHANNEL_BUFFER);
    let state = Arc::new(ClientSessionState {
        streams: Mutex::new(HashMap::new()),
        stream_id_counter: AtomicU32::new(1),
        outgoing_tx,
        is_closed: Arc::new(AtomicBool::new(false)),
        padding: Arc::new(parking_lot::RwLock::new(Arc::new(
            PaddingFactory::new(b"stop=1\n0=0-0").unwrap(),
        ))),
        peer_version: AtomicU8::new(1),
        open_deadline: Mutex::new(None),
        deadline_changed: Notify::new(),
        send_padding: AtomicBool::new(false),
        pkt_counter: AtomicU32::new(0),
        initial_buffer: std::sync::Mutex::new(None),
        close_notify: CancellationToken::new(),
    });
    (state, rx)
}

fn warm_session() -> (Arc<AnyTlsClientSession>, mpsc::Receiver<OutgoingMessage>) {
    let (state, rx) = writer_state();
    let session = Arc::new(AnyTlsClientSession {
        state,
        tasks: Vec::new(),
    });
    (session, rx)
}

#[tokio::test]
async fn alert_payload_is_redacted_from_client_error() {
    let (state, _outgoing) = writer_state();
    let frame = Frame::with_data(Command::Alert, 17, Bytes::from_static(b"peer marker"));
    let error = state.handle_frame(frame).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
    assert_eq!(
        error.to_string(),
        "AnyTLS server sent ALERT (stream 17, 11 bytes)"
    );
    assert!(state.is_closed.load(Ordering::Relaxed));
}

#[tokio::test]
async fn closed_stream_open_is_retryable_without_registering_or_queueing() {
    let (session, mut rx) = warm_session();
    session.close();
    let destination = NetLocation::from_str("example.org:443", None).unwrap();
    assert!(
        session
            .try_open_stream(destination.clone())
            .await
            .unwrap()
            .is_none()
    );
    assert!(session.state.streams.lock().is_empty());
    assert!(matches!(
        rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    let error = session.open_stream(destination).await.err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::NotConnected);
}

mod opening;
#[tokio::test]
async fn queued_syn_is_the_stream_open_retry_boundary() {
    opening::retry().await;
}
#[tokio::test]
async fn session_closure_while_reserving_syn_does_not_admit_it() {
    opening::close().await;
}

#[tokio::test]
async fn padding_segments_preserve_write_boundaries_without_flushing() {
    for case in crate::anytls::anytls_padding::padding_write_cases() {
        let (state, _rx) = writer_state();
        *state.padding.write() =
            Arc::new(PaddingFactory::new(format!("stop=8\n1={}", case.sizes).as_bytes()).unwrap());
        state.send_padding.store(true, Ordering::Relaxed);
        let log = Arc::new(Mutex::new(WriteLog::default()));
        ClientSessionState::write_with_padding(
            &state,
            &mut RecordingWriter(log.clone()),
            &case.payload,
            &mut BytesMut::new(),
        )
        .await
        .unwrap();
        let log = log.lock();
        assert_eq!(log.writes, case.writes, "sizes={}", case.sizes);
        assert!(log.flushed.is_empty());
        assert_eq!(state.pkt_counter.load(Ordering::Relaxed), 1);
    }
}

mod updates;
#[tokio::test]
async fn padding_updates_propagate_without_resetting_sessions() {
    updates::propagate().await;
}

#[tokio::test]
async fn authentication_padding_length_matches_its_clamped_body() {
    use tokio::io::AsyncReadExt;
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let (transport, mut peer) = tokio::io::duplex(31);
        let task = tokio::spawn(async move {
            let mut transport: Box<dyn AsyncStream> = Box::new(transport);
            let padding = PaddingFactory::new(b"stop=8\n0=1048576-1048576").unwrap();
            ClientSessionState::send_auth(&mut transport, &[42; 32], &padding)
                .await
                .unwrap();
        });
        let mut bytes = Vec::new();
        peer.read_to_end(&mut bytes).await.unwrap();
        task.await.unwrap();
        assert_eq!(&bytes[..32], &[42; 32]);
        assert_eq!(&bytes[32..34], &[255, 255]);
        assert_eq!(bytes.len(), 34 + 65535);
    })
    .await
    .unwrap();
}

mod padding;
#[tokio::test]
async fn split_waste_respects_payload_record_wire_budget() {
    padding::budget().await;
}
#[tokio::test]
async fn watchdog_arms_only_for_version_two_warm_syns() {
    padding::watchdog().await;
}
#[tokio::test]
async fn pure_padding_splits_at_the_frame_payload_limit() {
    padding::pure().await;
}
#[tokio::test]
async fn authentication_padding_is_clamped_to_its_wire_length() {
    padding::auth().await;
}

mod writer;
#[tokio::test]
async fn writer_batches_ready_data_but_preserves_flush_and_fin_barriers() {
    writer::batch().await;
}
#[tokio::test]
async fn writer_flushes_sparse_data_without_an_explicit_barrier() {
    writer::sparse().await;
}
#[tokio::test]
async fn padding_transition_preserves_data_under_transport_backpressure() {
    writer::transition().await;
}

async fn open() -> (
    Arc<AnyTlsClientSession>,
    AnyTlsStream,
    tokio::io::DuplexStream,
) {
    let (transport, peer) = tokio::io::duplex(128);
    let session = AnyTlsClientSession::new(
        Box::new(transport),
        "test",
        Arc::new(parking_lot::RwLock::new(PaddingFactory::default_factory())),
    )
    .await
    .unwrap();
    let stream = session
        .open_stream(NetLocation::from_str("127.0.0.1:12345", None).unwrap())
        .await
        .unwrap();
    (session, stream, peer)
}

#[tokio::test]
async fn stalled_transport_backpressures_all_streams() {
    let (session, mut stream, peer) = open().await;
    let bytes = vec![1; 2 * 1024 * 1024];
    assert!(
        tokio::time::timeout(Duration::from_millis(50), stream.write_all(&bytes))
            .await
            .is_err()
    );
    assert!(session.state.outgoing_tx.capacity() <= STREAM_CHANNEL_BUFFER);
    drop(peer);
}

#[tokio::test]
async fn transport_eof_wakes_parked_reader() {
    let (session, mut stream, mut peer) = open().await;
    peer.shutdown().await.unwrap();
    let mut byte = [0];
    let result = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut byte))
        .await
        .unwrap();
    assert_eq!(result.unwrap(), 0);
    assert!(session.state.streams.lock().is_empty());
}

#[tokio::test]
async fn dropping_last_owner_cancels_stalled_io() {
    let (session, mut stream, _peer) = open().await;
    stream.write_all(b"payload").await.unwrap();
    tokio::task::yield_now().await;
    let state = Arc::downgrade(&session.state);
    let tasks = session.tasks.clone();
    drop(session);
    drop(stream);
    tokio::time::timeout(Duration::from_secs(1), async {
        while tasks.iter().any(|task| !task.is_finished()) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(state.upgrade().is_none());
}

mod shutdown;
#[tokio::test]
async fn local_completion_removes_registration_without_closing_the_session() {
    shutdown::local().await;
}

#[tokio::test]
async fn cancelled_stream_open_retires_the_session() {
    let (session, mut stream, _peer) = open().await;
    assert!(
        tokio::time::timeout(
            Duration::from_millis(50),
            stream.write_all(&vec![0; 2 * 1024 * 1024])
        )
        .await
        .is_err()
    );
    let destination = NetLocation::from_str("127.0.0.1:12345", None).unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(50), session.open_stream(destination))
            .await
            .is_err()
    );
    assert!(session.state.is_closed.load(Ordering::Relaxed));
    drop(stream);
}

#[tokio::test]
async fn shutdown_drains_data_after_a_cancelled_flush() {
    shutdown::cancelled().await;
}
