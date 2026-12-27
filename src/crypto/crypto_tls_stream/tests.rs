use super::*;
use futures::task::noop_waker_ref;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::task::{Wake, Waker};

const BACKPRESSURE_PAYLOAD: [u8; 16 * 1024] = [7; 16 * 1024];

#[derive(Default)]
struct WriteReadiness {
    allowance: usize,
    waker: Option<Waker>,
    input: Vec<u8>,
    output: Vec<u8>,
    write_polls: usize,
    flush_polls: usize,
    flush_blocked: bool,
    shutdown_blocked: bool,
}

struct SingleWriteWaiter(Arc<Mutex<WriteReadiness>>);

impl AsyncRead for SingleWriteWaiter {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut state = self.0.lock().unwrap();
        if state.input.is_empty() {
            return Poll::Pending;
        }
        let n = buf.remaining().min(state.input.len());
        buf.put_slice(&state.input[..n]);
        state.input.drain(..n);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for SingleWriteWaiter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut state = self.0.lock().unwrap();
        state.write_polls += 1;
        if state.allowance == 0 {
            state.waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = state.allowance.min(buf.len());
        state.allowance -= n;
        state.output.extend_from_slice(&buf[..n]);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.0.lock().unwrap();
        state.flush_polls += 1;
        if state.flush_blocked {
            state.waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.0.lock().unwrap();
        if state.shutdown_blocked {
            state.waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncPing for SingleWriteWaiter {
    fn supports_ping(&self) -> bool {
        true
    }

    fn poll_write_ping(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        self.poll_write(cx, b"ping")
            .map(|result| result.map(|_| true))
    }
}

impl AsyncStream for SingleWriteWaiter {}

#[derive(Default)]
struct WakeCount(AtomicUsize);

impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[derive(Clone, Copy, Debug)]
enum WriteOperation {
    Write,
    WriteVectored,
    Flush,
    Shutdown,
    DrainTls,
    Ping,
}

impl WriteOperation {
    fn poll<IO: AsyncStream>(
        self,
        stream: &mut CryptoTlsStream<IO>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<()>> {
        match self {
            Self::Write => Pin::new(stream).poll_write(cx, data).map(|r| r.map(|_| ())),
            Self::WriteVectored => Pin::new(stream)
                .poll_write_vectored(cx, &[io::IoSlice::new(data)])
                .map(|r| r.map(|_| ())),
            Self::Flush => Pin::new(stream).poll_flush(cx),
            Self::Shutdown => Pin::new(stream).poll_shutdown(cx),
            Self::DrainTls => stream.poll_drain_tls(cx),
            Self::Ping => Pin::new(stream).poll_write_ping(cx).map(|r| r.map(|_| ())),
        }
    }
}

fn saturate_tls_output<IO: AsyncStream>(stream: &mut CryptoTlsStream<IO>, cx: &mut Context<'_>) {
    for _ in 0..32 {
        if Pin::new(&mut *stream)
            .poll_write(cx, &BACKPRESSURE_PAYLOAD)
            .is_pending()
        {
            return;
        }
    }
    panic!("TLS output did not reach backpressure");
}

#[test]
fn tls_reads_leave_output_and_writer_readiness_untouched() {
    for reality in [false, true] {
        readiness::plain(reality);
    }
}
#[test]
fn masked_tls_reads_leave_output_and_writer_readiness_untouched() {
    for reality in [false, true] {
        readiness::masked(reality);
    }
}
mod readiness;
mod transport;
mod update;
use transport::{completed_ordinary_connections, ordinary_connections};

#[test]
fn split_tls_tasks_keep_raw_and_ping_write_readiness() {
    for raw_read in [false, true] {
        for operation in [
            WriteOperation::Write,
            WriteOperation::WriteVectored,
            WriteOperation::Flush,
            WriteOperation::Shutdown,
            WriteOperation::Ping,
        ] {
            readiness::raw(raw_read, operation);
        }
    }
}

#[test]
fn tls_receive_errors_wake_writers_without_outbound_progress() {
    for masked in [false, true] {
        for session in [
            completed_ordinary_connections().0,
            completed_reality_connection(),
        ] {
            readiness::failure(masked, session);
        }
    }
}

#[test]
fn tls_writer_progress_does_not_wake_itself() {
    for raw in [false, true] {
        readiness::progress(raw);
    }
}

#[test]
fn tls_control_readiness_survives_reader_cancellation() {
    for operation in [WriteOperation::Flush, WriteOperation::Shutdown] {
        readiness::control(operation);
    }
}

#[test]
fn raw_flush_retains_prefix_until_transport_flush_completes() {
    readiness::raw_flush();
}

#[test]
fn key_update_response_precedes_the_next_application_write() {
    for (drain_first, (session, peer)) in [
        (false, completed_ordinary_connections()),
        (false, crate::reality::established_pair()),
        (true, completed_ordinary_connections()),
        (true, crate::reality::established_pair()),
    ] {
        update::assert_key_update_response_order(drain_first, session, peer);
    }
}

#[tokio::test]
async fn vision_prefix_stays_in_one_record_after_peer_key_update() {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        for size in [32, 8, 21, 27, 28, 47, 48, 64] {
            update::prefix(size).await;
        }
    })
    .await
    .unwrap();
}

struct PendingWriteIo;

impl AsyncRead for PendingWriteIo {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for PendingWriteIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncPing for PendingWriteIo {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncStream for PendingWriteIo {}

struct ZeroWriteIo;

impl AsyncRead for ZeroWriteIo {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for ZeroWriteIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(0))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncPing for ZeroWriteIo {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncStream for ZeroWriteIo {}

fn completed_reality_connection() -> TlsConnection {
    crate::reality::established_pair().1
}

#[tokio::test]
async fn reality_certificate_errors_match_across_read_modes() {
    transport::cert_errors().await;
}

#[tokio::test]
async fn reality_shutdown_preserves_buffered_data_before_close_notify() {
    transport::shutdown().await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn raw_tcp_capability_requires_drained_io_and_open_directions() {
    transport::plain_tcp().await;
}

#[tokio::test]
async fn ordinary_tls_drain_and_shutdown_preserve_data_and_fatal_alert_after_backpressure() {
    use transport::AlertSender;
    for drain_first in [false, true] {
        for sender in [AlertSender::Client, AlertSender::Server] {
            transport::alert(sender, drain_first).await;
        }
    }
}

#[tokio::test]
async fn vectored_tls_roundtrip_with_partial_transport_writes() {
    transport::vectored().await;
}

#[test]
fn vectored_reality_fallback_accounts_for_accepted_plaintext_under_backpressure() {
    transport::fallback();
}

#[tokio::test]
async fn raw_vectors_follow_the_entire_encrypted_prefix() {
    transport::raw_vectors().await;
}

#[tokio::test]
async fn ordinary_preread_returns_to_backend_reads_at_a_record_boundary() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let payload = vec![42; 40_000];
    for split in [0, 1, 4, 5, 10, 20_000, usize::MAX] {
        let (mut sender, receiver) = crate::reality::established_pair();
        sender.writer().write_all(&payload).unwrap();
        let mut ciphertext = Vec::new();
        sender.write_tls(&mut ciphertext).unwrap();
        let split = split.min(ciphertext.len());
        let (io, mut peer) = tokio::io::duplex(65536);
        peer.write_all(&ciphertext[split..]).await.unwrap();
        let mut stream =
            CryptoTlsStream::handshake(io, receiver, TlsReadMode::Stream, &ciphertext[..split])
                .await
                .unwrap();
        let mut received = vec![0; payload.len()];
        stream.read_exact(&mut received).await.unwrap();
        assert_eq!(received, payload);
        assert!(matches!(stream.input, TlsInput::Stream));
    }
}

#[test]
fn reality_stream_stops_accepting_plaintext_when_tls_output_is_blocked() {
    let mut stream = CryptoTlsStream::new(PendingWriteIo, completed_reality_connection(), None);
    let mut cx = Context::from_waker(noop_waker_ref());
    let data = [0u8; 16 * 1024];
    let mut accepted = 0;

    for _ in 0..16 {
        match Pin::new(&mut stream).poll_write(&mut cx, &data) {
            Poll::Ready(Ok(written)) => accepted += written,
            Poll::Pending => break,
            Poll::Ready(Err(error)) => panic!("unexpected write error: {error}"),
        }
    }

    assert!(
        accepted <= 64 * 1024,
        "blocked REALITY stream accepted {accepted} plaintext bytes"
    );
}

#[test]
fn reality_stream_rejects_write_zero_without_waiting_for_a_wake() {
    let mut stream = CryptoTlsStream::new(ZeroWriteIo, completed_reality_connection(), None);
    let mut cx = Context::from_waker(noop_waker_ref());

    let result = Pin::new(&mut stream).poll_write(&mut cx, &[0; 1024]);
    assert!(matches!(
        result,
        Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::WriteZero
    ));
}
