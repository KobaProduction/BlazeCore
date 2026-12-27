use super::*;
use tokio::sync::oneshot::Sender;
pub(crate) async fn copy_response_with_flush_pressure<W, F>(
    make_writer: impl FnOnce(Box<dyn AsyncStream>) -> F,
    payload: &[u8],
) -> Capture
where
    W: AsyncStream,
    F: Future<Output = W>,
{
    let (write_release, blocked_write) = tokio::sync::oneshot::channel();
    let sink = MemoryStream {
        write_limit: Some(7),
        ..Default::default()
    };
    let capture = sink.output.clone();
    capture.lock().unwrap().write_release = Some(blocked_write);
    let writer = make_writer(Box::new(sink)).await;
    let mut relay = Relay::new(writer, capture);
    relay.initial().await;
    relay.release(payload, write_release);
    relay.drain(payload.len()).await;
    relay.finish().await
}
struct Relay<W> {
    reader: MemoryStream,
    writer: W,
    buffer: CopyBuffer,
    capture: Arc<Mutex<Capture>>,
    wakes: Arc<WakeCount>,
    waker: std::task::Waker,
}
impl<W: AsyncStream> Relay<W> {
    fn new(writer: W, capture: Arc<Mutex<Capture>>) -> Self {
        let reader = MemoryStream {
            pending_at_eof: true,
            ..Default::default()
        };
        let buffer = CopyBuffer::new(copy_buffer_size(DEFAULT_BUF_SIZE, &writer), true);
        let wakes = Arc::new(WakeCount(AtomicUsize::new(0)));
        let waker = std::task::Waker::from(wakes.clone());
        Self {
            reader,
            writer,
            buffer,
            capture,
            wakes,
            waker,
        }
    }
    fn pending(&mut self) {
        let mut cx = Context::from_waker(&self.waker);
        assert!(
            self.buffer
                .poll_copy(
                    &mut cx,
                    Pin::new(&mut self.reader),
                    Pin::new(&mut self.writer)
                )
                .is_pending()
        );
    }
    async fn initial(&mut self) {
        // Models an outer TLS handshake flush before any response body is available.
        let (initial_release, blocked_initial_flush) = tokio::sync::oneshot::channel();
        self.capture.lock().unwrap().flush_release = Some(blocked_initial_flush);
        for _ in 0..2 {
            self.pending();
            assert!(self.capture.lock().unwrap().data.is_empty());
        }
        assert_eq!(self.wakes.0.load(Ordering::Relaxed), 0);
        initial_release.send(()).unwrap();
        assert_eq!(self.wakes.0.load(Ordering::Relaxed), 1);
        self.pending();
        assert!(!self.buffer.need_flush);
        for _ in 0..2 {
            self.writer.flush().await.unwrap();
            assert!(self.capture.lock().unwrap().data.is_empty());
        }
    }

    fn release(&mut self, payload: &[u8], write_release: Sender<()>) {
        self.reader.input = std::io::Cursor::new(payload.to_vec());
        if payload.is_empty() {
            write_release.send(()).unwrap();
        } else {
            self.response(write_release);
        }
    }
    fn response(&mut self, write_release: Sender<()>) {
        self.pending();
        assert_eq!(self.capture.lock().unwrap().data.len(), 7);
        assert!(self.buffer.need_flush);
        let position = self.reader.input.position();

        let (flush_release, blocked_flush) = tokio::sync::oneshot::channel();
        self.capture.lock().unwrap().flush_release = Some(blocked_flush);
        write_release.send(()).unwrap();
        for _ in 0..2 {
            self.pending();
            assert_eq!(self.reader.input.position(), position);
            assert!(self.buffer.need_flush);
        }
        // Only poll_flush can register this wake; the write gate is already open.
        self.wakes.0.store(0, Ordering::Relaxed);
        flush_release.send(()).unwrap();
        assert_eq!(self.wakes.0.load(Ordering::Relaxed), 1);
    }

    async fn drain(&mut self, len: usize) {
        let mut quota_yields = 0;
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            std::future::poll_fn(|cx| self.poll_drain(cx, len, &mut quota_yields)),
        )
        .await
        .expect("copier did not resume after quota or flush pressure");
        if len > 2 * MAX_COPY_BYTES_PER_POLL {
            assert!(quota_yields > 0);
        }
    }
    fn poll_drain(
        &mut self,
        cx: &mut Context<'_>,
        len: usize,
        quota_yields: &mut usize,
    ) -> Poll<()> {
        let result =
            self.buffer
                .poll_copy(cx, Pin::new(&mut self.reader), Pin::new(&mut self.writer));
        assert!(result.is_pending(), "copy did not suspend: {result:?}");
        if self.buffer.cache_length > 0 || self.buffer.need_flush {
            return Poll::Pending;
        }
        if self.reader.input.position() as usize == len {
            return Poll::Ready(());
        }
        *quota_yields += 1;
        Poll::Pending
    }
    async fn finish(mut self) -> Capture {
        {
            let mut output = self.capture.lock().unwrap();
            output.bytes_before_shutdown = output.data.len();
        }
        self.shutdown().await;
        let wire_len = self.capture.lock().unwrap().data.len();
        self.writer.flush().await.unwrap();
        assert_eq!(self.capture.lock().unwrap().data.len(), wire_len);
        std::mem::take(&mut *self.capture.lock().unwrap())
    }
    async fn shutdown(&mut self) {
        self.reader.pending_at_eof = false;
        let mut state = TransferState::Running;
        std::future::poll_fn(|cx| {
            transfer_one_direction(
                cx,
                &mut state,
                &mut self.buffer,
                &mut self.reader,
                &mut self.writer,
            )
        })
        .await
        .unwrap();
    }
}
