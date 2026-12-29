use super::*;
#[derive(Clone, Copy)]
pub(super) struct Endpoints {
    pub(super) peer: SocketAddr,
    pub(super) source: SocketAddr,
}
type ResponseSlot<'a> = mpsc::Permit<'a, DestinationResponse>;

impl Endpoints {
    pub(super) fn new(peer: SocketAddr, source: SocketAddr) -> Self {
        Self { peer, source }
    }
    fn received(self, len: usize) {
        let Self { peer, source } = self;
        debug!("[TunUdpSession {peer}] Response from {source}: {len} bytes");
    }

    fn send_error(self, error: &io::Error) {
        debug!(
            "[TunUdpSession {}] Send error to {}: {}",
            self.peer, self.source, error
        );
    }

    fn deliver(
        self,
        permit: io::Result<Option<ResponseSlot<'_>>>,
        bytes: &[u8],
        cancellation: Option<&CancellationToken>,
    ) -> bool {
        let slot = match permit {
            Ok(Some(slot)) => slot,
            Ok(None) => return false,
            Err(error) => {
                self.send_error(&error);
                return false;
            }
        };
        slot.send(self.response(bytes, cancellation.cloned()));
        true
    }

    fn response(
        self,
        bytes: &[u8],
        cancellation: Option<CancellationToken>,
    ) -> DestinationResponse {
        let mut payload = PacketBuffer::copy_from_slice(bytes);
        payload.peer = crate::wireguard::flow_peer();
        DestinationResponse {
            message: (payload, self.source, self.peer),
            cancellation,
        }
    }
}

/// Per-destination task. Owns the proxy stream exclusively, handling both
/// reads (blocking) and writes (via channel). Self-terminates after
/// CONNECTION_TIMEOUT of inactivity. Sends responses directly to the
/// TUN manager, bypassing the session task.
pub(super) async fn destination_task(
    endpoints: Endpoints,
    stream: Box<dyn AsyncMessageStream>,
    write_rx: mpsc::Receiver<QueuedPacket>,
    response_tx: mpsc::Sender<DestinationResponse>,
    _permit: BudgetPermit,
) {
    let cancellation = stream.flow().map(|flow| flow.cancel.clone());
    let mut destination = Destination {
        endpoints,
        stream,
        write_rx,
        response_tx,
        writer: DestinationWriter::default(),
    };
    tokio::select! {
        biased;
        () = wait_response_cancel(cancellation.as_ref()) => {}
        () = destination.forward(cancellation.as_ref()) => {}
    }
}

enum DestinationWrite {
    Deferred,
    Flushed(io::Result<()>),
}

#[derive(Default)]
struct DestinationWriter {
    pending: Option<QueuedPacket>,
    // Keep the accepted bytes charged to the queue until the adapter flushes them.
    deferred: Option<BudgetPermit>,
    deferred_count: usize,
    flushing: bool,
}

impl DestinationWriter {
    fn write(
        &mut self,
        stream: &mut dyn AsyncMessageStream,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if self.flushing {
            return Poll::Ready(Ok(()));
        }
        if let Some(packet) = &self.pending {
            std::task::ready!(Pin::new(stream).poll_write_message(cx, &packet.payload))?;
            self.flushing = true;
        }
        Poll::Ready(Ok(()))
    }
    fn poll(
        &mut self,
        stream: &mut dyn AsyncMessageStream,
        cx: &mut Context<'_>,
        allow_lookahead: bool,
    ) -> Poll<DestinationWrite> {
        if let Err(error) = std::task::ready!(self.write(stream, cx)) {
            return Poll::Ready(DestinationWrite::Flushed(Err(error)));
        }
        if !self.flushing && self.deferred.is_none() {
            return Poll::Pending;
        }
        match Pin::new(&mut *stream).poll_flush_message(cx) {
            Poll::Ready(result) => Poll::Ready(DestinationWrite::Flushed(result)),
            Poll::Pending
                if allow_lookahead
                    && self.pending.is_some()
                    && self.deferred_count < MAX_DEFERRED_WRITES
                    && stream.waiting_for_next_datagram() =>
            {
                Poll::Ready(DestinationWrite::Deferred)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_io(
        &mut self,
        stream: &mut dyn AsyncMessageStream,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<Action> {
        // Local DNS writes can depend on the read side finishing an exchange.
        if let Poll::Ready(progress) = self.poll(stream, cx, true) {
            return Poll::Ready(Action::Written(progress));
        }
        if let Poll::Ready(result) = Pin::new(stream).poll_read_message(cx, buf) {
            return Poll::Ready(Action::Read(result));
        }
        Poll::Pending
    }

    fn defer_pending(&mut self) {
        let QueuedPacket {
            _permit: permit, ..
        } = self.pending.take().expect("accepted datagram");
        if let Some(deferred) = &mut self.deferred {
            // All queued packets for this destination share the manager's byte budget.
            deferred.merge(permit);
        } else {
            self.deferred = Some(permit);
        }
        self.deferred_count += 1;
        self.flushing = false;
    }

    async fn reserve_response<'a>(
        &mut self,
        stream: &mut dyn AsyncMessageStream,
        response_tx: &'a mpsc::Sender<DestinationResponse>,
        write_timeout: Pin<&mut Sleep>,
    ) -> io::Result<Option<ResponseSlot<'a>>> {
        let capacity = tokio::time::timeout(WRITE_TIMEOUT, response_tx.reserve());
        tokio::pin!(capacity);
        if self.deferred.is_some() {
            // A staged original still has to flush while response delivery is backpressured.
            let written = tokio::select! {
                _result = std::future::poll_fn(|cx| self.poll(stream, cx, false)) => _result,
                () = write_timeout => return Ok(None),
                _slot = &mut capacity => return Ok(_slot.ok().and_then(Result::ok)),
            };
            let DestinationWrite::Flushed(result) = written else {
                unreachable!("an original is already deferred");
            };
            result?;
            *self = Self::default();
        }
        Ok(capacity.await.ok().and_then(Result::ok))
    }
}

enum Action {
    Read(io::Result<()>),
    Write(Option<QueuedPacket>),
    Written(DestinationWrite),
    Timeout,
}
struct Destination {
    endpoints: Endpoints,
    stream: Box<dyn AsyncMessageStream>,
    write_rx: mpsc::Receiver<QueuedPacket>,
    response_tx: mpsc::Sender<DestinationResponse>,
    writer: DestinationWriter,
}
struct Timers<'a> {
    idle: Pin<&'a mut Sleep>,
    write: Pin<&'a mut Sleep>,
}
impl Timers<'_> {
    fn active(&mut self) {
        self.idle
            .as_mut()
            .reset(Instant::now() + CONNECTION_TIMEOUT);
    }
}

impl Destination {
    async fn forward(&mut self, cancellation: Option<&CancellationToken>) {
        let mut read_buf = vec![0u8; 65535];
        let mut timers = Timers {
            idle: std::pin::pin!(tokio::time::sleep(CONNECTION_TIMEOUT)),
            write: std::pin::pin!(tokio::time::sleep(WRITE_TIMEOUT)),
        };
        loop {
            let mut buf = ReadBuf::new(&mut read_buf);
            let action = self.next(&mut buf, &mut timers).await;
            if !self
                .progress(action, buf.filled(), &mut timers, cancellation)
                .await
            {
                break;
            }
        }
    }

    async fn next(&mut self, buf: &mut ReadBuf<'_>, timers: &mut Timers<'_>) -> Action {
        let writer = &mut self.writer;
        let stream = &mut self.stream;
        let can_take_next = writer.pending.is_none();
        let has_write = writer.pending.is_some() || writer.deferred.is_some();
        let io = std::future::poll_fn(|cx| writer.poll_io(&mut **stream, cx, buf));
        tokio::select! {
            action = io => action,
            msg = self.write_rx.recv(), if can_take_next => Action::Write(msg),
            _ = timers.write.as_mut(), if has_write => Action::Timeout,
            _ = timers.idle.as_mut() => Action::Timeout,
        }
    }

    fn eof(&self, len: usize) -> bool {
        DatagramRead::classify(len, || self.stream.read_message_eof_on_empty())
            == DatagramRead::EndOfStream
    }
    async fn reply(
        &mut self,
        bytes: &[u8],
        timers: &mut Timers<'_>,
        cancellation: Option<&CancellationToken>,
    ) -> bool {
        if self.eof(bytes.len()) {
            return false;
        }
        timers.active();
        self.endpoints.received(bytes.len());
        let permit = self
            .writer
            .reserve_response(&mut *self.stream, &self.response_tx, timers.write.as_mut())
            .await;
        self.endpoints.deliver(permit, bytes, cancellation)
    }

    async fn progress(
        &mut self,
        action: Action,
        bytes: &[u8],
        timers: &mut Timers<'_>,
        cancellation: Option<&CancellationToken>,
    ) -> bool {
        match action {
            Action::Write(Some(packet)) => self.start_write(packet, timers),
            Action::Written(result) => return self.written(result),
            Action::Read(Err(error)) => {
                self.read_error(error);
                return false;
            }
            Action::Timeout => {
                self.timeout();
                return false;
            }
            Action::Write(None) => return false,
            Action::Read(Ok(())) => return self.reply(bytes, timers, cancellation).await,
        }
        true
    }
    fn written(&mut self, result: DestinationWrite) -> bool {
        match result {
            DestinationWrite::Deferred => self.writer.defer_pending(),
            DestinationWrite::Flushed(Ok(())) => self.writer = DestinationWriter::default(),
            DestinationWrite::Flushed(Err(error)) => {
                self.endpoints.send_error(&error);
                return false;
            }
        }
        true
    }
    fn start_write(&mut self, packet: QueuedPacket, timers: &mut Timers<'_>) {
        timers.active();
        timers.write.as_mut().reset(Instant::now() + WRITE_TIMEOUT);
        self.writer.pending = Some(packet);
        self.writer.flushing = false;
    }
    fn timeout(&self) {
        debug!(
            "[TunUdpSession {}] Idle timeout for {}",
            self.endpoints.peer, self.endpoints.source
        );
    }
    fn read_error(&self, error: io::Error) {
        debug!(
            "[TunUdpSession {}] Read error from {}: {}",
            self.endpoints.peer, self.endpoints.source, error
        );
    }
}
