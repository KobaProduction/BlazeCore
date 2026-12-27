use super::*;
use OutgoingMessage::*;
use tokio::io::AsyncWrite;
impl ClientSessionState {
    /// Writer loop - sends frames to the transport with padding
    ///
    /// Uses reusable buffers to minimize allocations in the hot path:
    /// - write_buf: for encoding frames
    /// - padding_buf: for constructing payload + padding in single writes
    ///
    /// Key optimizations:
    /// - Buffered messages (Settings + SYN + destination) sent as single TLS record
    /// - Padding frames concatenated with payload before write (single syscall)
    /// - Zero-allocation padding using put_bytes()
    pub(super) async fn writer_loop<W>(
        session_weak: std::sync::Weak<Self>,
        mut writer: W,
        mut outgoing_rx: mpsc::Receiver<OutgoingMessage>,
        close_notify: CancellationToken,
    ) -> io::Result<()>
    where
        W: tokio::io::AsyncWrite + Send + Unpin,
    {
        log::debug!("AnyTLS client writer loop started");

        let mut batch = Self::batch();
        while let Some(msg) = Self::next(&mut outgoing_rx, &close_notify).await {
            let Some(session) = session_weak.upgrade() else {
                log::debug!("AnyTLS client writer loop: session dropped, exiting");
                break;
            };
            if session.is_closed.load(Ordering::Relaxed) {
                break;
            }

            Self::write_queued(&session, &mut writer, &mut outgoing_rx, &mut batch, msg).await?;
        }
        log::debug!("AnyTLS client writer loop: channel closed, exiting");
        Ok(())
    }

    fn batch() -> WriteBatch {
        WriteBatch {
            frame: BytesMut::with_capacity(65536 + FRAME_HEADER_SIZE + 64),
            padding: BytesMut::with_capacity(65536 + FRAME_HEADER_SIZE * 2 + 64),
            unflushed_bytes: 0,
        }
    }
    async fn next(
        outgoing_rx: &mut mpsc::Receiver<OutgoingMessage>,
        close_notify: &CancellationToken,
    ) -> Option<OutgoingMessage> {
        tokio::select! {
            _message = outgoing_rx.recv() => _message,
            _ = close_notify.cancelled() => {
                log::debug!("AnyTLS client writer loop: close_notify triggered");
                None
            }
        }
    }
    async fn write_queued<W>(
        session: &Arc<Self>,
        writer: &mut W,
        outgoing_rx: &mut mpsc::Receiver<OutgoingMessage>,
        batch: &mut WriteBatch,
        msg: OutgoingMessage,
    ) -> io::Result<()>
    where
        W: tokio::io::AsyncWrite + Send + Unpin,
    {
        batch.frame.clear();
        match msg {
            Flush { done } => Self::flush_request(batch, writer, done).await,
            Buffered { data } => Self::buffered(session, writer, batch, data).await,
            Control {
                cmd,
                stream_id,
                data,
            } => {
                let frame = Frame::with_data(cmd, stream_id, data);
                Self::control(session, writer, batch, frame).await
            }
            Data { stream_id, data } => {
                let frame = Frame::data(stream_id, data);
                Self::data(session, writer, batch, outgoing_rx, frame).await
            }
            Fin { stream_id } => Self::fin(session, writer, batch, stream_id).await,
        }
    }
    async fn flush_request(
        batch: &mut WriteBatch,
        writer: &mut (impl AsyncWrite + Unpin),
        done: oneshot::Sender<()>,
    ) -> io::Result<()> {
        batch.flush(writer).await?;
        let _ = done.send(());
        Ok(())
    }
    async fn buffered(
        session: &Arc<Self>,
        writer: &mut (impl AsyncWrite + Send + Unpin),
        batch: &mut WriteBatch,
        data: Bytes,
    ) -> io::Result<()> {
        // Send buffered frames as a single TLS record.
        log::debug!("AnyTLS client writer: buffered frames {} bytes", data.len());
        Self::write_with_padding(session, writer, &data, &mut batch.padding).await?;
        batch.flush(writer).await
    }
    async fn control(
        session: &Arc<Self>,
        writer: &mut (impl AsyncWrite + Send + Unpin),
        batch: &mut WriteBatch,
        frame: Frame,
    ) -> io::Result<()> {
        session.arm_warm_open_watchdog(frame.cmd, frame.stream_id);
        frame.encode_into(&mut batch.frame)?;
        log::debug!(
            "AnyTLS client writer: control frame {} bytes",
            batch.frame.len()
        );
        Self::write_with_padding(session, writer, &batch.frame, &mut batch.padding).await?;

        batch.flush(writer).await
    }
    async fn data(
        session: &Arc<Self>,
        writer: &mut (impl AsyncWrite + Send + Unpin),
        batch: &mut WriteBatch,
        outgoing_rx: &mpsc::Receiver<OutgoingMessage>,
        frame: Frame,
    ) -> io::Result<()> {
        let stream_id = frame.stream_id;
        let padding_active = session.send_padding.load(Ordering::Relaxed);
        frame.encode_into(&mut batch.frame)?;
        log::debug!(
            "AnyTLS client writer: stream {} data {} bytes",
            stream_id,
            batch.frame.len()
        );
        Self::write_with_padding(session, writer, &batch.frame, &mut batch.padding).await?;

        batch.finish_data(writer, padding_active, outgoing_rx).await
    }
    async fn fin(
        session: &Arc<Self>,
        writer: &mut (impl AsyncWrite + Send + Unpin),
        batch: &mut WriteBatch,
        stream_id: u32,
    ) -> io::Result<()> {
        Frame::control(Command::Fin, stream_id).encode_into(&mut batch.frame)?;
        log::debug!("AnyTLS client writer: stream {} FIN", stream_id);
        Self::write_with_padding(session, writer, &batch.frame, &mut batch.padding).await?;
        batch.flush(writer).await?;
        session.streams.lock().remove(&stream_id);
        Ok(())
    }

    fn arm_warm_open_watchdog(&self, cmd: Command, stream_id: u32) {
        // Do not charge the previous lease's queued writes against the new stream.
        if cmd == Command::Syn && stream_id >= 2 && self.peer_version.load(Ordering::Relaxed) >= 2 {
            *self.open_deadline.lock() =
                Some(tokio::time::Instant::now() + std::time::Duration::from_secs(3));
            self.deadline_changed.notify_one();
        }
    }

    /// Write data with padding applied (client-side padding)
    ///
    /// Key optimizations for protocol conformance and performance:
    /// 1. Payload + padding are concatenated BEFORE write (single TLS record)
    /// 2. Uses put_bytes() for zero-fill (no Vec allocation)
    /// 3. Reuses padding_buf across calls
    ///
    /// This matches the reference Go implementation which uses slices.Concat()
    /// to combine payload and padding before writing.
    pub(super) async fn write_with_padding<W>(
        session: &Arc<Self>,
        writer: &mut W,
        data: &[u8],
        padding_buf: &mut BytesMut,
    ) -> io::Result<()>
    where
        W: tokio::io::AsyncWrite + Send + Unpin,
    {
        let Some(sizes) = session.record_sizes() else {
            return writer.write_all(data).await;
        };
        write_records(writer, data, padding_buf, sizes).await
    }
    fn record_sizes(&self) -> Option<Vec<i32>> {
        if !self.send_padding.load(Ordering::Relaxed) {
            return None;
        }
        let pkt = self.pkt_counter.fetch_add(1, Ordering::Relaxed) + 1;
        let padding = self.padding.read().clone();
        if pkt >= padding.stop() {
            self.send_padding.store(false, Ordering::Relaxed);
            return None;
        }
        Some(padding.generate_record_payload_sizes(pkt))
    }
}
async fn write_records(
    writer: &mut (impl AsyncWrite + Unpin),
    data: &[u8],
    padding_buf: &mut BytesMut,
    pkt_sizes: Vec<i32>,
) -> io::Result<()> {
    use crate::anytls::anytls_padding::CHECK_MARK;
    let mut remaining = data;

    for size in pkt_sizes {
        if size == CHECK_MARK {
            if remaining.is_empty() {
                break;
            }
            continue;
        }

        remaining = write_segment(writer, remaining, padding_buf, size as usize).await?;
    }
    if !remaining.is_empty() {
        writer.write_all(remaining).await?;
    }

    Ok(())
}

async fn write_segment<'a>(
    writer: &mut (impl AsyncWrite + Unpin),
    remaining: &'a [u8],
    padding_buf: &mut BytesMut,
    size: usize,
) -> io::Result<&'a [u8]> {
    if remaining.len() > size {
        writer.write_all(&remaining[..size]).await?;
        return Ok(&remaining[size..]);
    }
    write_record(writer, remaining, padding_buf, size).await?;
    Ok(&[])
}
async fn write_record(
    writer: &mut (impl AsyncWrite + Unpin),
    remaining: &[u8],
    padding_buf: &mut BytesMut,
    size: usize,
) -> io::Result<()> {
    if remaining.is_empty() {
        padding_buf.clear();
        padding_buf.reserve(FRAME_HEADER_SIZE + size);
        append_padding(padding_buf, size, false);
        return writer.write_all(padding_buf).await;
    }
    let padding_budget = size - remaining.len();
    if padding_budget <= FRAME_HEADER_SIZE {
        return writer.write_all(remaining).await;
    }
    // Payload and padding share one write to preserve TLS record boundaries.
    padding_buf.clear();
    padding_buf.reserve(size);
    padding_buf.extend_from_slice(remaining);
    append_padding(padding_buf, padding_budget, true);
    writer.write_all(padding_buf).await
}
