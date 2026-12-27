use super::*;
impl AnyTlsSession {
    /// Process outgoing data from streams
    pub(super) async fn process_outgoing(&self) {
        let mut rx = self.io.outgoing_rx.lock().await;

        while let Some((stream_id, data)) = rx.recv().await {
            if self.is_closed() {
                break;
            }

            // Check if this is a FIN signal (empty data)
            if data.is_empty() {
                self.finish_stream(stream_id).await;
            } else {
                // Send data frame
                let frame = Frame::data(stream_id, data);
                if let Err(e) = self.write_frame(&frame).await {
                    log::debug!("Failed to send data for stream {}: {}", stream_id, e);
                    break;
                }
            }
        }
    }
    async fn finish_stream(&self, stream_id: u32) {
        // Send FIN frame
        let frame = Frame::control(Command::Fin, stream_id);
        if let Err(e) = self.write_frame(&frame).await {
            log::debug!("Failed to send FIN for stream {}: {}", stream_id, e);
        }

        // Remove stream from map
        let mut streams = self.streams.write();
        streams.remove(&stream_id);
    }
    /// Write a frame to the connection with padding applied
    async fn write_frame(&self, frame: &Frame) -> io::Result<()> {
        // Use reusable write buffer to avoid allocation
        let mut write_buf = self.output.write_buf.lock().await;
        write_buf.clear();
        frame.encode_into(&mut write_buf)?;

        // Handle buffering
        if self.output.buffering.load(Ordering::Relaxed) {
            let mut buffer = self.output.buffer.lock().await;
            buffer.extend_from_slice(&write_buf);
            return Ok(());
        }

        self.prepend_buffered(&mut write_buf).await;
        if let Some(pkt) = self.padding_index() {
            return self.write_with_padding(write_buf.split(), pkt).await;
        }
        // Write directly
        let mut writer = self.io.writer.lock().await;
        writer.write_all(&write_buf).await?;
        writer.flush().await
    }
    async fn prepend_buffered(&self, write_buf: &mut BytesMut) {
        let mut buffer = self.output.buffer.lock().await;
        if !buffer.is_empty() {
            // Prepend buffered data
            let mut combined = BytesMut::from(&buffer[..]);
            combined.extend_from_slice(write_buf);
            write_buf.clear();
            write_buf.extend_from_slice(&combined);
            buffer.clear();
        }
    }
    fn padding_index(&self) -> Option<u32> {
        if self.output.send_padding.load(Ordering::Relaxed) {
            // Use fetch_add + 1 to match Go's Add() semantics (returns new value)
            // This ensures packets 1-7 get padded (not 0-7), matching reference implementations
            let pkt = self.output.pkt_counter.fetch_add(1, Ordering::SeqCst) + 1;

            if pkt < self.padding.stop() {
                return Some(pkt);
            }
            self.output.send_padding.store(false, Ordering::Relaxed);
        }
        None
    }
    /// Write data with padding applied according to scheme
    pub(super) async fn write_with_padding(&self, mut data: BytesMut, pkt: u32) -> io::Result<()> {
        let pkt_sizes = self.padding.generate_record_payload_sizes(pkt);

        let mut writer = self.io.writer.lock().await;

        for size in pkt_sizes {
            if size == CHECK_MARK {
                if data.is_empty() {
                    break;
                }
                continue;
            }
            write_segment(&mut **writer, &mut data, size as usize).await?;
        }
        if !data.is_empty() {
            writer.write_all(&data).await?;
        }

        writer.flush().await
    }

    /// Send SYNACK for a stream (server side, protocol v2)
    pub async fn send_synack(&self, stream_id: u32, error: Option<&str>) -> io::Result<()> {
        if self.peer_version() < 2 {
            return Ok(());
        }

        let frame = if let Some(err) = error {
            Frame::with_data(Command::SynAck, stream_id, Bytes::from(err.to_string()))
        } else {
            Frame::control(Command::SynAck, stream_id)
        };

        self.write_control_frame(&frame).await
    }

    /// Write a control frame with timeout
    ///
    /// Control frames (Settings, Alert, SYNACK, etc.) should complete quickly.
    /// If they timeout, the connection is likely dead and should be closed.
    pub(super) async fn write_control_frame(&self, frame: &Frame) -> io::Result<()> {
        match tokio::time::timeout(CONTROL_FRAME_TIMEOUT, self.write_frame(frame)).await {
            Ok(result) => result,
            Err(_) => {
                log::warn!(
                    "Control frame write timed out after {:?}, closing session",
                    CONTROL_FRAME_TIMEOUT
                );
                self.close().await;
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "control frame write timed out",
                ))
            }
        }
    }
}
async fn write_segment(
    writer: &mut (impl AsyncWrite + Unpin + ?Sized),
    data: &mut BytesMut,
    size: usize,
) -> io::Result<()> {
    if data.len() > size {
        writer.write_all(&data[..size]).await?;
        *data = data.split_off(size);
    } else {
        let payload_len = data.len();
        if data.is_empty() {
            append_padding(data, size, false);
        } else {
            append_padding(data, size - payload_len, true);
        }
        writer.write_all(data).await?;
        data.clear();
    }
    Ok(())
}
