use super::*;
impl ClientSessionState {
    /// Reader loop - receives frames from the transport
    pub(super) async fn reader_loop<R>(
        session_weak: std::sync::Weak<Self>,
        mut reader: R,
        close_notify: CancellationToken,
    ) -> io::Result<()>
    where
        R: tokio::io::AsyncRead + Send + Unpin,
    {
        log::debug!("AnyTLS client reader loop started");
        let mut buffer = BytesMut::with_capacity(8192);
        let mut header_received = false;

        // Drop the strong session reference before waiting for transport data.
        while Self::dispatch(&session_weak, &mut buffer, &mut header_received).await? {
            let Some(n) = Self::read(&mut reader, &mut buffer, &close_notify).await? else {
                break;
            };
            if n == 0 {
                Self::eof(&session_weak);
                return Ok(());
            }
            log::debug!("AnyTLS client reader: read {} bytes", n);
        }
        Ok(())
    }
    async fn read(
        reader: &mut (impl tokio::io::AsyncRead + Unpin),
        buffer: &mut BytesMut,
        close_notify: &CancellationToken,
    ) -> io::Result<Option<usize>> {
        tokio::select! {
        result=reader.read_buf(buffer)=>result.map(Some),
        _=close_notify.cancelled()=>{log::debug!("AnyTLS client reader loop: close_notify triggered"); Ok(None)}
        }
    }

    fn eof(session_weak: &std::sync::Weak<Self>) {
        log::debug!("AnyTLS client reader loop: connection closed (EOF)");
        // Once reader gets EOF from upstream, TLS connection is dead.
        // Re-upgrade to signal writer loop
        if let Some(session) = session_weak.upgrade() {
            session.is_closed.store(true, Ordering::Relaxed);
            session.close_notify.cancel();
        }
    }
    async fn dispatch(
        session_weak: &std::sync::Weak<Self>,
        buffer: &mut BytesMut,
        header_received: &mut bool,
    ) -> io::Result<bool> {
        let Some(session) = session_weak.upgrade() else {
            log::debug!("AnyTLS client reader loop: session dropped, exiting");
            return Ok(false);
        };
        if session.is_closed.load(Ordering::Relaxed) {
            log::debug!("AnyTLS client reader loop: session closed, exiting");
            return Ok(false);
        }
        session
            .dispatch_buffered_frames(buffer, header_received)
            .await?;
        Ok(true)
    }
    async fn dispatch_buffered_frames(
        &self,
        buffer: &mut BytesMut,
        header_received: &mut bool,
    ) -> io::Result<()> {
        while buffer.len() >= FRAME_HEADER_SIZE {
            if !*header_received {
                // A header proves liveness, even if its payload arrives slowly.
                // A later lease can re-arm the watchdog while the payload arrives.
                *self.open_deadline.lock() = None;
                *header_received = true;
            }
            let Some(frame) = FrameCodec::decode(buffer)? else {
                break;
            };
            *header_received = false;
            self.dispatch_frame(frame).await?;
        }
        Ok(())
    }
    async fn dispatch_frame(&self, frame: Frame) -> io::Result<()> {
        log::debug!(
            "AnyTLS client received frame: {:?} stream={} len={}",
            frame.cmd,
            frame.stream_id,
            frame.data.len()
        );
        if let Err(error) = self.handle_frame(frame).await {
            log::warn!("AnyTLS client error handling frame: {error}");
            return Err(error);
        }
        Ok(())
    }

    /// Handle a received frame
    pub(super) async fn handle_frame(&self, frame: Frame) -> io::Result<()> {
        match frame.cmd {
            Command::Psh => self.deliver_data(frame).await,

            Command::Fin => self.finish_stream(frame.stream_id),
            Command::SynAck => self.handle_syn_ack(frame),
            Command::ServerSettings => self.set_version(&frame.data),
            Command::UpdatePaddingScheme => self.update_padding(&frame.data),
            Command::Alert => return Err(self.alert(&frame)),
            Command::HeartRequest => self.heartbeat(frame.stream_id).await,
            Command::HeartResponse => log::trace!("AnyTLS heartbeat response received"),
            Command::Waste => {}
            _ => log::debug!("Unexpected command: {:?}", frame.cmd),
        }
        Ok(())
    }
    fn finish_stream(&self, stream_id: u32) {
        // Stream closed by server
        let entry = {
            let mut streams = self.streams.lock();
            streams.remove(&stream_id)
        };

        // Dropping the sender preserves queued data without blocking
        // the session reader on an EOF sentinel in a full channel.
        if let Some(entry) = entry {
            entry.lifecycle.finish(None);
        }
    }

    fn set_version(&self, data: &[u8]) {
        // Server settings response (v2)
        let settings = StringMap::from_bytes(data);
        if let Some(v) = settings.get("v").and_then(|s| s.parse::<u8>().ok()) {
            self.peer_version.store(v, Ordering::Relaxed);
            log::debug!("AnyTLS server version: {}", v);
        }
    }

    fn update_padding(&self, data: &[u8]) {
        match PaddingFactory::new(data) {
            Ok(padding) => *self.padding.write() = Arc::new(padding),
            Err(error) => log::debug!("Ignoring invalid AnyTLS padding update: {error}"),
        }
    }
    fn alert(&self, frame: &Frame) -> io::Error {
        self.is_closed.store(true, Ordering::Relaxed);
        io::Error::new(
            io::ErrorKind::ConnectionAborted,
            format!(
                "AnyTLS server sent ALERT (stream {}, {} bytes)",
                frame.stream_id,
                frame.data.len()
            ),
        )
    }

    async fn heartbeat(&self, stream_id: u32) {
        // Respond to heartbeat
        let _ = self
            .send_control_frame(Command::HeartResponse, stream_id, Bytes::new())
            .await;
    }
    async fn deliver_data(&self, frame: Frame) {
        if frame.data.is_empty() {
            return;
        }
        let tx = self
            .streams
            .lock()
            .get(&frame.stream_id)
            .map(|entry| entry.sender.clone());
        if let Some(tx) = tx {
            if tx.send(frame.data).await.is_err() {
                log::trace!("Stream {} channel closed", frame.stream_id);
            }
        } else {
            log::trace!("Data for unknown stream {}", frame.stream_id);
        }
    }

    fn handle_syn_ack(&self, frame: Frame) {
        if frame.data.is_empty() {
            return;
        }
        let entry = self.streams.lock().remove(&frame.stream_id);
        let Some(entry) = entry else {
            return;
        };
        if self
            .outgoing_tx
            .try_send(OutgoingMessage::Fin {
                stream_id: frame.stream_id,
            })
            .is_err()
        {
            self.close();
        }
        entry
            .lifecycle
            .finish(Some(String::from_utf8_lossy(&frame.data).into_owned()));
    }
}
