use super::*;
use crate::resources::BudgetPermit;
impl AnyTlsSession {
    pub(super) async fn recv_loop(self: &Arc<Self>) -> io::Result<()> {
        let mut buffer = BytesMut::with_capacity(8192);

        // Prepend any initial data that was buffered during auth
        if let Some(initial) = self.initial_data.lock().unwrap().take() {
            buffer.extend_from_slice(&initial);
        }

        while !self.is_closed() {
            self.dispatch(&mut buffer).await?;
            let n = self.io.reader.lock().await.read_buf(&mut buffer).await?;
            if n == 0 {
                break;
            }
            log::trace!("Read {} bytes from connection", n);
        }
        Ok(())
    }
    async fn dispatch(self: &Arc<Self>, buffer: &mut BytesMut) -> io::Result<()> {
        // Decode and process any frames already in buffer (from initial data)
        while let Some(frame) = FrameCodec::decode(buffer)? {
            if let Err(e) = self.handle_frame(frame).await {
                log::warn!("Error handling frame: {}", e);
                return Err(e);
            }
        }
        Ok(())
    }
    /// Handle a received frame
    pub(super) async fn handle_frame(self: &Arc<Self>, frame: Frame) -> io::Result<()> {
        match frame.cmd {
            Command::Psh => self.handle_push_frame(frame).await,

            Command::Syn => self.handle_syn_frame(frame).await,

            Command::SynAck => self.handle_synack_frame(frame).await,

            Command::Fin => self.handle_fin_frame(frame).await,
            Command::Settings => self.handle_settings_frame(frame).await,

            Command::ServerSettings => self.handle_server_settings_frame(frame).await,
            _ => self.handle_control(frame).await,
        }
    }
    async fn handle_control(&self, frame: Frame) -> io::Result<()> {
        match frame.cmd {
            Command::Waste => log::trace!("Received {} bytes of padding", frame.data.len()),
            Command::UpdatePaddingScheme if self.is_client => {
                log::info!("Received padding scheme update from server")
            }
            Command::Alert => return Err(Self::client_alert(&frame)),
            Command::HeartRequest => {
                self.write_control_frame(&Frame::control(Command::HeartResponse, frame.stream_id))
                    .await?
            }
            Command::HeartResponse => log::trace!("Received heartbeat response"),
            _ => {}
        }
        Ok(())
    }
    fn client_alert(frame: &Frame) -> io::Error {
        io::Error::other(format!(
            "AnyTLS client sent ALERT (stream {}, {} bytes)",
            frame.stream_id,
            frame.data.len()
        ))
    }
    async fn handle_push_frame(self: &Arc<Self>, frame: Frame) -> io::Result<()> {
        // Skip zero-length PSH frames (matches reference implementation)
        if frame.data.is_empty() {
            log::trace!("Ignoring zero-length PSH for stream {}", frame.stream_id);
            return Ok(());
        }

        // Data frame - forward to stream
        // Clone sender and release lock before async send to avoid deadlock
        let tx = self.streams.read().get(&frame.stream_id).cloned();
        if let Some(tx) = tx {
            // Async send provides backpressure - blocks if stream channel is full
            // This matches Go's channel behavior (head-of-line blocking)
            if tx.send(frame.data).await.is_err() {
                log::trace!("Stream {} channel closed", frame.stream_id);
            }
        } else {
            log::trace!("Data for unknown stream {}", frame.stream_id);
        }

        Ok(())
    }

    async fn handle_syn_frame(self: &Arc<Self>, frame: Frame) -> io::Result<()> {
        // Stream open request (server side)
        if self.is_client {
            log::warn!("Received SYN on client side");
            return Ok(());
        }

        self.require_settings().await?;
        let stream_id = frame.stream_id;
        if self.streams.read().contains_key(&stream_id) {
            return Ok(());
        }
        let Some(permit) = self.stream_permit() else {
            self.write_control_frame(&Frame::control(Command::Fin, stream_id))
                .await?;
            return Ok(());
        };
        self.start_stream(stream_id, permit);
        Ok(())
    }
    async fn require_settings(&self) -> io::Result<()> {
        // Check if we've received client settings
        if !self.received_client_settings.load(Ordering::Relaxed) {
            // Send alert - client must send settings first
            let alert_frame = Frame::with_data(
                Command::Alert,
                0,
                Bytes::from("client did not send its settings"),
            );
            self.write_control_frame(&alert_frame).await?;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "client did not send settings",
            ));
        }
        Ok(())
    }
    fn stream_permit(&self) -> Option<BudgetPermit> {
        if self
            .resources
            .limits()
            .max_streams_per_connection
            .is_none_or(|limit| self.stream_tasks.lock().len() < limit)
        {
            self.resources.try_stream()
        } else {
            None
        }
    }
    fn start_stream(self: &Arc<Self>, stream_id: u32, permit: BudgetPermit) {
        // Hold task registration until spawn is recorded, so fast completion cannot
        // remove a missing handle and leave a completed task in the map.
        let mut tasks = self.stream_tasks.lock();
        if self.is_closed() || tasks.contains_key(&stream_id) {
            return;
        }
        if let Some(stream) = self.register_incoming_stream(stream_id) {
            let future = Arc::clone(self).serve_stream(stream_id, stream, permit);
            let handle = tokio::spawn(crate::inbound_access::inherit_accounting(future));
            tasks.insert(stream_id, handle);
        }
    }
    async fn serve_stream(
        self: Arc<Self>,
        stream_id: u32,
        stream: AnyTlsStream,
        _permit: BudgetPermit,
    ) {
        if let Err(e) = self.handle_new_stream(stream).await {
            log::debug!("AnyTLS stream {} error: {}", stream_id, e);
        }
        let mut tasks = self.stream_tasks.lock();
        self.streams.write().remove(&stream_id);
        tasks.remove(&stream_id);
    }
    fn register_incoming_stream(&self, stream_id: u32) -> Option<AnyTlsStream> {
        let mut streams = self.streams.write();
        use std::collections::hash_map::Entry;
        let Entry::Vacant(entry) = streams.entry(stream_id) else {
            log::warn!("Duplicate SYN for stream {}", stream_id);
            return None;
        };
        // Create new stream with bounded channel for backpressure
        let (data_tx, data_rx) = mpsc::channel(STREAM_CHANNEL_BUFFER);
        let mut stream = AnyTlsStream::new(
            stream_id,
            data_rx,
            self.io.outgoing_tx.clone(),
            Arc::clone(&self.is_closed),
        );
        stream.peer = self.peer;
        entry.insert(data_tx);
        Some(stream)
    }
    async fn handle_synack_frame(self: &Arc<Self>, frame: Frame) -> io::Result<()> {
        // Server acknowledges stream (client side)
        if !self.is_client {
            log::warn!("Received SYNACK on server side");
            return Ok(());
        }

        // Handle SYNACK - for now just log
        if !frame.data.is_empty() {
            let error_msg = String::from_utf8_lossy(&frame.data);
            log::warn!(
                "Stream {} error from server: {}",
                frame.stream_id,
                error_msg
            );
        } else {
            log::debug!("Stream {} acknowledged", frame.stream_id);
        }

        Ok(())
    }

    async fn handle_fin_frame(self: &Arc<Self>, frame: Frame) -> io::Result<()> {
        // Stream close - remove from map first, then signal EOF
        // This matches reference implementation and prevents races where
        // new data arrives for a closing stream
        let stream_tx = {
            let mut streams = self.streams.write();
            streams.remove(&frame.stream_id)
        };

        // Signal EOF to stream (empty bytes)
        // Use async send for consistency, though FIN is typically not backpressured
        if let Some(tx) = stream_tx {
            let _ = tx.send(Bytes::new()).await;
        }

        Ok(())
    }

    async fn handle_settings_frame(self: &Arc<Self>, frame: Frame) -> io::Result<()> {
        // Client settings (server side)
        if self.is_client {
            return Ok(());
        }

        self.received_client_settings.store(true, Ordering::Relaxed);

        let settings = StringMap::from_bytes(&frame.data);

        self.update_padding(&settings).await?;
        self.negotiate_version(&settings).await
    }
    async fn update_padding(&self, settings: &StringMap) -> io::Result<()> {
        // Check padding-md5
        if settings
            .get("padding-md5")
            .is_none_or(|client_md5| client_md5 != self.padding.md5())
            && self.padding.raw_scheme().len() <= u16::MAX as usize
        {
            // Send updated padding scheme
            let update_frame = Frame::with_data(
                Command::UpdatePaddingScheme,
                0,
                Bytes::copy_from_slice(self.padding.raw_scheme()),
            );
            self.write_control_frame(&update_frame).await?;
        }
        Ok(())
    }
    async fn negotiate_version(&self, settings: &StringMap) -> io::Result<()> {
        // Check client version
        if let Some(v) = settings
            .get("v")
            .and_then(|s| s.parse::<u8>().ok())
            .filter(|&v| v >= 2)
        {
            self.peer_version.store(v, Ordering::Relaxed);

            // Send server settings
            let mut server_settings = StringMap::new();
            server_settings.insert("v", "2");
            let settings_frame = Frame::with_data(
                Command::ServerSettings,
                0,
                Bytes::from(server_settings.to_bytes()),
            );
            self.write_control_frame(&settings_frame).await?;
        }

        Ok(())
    }

    async fn handle_server_settings_frame(self: &Arc<Self>, frame: Frame) -> io::Result<()> {
        // Server settings (client side)
        if !self.is_client {
            return Ok(());
        }

        let settings = StringMap::from_bytes(&frame.data);
        if let Some(v) = settings.get("v").and_then(|s| s.parse::<u8>().ok()) {
            self.peer_version.store(v, Ordering::Relaxed);
        }

        Ok(())
    }
}
