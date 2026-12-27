use super::*;
type RegisteredStream = (mpsc::Receiver<Bytes>, Arc<StreamLifecycle>);

impl ClientSessionState {
    /// Open a new stream to the given destination
    ///
    /// Takes `self: &Arc<Self>` to allow the stream to hold a reference
    /// to the session, keeping it alive for the stream's lifetime.
    ///
    /// For the FIRST stream opened on a session, Settings + SYN + destination
    /// are sent together as a single TLS record to avoid fingerprinting.
    /// Subsequent streams use normal frame-by-frame transmission.
    pub async fn try_open_stream(
        self: &Arc<Self>,
        destination: NetLocation,
        owner: Arc<AnyTlsClientSession>,
    ) -> io::Result<Option<AnyTlsStream>> {
        validate_destination(&destination)?;
        if self.is_closed.load(Ordering::Relaxed) {
            return Ok(None);
        }

        let stream_id = self.next_id()?;
        let Some((data_rx, lifecycle)) = self.register(stream_id) else {
            return Ok(None);
        };
        let mut registration = StreamRegistration {
            state: Arc::clone(self),
            armed: true,
        };

        if !self.queue_open(stream_id, &destination).await? {
            return Ok(None);
        }
        let stream = self.attach(stream_id, data_rx, owner, lifecycle);
        registration.armed = false;
        Ok(Some(stream))
    }
    fn attach(
        &self,
        stream_id: u32,
        data_rx: mpsc::Receiver<Bytes>,
        owner: Arc<AnyTlsClientSession>,
        lifecycle: Arc<StreamLifecycle>,
    ) -> AnyTlsStream {
        AnyTlsStream::with_keepalive(
            stream_id,
            data_rx,
            Arc::clone(&self.is_closed),
            owner,
            lifecycle,
        )
    }
    fn next_id(&self) -> io::Result<u32> {
        // Allocate stream ID (sequential starting from 1, matching Go implementation)
        // fetch_add returns old value, so +1 gives us 1, 2, 3, ...
        self.stream_id_counter
            .fetch_add(1, Ordering::Relaxed)
            .checked_add(1)
            .ok_or_else(|| {
                self.close();
                io::Error::other("AnyTLS stream IDs exhausted")
            })
    }
    fn register(&self, stream_id: u32) -> Option<RegisteredStream> {
        // Create stream channels
        let (data_tx, data_rx) = mpsc::channel(STREAM_CHANNEL_BUFFER);
        let lifecycle = Arc::new(StreamLifecycle::client(self.outgoing_tx.clone()));

        // Register stream
        {
            let mut streams = self.streams.lock();
            if self.is_closed.load(Ordering::Relaxed) {
                return None;
            }
            streams.insert(
                stream_id,
                StreamEntry {
                    sender: data_tx,
                    lifecycle: lifecycle.clone(),
                },
            );
        }
        Some((data_rx, lifecycle))
    }
    async fn queue_open(&self, stream_id: u32, destination: &NetLocation) -> io::Result<bool> {
        // Encode destination address
        let dest_data = write_location_to_vec(destination)?;

        if let Some(data) = self.buffer_cold_open(stream_id, &dest_data)? {
            log::debug!(
                "AnyTLS client: sending buffered frames ({} bytes) for first stream {}",
                data.len(),
                stream_id
            );
            self.send_buffered(data).await?;
            Ok(true)
        } else {
            self.queue_warm_open(stream_id, dest_data).await
        }
    }

    fn buffer_cold_open(&self, stream_id: u32, destination: &[u8]) -> io::Result<Option<Bytes>> {
        let mut initial = self.initial_buffer.lock().unwrap();
        let Some(buffer) = initial.as_mut() else {
            return Ok(None);
        };
        // The first stream sends Settings, SYN and destination in the same TLS record.
        Frame::control(Command::Syn, stream_id).encode_into(buffer)?;
        Frame::data(stream_id, Bytes::copy_from_slice(destination)).encode_into(buffer)?;
        Ok(initial.take().map(BytesMut::freeze))
    }

    async fn queue_warm_open(&self, stream_id: u32, destination: Vec<u8>) -> io::Result<bool> {
        let Ok(permit) = self.outgoing_tx.reserve().await else {
            return Ok(false);
        };
        // Reservation is not admission; closure may occur while waiting for capacity.
        if self.is_closed.load(Ordering::Relaxed) {
            return Ok(false);
        }
        permit.send(OutgoingMessage::Control {
            cmd: Command::Syn,
            stream_id,
            data: Bytes::new(),
        });
        self.send_control_frame(Command::Psh, stream_id, Bytes::from(destination))
            .await?;
        Ok(true)
    }
}
