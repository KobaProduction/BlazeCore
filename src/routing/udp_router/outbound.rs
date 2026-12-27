use super::*;

enum Delivery {
    Skipped,
    Written,
    Queued(SessionKey),
}

impl UdpRouter<'_> {
    pub(super) fn poll_read_server(&mut self, cx: &mut Context<'_>) -> (bool, bool) {
        let Some(mut buf) = self.outgoing.pool.acquire() else {
            return (false, false);
        };
        let mut progress = (false, false);
        while let Some((packet, len)) = self.read_packet(cx, &mut buf, &mut progress.0) {
            match self.dispatch(cx, packet, &buf[..len]) {
                Delivery::Skipped => {}
                Delivery::Written => progress.1 = true,
                Delivery::Queued(id) => {
                    let Some(next) = self.enqueue(id, buf, len) else {
                        return progress;
                    };
                    buf = next;
                }
            }
        }
        self.outgoing.pool.release(buf);
        progress
    }

    fn read_packet(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &mut [u8],
        read: &mut bool,
    ) -> Option<(InboundPacket, usize)> {
        let mut read_buf = ReadBuf::new(bytes);
        let packet = self.poll_server_packet(cx, &mut read_buf)?;
        *read = true;
        let len = read_buf.filled().len();
        if DatagramRead::classify(len, || self.server.eof_on_empty()) == DatagramRead::EndOfStream {
            self.set_server_read_eof();
            return None;
        }
        Some((packet, len))
    }
    fn enqueue(&mut self, id: SessionKey, buf: Box<[u8]>, len: usize) -> Option<Box<[u8]>> {
        self.outgoing.writes.push_back(PendingWrite {
            id,
            buf: PendingWriteBuffer::Pooled(buf),
            len,
        });
        self.outgoing.pool.acquire()
    }

    fn dispatch(&mut self, cx: &mut Context<'_>, packet: InboundPacket, data: &[u8]) -> Delivery {
        match self.session_lookup.get(&packet) {
            Some(KeyState::Active(id)) => return self.write_now(cx, id, data),
            Some(KeyState::Pending) => self.retain_pending_packet(&packet, data),
            None if self.has_new_session_capacity() => {
                self.start_session_creation(cx, packet, data)
            }
            None => debug!(
                "Too many pending creates, dropping new session creation for {}",
                packet.destination
            ),
        }
        Delivery::Skipped
    }

    fn write_now(&mut self, cx: &mut Context<'_>, id: SessionKey, data: &[u8]) -> Delivery {
        let multiple = self.sessions.len() > 1;
        let Some(session) = self.sessions.get_mut(&id) else {
            return Delivery::Skipped;
        };
        match session.try_write(cx, data, multiple) {
            None => Delivery::Skipped,
            Some(Poll::Ready(Ok(()))) => {
                self.written(id);
                Delivery::Written
            }
            Some(Poll::Pending) => {
                session.in_remote_write_queue += 1;
                Delivery::Queued(id)
            }
            Some(Poll::Ready(Err(error))) => {
                self.remote_write_failed(id, &error);
                Delivery::Skipped
            }
        }
    }

    fn written(&mut self, id: SessionKey) {
        let session = self.sessions.get_mut(&id).unwrap();
        session.last_write = Instant::now();
        session.reset_expiry(&mut self.lifecycle.expiry, id, self.lifecycle.iteration);
        session.schedule_flush(id, &mut self.outgoing.flushes);
    }

    #[inline]
    fn poll_server_packet(
        &mut self,
        cx: &mut Context<'_>,
        read_buf: &mut ReadBuf<'_>,
    ) -> Option<InboundPacket> {
        let result = self.server.poll_read_message(cx, read_buf);
        self.drain_closed_server_sessions();
        match result {
            Poll::Ready(Ok(packet)) => {
                debug!(
                    "[UdpRouter] poll_read_server got packet: {} bytes to {}",
                    read_buf.filled().len(),
                    packet.destination,
                );
                Some(packet)
            }
            Poll::Ready(Err(error)) => {
                warn!("server read error: {error}");
                self.set_server_read_eof();
                None
            }
            Poll::Pending => None,
        }
    }

    pub(super) fn drain_remote_writes(&mut self, cx: &mut Context<'_>) -> bool {
        let queue_len = self.outgoing.writes.len();
        let mut blocked = HashSet::new();
        for _ in 0..queue_len {
            let Some(pending) = self.outgoing.writes.pop_front() else {
                break;
            };
            let id = pending.id;
            if blocked.contains(&id) || !self.try_pending(cx, &pending) {
                blocked.insert(id);
                self.outgoing.writes.push_back(pending);
            } else {
                pending.buf.release(&mut self.outgoing.pool);
            }
        }
        self.outgoing.writes.len() < queue_len
    }

    fn try_pending(&mut self, cx: &mut Context<'_>, pending: &PendingWrite) -> bool {
        let id = pending.id;
        let Some(session) = self.sessions.get_mut(&id) else {
            return true;
        };
        if session.remote_directions.write_closed() {
            session.in_remote_write_queue -= 1;
            if session.should_remove() {
                self.lifecycle.removals.insert(id);
            }
            return true;
        }
        let bytes = &pending.buf.as_slice()[..pending.len];
        let Poll::Ready(result) = Pin::new(&mut session.remote).poll_write_message(cx, bytes)
        else {
            return false;
        };
        session.in_remote_write_queue -= 1;
        self.finish_write(pending, result);
        true
    }
    fn finish_write(&mut self, pending: &PendingWrite, result: io::Result<()>) {
        if let Err(error) = result {
            self.remote_write_failed(pending.id, &error);
            return;
        }
        self.written(pending.id);
        if matches!(pending.buf, PendingWriteBuffer::Startup(_)) {
            self.startup.written += 1;
        }
    }
    fn remote_write_failed(&mut self, id: SessionKey, error: &io::Error) {
        warn!("remote write error: {error}");
        if is_terminal_datagram_write(error) {
            drop(self.take_session(id));
        } else if let Some(session) = self.sessions.get_mut(&id) {
            session.close_write(id, &mut self.lifecycle.removals);
        }
    }

    fn drain_remote_flushes(&mut self, cx: &mut Context<'_>) -> bool {
        let count = self.outgoing.flushes.len();
        for _ in 0..count {
            let id = self.outgoing.flushes.pop_front().unwrap();
            self.flush_remote(id, cx);
        }
        self.outgoing.flushes.len() < count
    }
    fn flush_remote(&mut self, id: SessionKey, cx: &mut Context<'_>) {
        let Some(session) = self.sessions.get_mut(&id) else {
            return;
        };
        if !session.in_remote_flush_queue {
            return;
        }
        match session.poll_flush(cx) {
            Poll::Pending => self.outgoing.flushes.push_back(id),
            Poll::Ready(Ok(())) => session.in_remote_flush_queue = false,
            Poll::Ready(Err(error)) if is_terminal_datagram_write(&error) => {
                self.remote_write_failed(id, &error)
            }
            Poll::Ready(Err(_)) => {
                session.in_remote_flush_queue = false;
                session.close_write(id, &mut self.lifecycle.removals);
            }
        }
    }

    fn write_remote_pings(&mut self, cx: &mut Context<'_>) -> bool {
        let now = Instant::now();
        let mut progress = false;
        for (&id, session) in &mut self.sessions {
            if !session.ping_due(now) {
                continue;
            }
            match Pin::new(&mut session.remote).poll_write_ping(cx) {
                Poll::Ready(Ok(_)) => {
                    progress = true;
                    session.last_write = now;
                    session.schedule_flush(id, &mut self.outgoing.flushes);
                }
                Poll::Ready(Err(error)) => {
                    debug!("remote ping error: {error}");
                    session.close_write(id, &mut self.lifecycle.removals);
                }
                Poll::Pending => {}
            }
        }
        progress
    }

    /// Poll outbound path: server -> remotes
    /// Runs until no progress (all operations pending or exhausted).
    #[inline]
    pub(super) fn poll_outbound(&mut self, cx: &mut Context<'_>, ping_triggered: bool) {
        #[cfg(all(
            any(unix, windows),
            any(feature = "flow-stack", not(target_os = "linux"))
        ))]
        self.refresh_policy();
        if !self.startup.pending.is_empty() {
            self.poll_pending_creates(cx);
        }
        while self.outbound_step(cx, ping_triggered) && proceed(cx) {}
    }
    fn outbound_step(&mut self, cx: &mut Context<'_>, ping: bool) -> bool {
        let mut progress = self.drain_remote_writes(cx);
        if ping {
            progress |= self.write_remote_pings(cx);
        }
        progress |= self.drain_remote_flushes(cx);
        if !self.server_directions.read_closed() {
            let (read, wrote) = self.poll_read_server(cx);
            progress |= read || wrote;
        }
        progress
    }
}

impl RoutingSession {
    fn try_write(
        &mut self,
        cx: &mut Context<'_>,
        data: &[u8],
        multiple: bool,
    ) -> Option<Poll<io::Result<()>>> {
        // Queued framed writes keep their original packet until completion.
        let action =
            ROUTER.outgoing_write(self.remote_directions, self.in_remote_write_queue, multiple);
        match action {
            OutgoingWrite::Skip => None,
            OutgoingWrite::Queue => Some(Poll::Pending),
            OutgoingWrite::Poll => Some(Pin::new(&mut self.remote).poll_write_message(cx, data)),
        }
    }
    fn ping_due(&self, now: Instant) -> bool {
        self.remote.supports_ping()
            && self.in_remote_write_queue == 0
            && now.duration_since(self.last_write) >= PING_IDLE_THRESHOLD
    }
    fn close_write(&mut self, id: SessionKey, removals: &mut HashSet<SessionKey>) {
        self.remote_directions.close_write();
        if self.should_remove() {
            removals.insert(id);
        }
    }
    fn schedule_flush(&mut self, id: SessionKey, queue: &mut VecDeque<SessionKey>) {
        if !self.in_remote_flush_queue {
            self.in_remote_flush_queue = true;
            queue.push_back(id);
        }
    }
}

impl RoutingSession {
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.in_remote_write_queue != 0 {
            return Poll::Pending;
        }
        Pin::new(&mut self.remote).poll_flush_message(cx)
    }
}
