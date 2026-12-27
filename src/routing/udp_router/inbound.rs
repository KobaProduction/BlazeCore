use super::*;

/// A burst reuses the same pool allocation until a write becomes pending.
struct Burst {
    buf: Box<[u8]>,
    read: bool,
    written: bool,
}

enum Delivery {
    Continue,
    Blocked(usize),
    Failed(io::Error),
}

impl Responses {
    fn begin_burst(&mut self) -> Option<Burst> {
        if !self.queue.is_empty() {
            return None;
        }
        let buf = self.pool.acquire()?;
        Some(Burst {
            buf,
            read: false,
            written: false,
        })
    }
}
impl UdpRouter<'_> {
    fn poll_read_remotes(&mut self, cx: &mut Context<'_>) -> (bool, bool) {
        let Some(mut burst) = self.responses.begin_burst() else {
            return (false, false);
        };
        let count = self.sessions.len();
        for i in 0..count {
            let index = (self.session_poll_position + i) % count;
            match self.read_burst(cx, index, &mut burst) {
                Delivery::Continue => {}
                Delivery::Blocked(len) => return self.hold_response(index, burst, len),
                Delivery::Failed(error) => return self.fail_burst(burst, error),
            }
        }
        self.advance();
        self.responses.pool.release(burst.buf);
        (burst.read, burst.written)
    }

    fn read_burst(&mut self, cx: &mut Context<'_>, index: usize, burst: &mut Burst) -> Delivery {
        let Some((&id, session)) = self.sessions.get_index_mut(index) else {
            return Delivery::Continue;
        };
        if session.remote_directions.read_closed() {
            return Delivery::Continue;
        }
        for _ in session.in_server_write_queue..MAX_PENDING_SERVER_WRITES_PER_SESSION {
            let Some(len) = session.next_reply(cx, &mut burst.buf, id, &mut self.lifecycle) else {
                break;
            };
            burst.read = true;
            match session.write_reply(self.server, cx, &burst.buf[..len]) {
                Poll::Ready(Ok(())) => burst.written = true,
                Poll::Ready(Err(e)) => return Delivery::Failed(e),
                Poll::Pending => return Delivery::Blocked(len),
            }
        }
        Delivery::Continue
    }

    fn advance(&mut self) {
        let count = self.sessions.len();
        if count > 0 {
            self.session_poll_position = (self.session_poll_position + 1) % count;
        }
    }

    fn hold_response(&mut self, index: usize, burst: Burst, len: usize) -> (bool, bool) {
        let (&id, session) = self.sessions.get_index_mut(index).unwrap();
        let response = session.pending_response(id, burst.buf, len);
        self.responses.queue.push_back(response);
        if let Some(next) = self.responses.pool.acquire() {
            self.advance();
            self.responses.pool.release(next);
        }
        (burst.read, burst.written)
    }

    fn fail_burst(&mut self, burst: Burst, error: io::Error) -> (bool, bool) {
        warn!("server write error: {error}");
        self.responses.pool.release(burst.buf);
        self.set_server_write_eof();
        (burst.read, burst.written)
    }

    fn next_response(&mut self) -> Option<PendingResponse> {
        while let Some(pending) = self.responses.queue.pop_front() {
            if !pending.cancelled() {
                return Some(pending);
            }
            // Only explicit cancellation abandons an unaccepted response after retirement.
            self.release_server_response(pending);
        }
        None
    }
    fn drain_server_writes(&mut self, cx: &mut Context<'_>) -> bool {
        let mut progress = false;
        while let Some(pending) = self.next_response() {
            match pending.write(self.server, cx) {
                Poll::Ready(Ok(())) => {
                    self.release_server_response(pending);
                    progress = true;
                }
                Poll::Pending => {
                    self.responses.queue.push_front(pending);
                    break;
                }
                Poll::Ready(Err(error)) => {
                    self.server_error(pending, error);
                    break;
                }
            }
        }
        progress
    }

    fn server_error(&mut self, pending: PendingResponse, error: io::Error) {
        warn!("server write error: {error}");
        if let Some(session) = self.sessions.get_mut(&pending.id) {
            session.in_server_write_queue -= 1;
        }
        self.responses.pool.release(pending.buf);
        self.set_server_write_eof(); // clears remaining queue
    }
    fn release_server_response(&mut self, pending: PendingResponse) {
        if let Some(session) = self.sessions.get_mut(&pending.id) {
            session.in_server_write_queue -= 1;
            if session.should_remove() {
                self.lifecycle.removals.insert(pending.id);
            }
        }
        self.responses.pool.release(pending.buf);
    }

    fn write_server_ping(&mut self, cx: &mut Context<'_>) -> bool {
        if !self.server.supports_ping()
            || !self.responses.queue.is_empty()
            || self.responses.last_write.elapsed() < PING_IDLE_THRESHOLD
        {
            return false;
        }
        match self.server.poll_write_ping(cx) {
            Poll::Ready(Ok(_)) => true,
            Poll::Ready(Err(e)) => {
                debug!("server ping error: {e}");
                self.set_server_write_eof();
                false
            }
            Poll::Pending => false,
        }
    }

    pub(super) fn poll_inbound(&mut self, cx: &mut Context<'_>, ping: bool) {
        while !self.server_directions.write_closed() && self.inbound_step(cx, ping) && proceed(cx) {
        }
    }
    fn inbound_step(&mut self, cx: &mut Context<'_>, ping: bool) -> bool {
        let mut wrote = self.drain_server_writes(cx);
        let (read, written) = self.poll_read_remotes(cx);
        wrote |= written;
        if !wrote && ping {
            wrote = self.write_server_ping(cx);
        }
        if wrote {
            self.responses.flush = true;
            self.responses.last_write = Instant::now();
        }
        let flushed = self.flush_server(cx);
        read || wrote || flushed
    }

    fn flush_server(&mut self, cx: &mut Context<'_>) -> bool {
        if !self.responses.flush || !self.responses.queue.is_empty() {
            return false;
        }
        match self.server.poll_flush_message(cx) {
            Poll::Ready(Ok(())) => {
                self.responses.flush = false;
                true
            }
            Poll::Ready(Err(e)) => {
                warn!("server flush error: {e}");
                self.set_server_write_eof();
                false
            }
            Poll::Pending => false,
        }
    }
}

impl PendingResponse {
    fn cancelled(&self) -> bool {
        self.cancellation
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
    }
    fn write(&self, server: &mut ServerStream, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        server.poll_write_message(cx, &self.buf[..self.len], &self.source, self.session_id)
    }
}

impl RoutingSession {
    fn write_reply(
        &self,
        server: &mut ServerStream,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<()>> {
        server.poll_write_message(cx, bytes, &self.reply_identity, self.session_id)
    }
    fn pending_response(&mut self, id: SessionKey, buf: Box<[u8]>, len: usize) -> PendingResponse {
        self.in_server_write_queue += 1;
        PendingResponse {
            id,
            buf,
            len,
            source: self.reply_identity.clone(),
            session_id: self.session_id,
            cancellation: self.remote.flow().map(|flow| flow.cancel.clone()),
        }
    }
    fn read_response(&mut self, cx: &mut Context<'_>, bytes: &mut [u8]) -> Poll<Option<usize>> {
        let mut buf = ReadBuf::new(bytes);
        if let Err(error) =
            std::task::ready!(Pin::new(&mut self.remote).poll_read_message(cx, &mut buf))
        {
            debug!("remote read error: {error}");
            return Poll::Ready(None);
        }
        let len = buf.filled().len();
        let kind = DatagramRead::classify(len, || self.remote.read_message_eof_on_empty());
        Poll::Ready((kind != DatagramRead::EndOfStream).then_some(len))
    }
}

impl RoutingSession {
    fn next_reply(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
        id: SessionKey,
        lifecycle: &mut Lifecycle,
    ) -> Option<usize> {
        match self.read_response(cx, buf) {
            Poll::Pending => None,
            Poll::Ready(None) => {
                self.mark_read_eof(id, &mut lifecycle.removals);
                None
            }
            Poll::Ready(Some(len)) => {
                self.reset_expiry(&mut lifecycle.expiry, id, lifecycle.iteration);
                Some(len)
            }
        }
    }
}
