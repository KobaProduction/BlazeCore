use super::*;
impl UdpRouter<'_> {
    fn begin_drain(&mut self) {
        if self.lifecycle.deadline.is_none() {
            self.lifecycle.deadline = Some(Box::pin(tokio::time::sleep(EOF_DRAIN_TIMEOUT)));
        }
    }

    pub(super) fn set_server_read_eof(&mut self) {
        self.server_directions.close_read();
        // Accepted datagrams may still be connecting; preserve them during the bounded drain.
        self.begin_drain();
    }

    /// Set server write EOF and clean up server write queue.
    /// Called when server write or flush returns an error.
    #[inline]
    pub(super) fn set_server_write_eof(&mut self) {
        if !self.server_directions.close_write() {
            return;
        }

        self.begin_drain();
        self.responses.flush = false;

        // Return buffers to pool and clear queue.
        // We don't update session.in_server_write_queue counters here because:
        // 1. We're in shutdown mode - no more server writes will happen
        // 2. Sessions will be cleaned up through expiry anyway
        // 3. Avoids borrow conflicts when called from contexts that hold session refs
        for pending in self.responses.queue.drain(..) {
            self.responses.pool.release(pending.buf);
        }
        self.responses.pool.deallocate();
    }

    /// Drain pending session shutdowns (best-effort, non-blocking)
    pub(super) fn drain_remote_shutdowns(&mut self, cx: &mut Context<'_>) {
        let count = self.lifecycle.shutdowns.len();
        for _ in 0..count {
            let mut pending = self.lifecycle.shutdowns.pop_front().unwrap();
            if pending
                .cancelled
                .as_mut()
                .is_some_and(|cancelled| cancelled.as_mut().poll(cx).is_ready())
            {
                continue;
            }
            if pending.deadline.as_mut().poll(cx).is_pending()
                && Pin::new(&mut pending.stream)
                    .poll_shutdown_message(cx)
                    .is_pending()
            {
                self.lifecycle.shutdowns.push_back(pending);
            }
            // If Ready (success or error), stream is dropped
        }
    }

    pub(super) fn drain_closed_server_sessions(&mut self) {
        while let Some(session_id) = self.server.take_closed_session() {
            let state = match &mut self.session_lookup {
                SessionLookup::BySessionId(map) => map.remove(&session_id),
                SessionLookup::ByDestination(_) => unreachable!(),
            };

            match state {
                Some(KeyState::Active(id)) => self.retire_session(id, SessionEnd::ClientClosed),
                Some(KeyState::Pending) => {
                    self.cancel_pending_session(session_id);
                }
                None => {}
            }
        }
    }

    fn cancel_pending_session(&mut self, session_id: MessageSessionId) {
        if let Some(index) = self.startup.pending.iter().position(|pending| {
            matches!(
                pending.lookup_key,
                LookupKey::SessionId(id) if id == session_id
            )
        }) {
            self.startup.pending.swap_remove(index);
        }
    }
    pub(super) fn retire_session(&mut self, id: SessionKey, end: SessionEnd) {
        let Some(session) = self.take_session(id) else {
            return;
        };
        match end.retirement() {
            Retirement::Shutdown => self.queue_shutdown(session.remote, session.permit),
            Retirement::Drop => drop(session),
        }
    }

    pub(super) fn queue_shutdown(
        &mut self,
        stream: Box<dyn AsyncMessageStream>,
        permit: Option<crate::resources::BudgetPermit>,
    ) {
        if ROUTER.evict_oldest_shutdown(self.lifecycle.shutdowns.len()) {
            self.lifecycle.shutdowns.pop_front();
        }
        self.lifecycle.shutdowns.push_back(PendingShutdown {
            cancelled: stream
                .flow()
                .map(|flow| Box::pin(flow.cancel.clone().cancelled_owned())),
            _permit: permit,
            stream,
            deadline: Box::pin(tokio::time::sleep(SHUTDOWN_TIMEOUT)),
        });
    }

    #[inline]
    pub(super) fn take_session(&mut self, id: SessionKey) -> Option<RoutingSession> {
        let mut session = self.sessions.swap_remove(&id)?;

        debug!("Session removed: {}", session.destination);

        self.outgoing.discard(id);
        // Cancel expiry timer
        if let Some(key) = session.expiry_key.take() {
            self.lifecycle.expiry.remove(&key);
        }
        self.session_lookup.remove(&session.lookup_key);
        Some(session)
    }

    /// Process expired sessions
    pub(super) fn process_expired(&mut self, cx: &mut Context<'_>) {
        while let Poll::Ready(Some(expired)) = self.lifecycle.expiry.poll_expired(cx) {
            let id = expired.into_inner();
            // Clear expiry_key since poll_expired already removed it from the queue
            if let Some(session) = self.sessions.get_mut(&id) {
                debug!("Session expired: {}", session.destination);
                session.expiry_key = None;
            }
            self.retire_session(id, SessionEnd::IdleExpired);
        }
    }

    pub(super) fn cancel_flows(&mut self, cx: &mut Context<'_>) {
        let cancelled: Vec<_> = self
            .sessions
            .iter_mut()
            .filter_map(|(id, session)| {
                session
                    .cancelled
                    .as_mut()
                    .and_then(|cancelled| cancelled.as_mut().poll(cx).is_ready().then_some(*id))
            })
            .collect();
        for id in cancelled {
            self.retire_session(id, SessionEnd::Cancelled);
        }
    }
    pub(super) fn reap(&mut self, cx: &mut Context<'_>) {
        if !self.lifecycle.removals.is_empty() {
            let sessions_to_remove = std::mem::take(&mut self.lifecycle.removals);
            for id in sessions_to_remove {
                self.retire_session(id, SessionEnd::TransportClosed);
            }
        }
        self.process_expired(cx);

        self.drain_remote_shutdowns(cx);
    }
    pub(super) fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let work = DrainWork {
            sessions: self.sessions.len(),
            pending_creates: self.startup.pending.len(),
            remote_writes: self.outgoing.writes.len(),
            server_writes: self.responses.queue.len(),
            remote_shutdowns: self.lifecycle.shutdowns.len(),
            server_flush: self.responses.flush,
        };
        let drain_expired = self
            .lifecycle
            .deadline
            .as_mut()
            .is_some_and(|deadline| deadline.as_mut().poll(cx).is_ready());
        if work.complete(self.server_directions, drain_expired) {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
}
impl Drop for UdpRouter<'_> {
    fn drop(&mut self) {
        let bytes = self.startup.bytes.snapshot();
        let slots = self.startup.slots.snapshot();
        debug!(
            "UDP startup: admitted={}, written={}, abandoned={}, queue_full={}, slot_full={}, byte_full={}, peak_bytes={}",
            self.startup.admitted,
            self.startup.written,
            self.startup.admitted - self.startup.written,
            self.startup.queue_drops,
            slots.rejected,
            bytes.rejected,
            bytes.peak,
        );
    }
}
