use super::*;
pub(super) struct DownloadGuard {
    pub(super) state: Weak<State>,
    pub(super) session: Option<Weak<Session>>,
    pub(super) id: String,
    pub(super) cancel: CancellationToken,
    pub(super) eof: CancellationToken,
}
impl Drop for DownloadGuard {
    fn drop(&mut self) {
        if self.eof.is_cancelled() && self.keep_upload() {
            return;
        }
        self.cancel.cancel();
        if let Some(state) = self.state.upgrade()
            && let Some(session) = self.session.as_ref().and_then(Weak::upgrade)
        {
            state.close_session(&self.id, &session);
        }
    }
}
impl DownloadGuard {
    fn keep_upload(&self) -> bool {
        let Some(session) = &self.session else {
            return true;
        };
        let Some(session) = session.upgrade() else {
            return false;
        };
        let mut state = session.state.lock();
        if state.upload == Upload::Stream {
            return true;
        }
        if !session.cancel.is_cancelled()
            && state.upload == Upload::Unclaimed
            && state.receiving.is_empty()
            && self.allows_stream_upload()
        {
            state.upload_deadline = Some(tokio::time::Instant::now() + Duration::from_secs(30));
            return true;
        }
        false
    }
    fn allows_stream_upload(&self) -> bool {
        self.state.upgrade().is_some_and(|service| {
            matches!(
                service.config.mode,
                crate::config::xhttp::XhttpMode::Auto | crate::config::xhttp::XhttpMode::StreamUp
            )
        })
    }
}
impl Session {
    fn close(&self) {
        self.cancel.cancel();
        self.admission.lock().take();
        {
            let mut state = self.state.lock();
            state.pending.clear();
            state.permit.take();
            state.pending_permit.take();
            state.writer.take();
            state.reader.take();
        }
    }
    fn expired(&self) -> bool {
        let state = self.state.lock();
        (!state.downloaded && self.created.elapsed() >= Duration::from_secs(30))
            || state
                .upload_deadline
                .is_some_and(|deadline| tokio::time::Instant::now() >= deadline)
    }
}
impl State {
    #[cfg(test)]
    pub(super) fn close(&self, id: &str) {
        let mut sessions = self.sessions.lock();
        self.close_entry(&mut sessions, id);
    }

    pub(super) fn close_session(&self, id: &str, session: &Arc<Session>) {
        let mut sessions = self.sessions.lock();
        if matches!(sessions.get(id), Some(Entry::Live(current)) if Arc::ptr_eq(current, session)) {
            self.close_entry(&mut sessions, id);
        }
    }

    fn close_entry(&self, sessions: &mut HashMap<String, Entry>, id: &str) {
        if !matches!(sessions.get(id), Some(Entry::Live(_))) {
            return;
        }
        if let Some(Entry::Live(session)) = sessions.remove(id) {
            session.close();
            self.evict_tombstone(sessions);
            sessions.insert(
                id.into(),
                Entry::Closed {
                    when: tokio::time::Instant::now(),
                },
            );
        }
    }
    fn evict_tombstone(&self, sessions: &mut HashMap<String, Entry>) {
        if self.config.limits.max_sessions.is_some_and(|limit| {
            sessions
                .values()
                .filter(|entry| matches!(entry, Entry::Closed { .. }))
                .count()
                >= limit
        }) {
            let oldest = sessions
                .iter()
                .filter_map(|(id, entry)| match entry {
                    Entry::Closed { when } => Some((id, when)),
                    Entry::Live(_) => None,
                })
                .min_by_key(|(_, when)| *when)
                .map(|(id, _)| id.clone());
            if let Some(oldest) = oldest {
                sessions.remove(&oldest);
            }
        }
    }
    pub(super) fn reap(&self) {
        let mut sessions = self.sessions.lock();
        sessions.retain(|_, entry| match entry {
            Entry::Closed { when } => when.elapsed() < Duration::from_secs(30),
            Entry::Live(_) => true,
        });
        let expired: Vec<_> = sessions
            .iter()
            .filter_map(|(id, entry)| match entry {
                Entry::Live(session) if session.expired() => Some(id.clone()),
                _ => None,
            })
            .collect();
        for id in expired {
            self.close_entry(&mut sessions, &id);
        }
    }

    pub(super) fn session(&self, id: &str) -> Result<Arc<Session>, StatusCode> {
        let mut sessions = self.sessions.lock();
        if let Some(entry) = sessions.get(id) {
            return match entry {
                Entry::Live(s) if !s.cancel.is_cancelled() => Ok(s.clone()),
                Entry::Live(_) => Err(StatusCode::CONFLICT),
                Entry::Closed { .. } => Err(StatusCode::CONFLICT),
            };
        }
        let session = self.create_session()?;
        sessions.insert(id.into(), Entry::Live(session.clone()));
        Ok(session)
    }
    fn acquire_permits(&self) -> Result<(BudgetPermit, BudgetPermit, BudgetPermit), StatusCode> {
        let permit = self
            .resources
            .try_stream()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let admission = self
            .admission
            .acquire(1)
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let pending_permit = self
            .pending
            .acquire(1)
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        Ok((permit, admission, pending_permit))
    }
    fn create_session(&self) -> Result<Arc<Session>, StatusCode> {
        let (permit, admission, pending_permit) = self.acquire_permits()?;
        let memory = self.new_memory();
        let (writer, mut reader) = pipe(memory.clone());
        let activity = Arc::new(Activity::new());
        reader.activity = Some(activity.clone());
        let state = SessionState::new(writer, reader, permit, pending_permit);
        let request_limit = self.request_limit();
        Ok(Arc::new(Session {
            state: parking_lot::Mutex::new(state),
            memory,
            ready: Notify::new(),
            cancel: CancellationToken::new(),
            created: tokio::time::Instant::now(),
            admission: parking_lot::Mutex::new(Some(admission)),
            activity,
            progress: Notify::new(),
            packet_requests: Arc::new(Budget::new(request_limit)),
            head_request: Arc::new(Budget::new(Some(1))),
        }))
    }
    fn request_limit(&self) -> Option<usize> {
        self.config
            .limits
            .session_request_limit()
            .map(|limit| limit - 1)
    }
}
impl SessionState {
    fn new(
        writer: Writer,
        reader: Reader,
        permit: BudgetPermit,
        pending_permit: BudgetPermit,
    ) -> Self {
        Self {
            upload: Upload::Unclaimed,
            writer: Some(writer),
            reader: Some(reader),
            pending: BTreeMap::new(),
            receiving: BTreeMap::new(),
            reserved: BTreeMap::new(),
            next: 0,
            downloaded: false,
            upload_deadline: None,
            permit: Some(permit),
            pending_permit: Some(pending_permit),
        }
    }
}
