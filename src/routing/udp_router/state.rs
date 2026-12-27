use super::*;

pub(super) struct Startup {
    pub(super) pending: Vec<PendingSessionCreate>,
    pub(super) bytes: Arc<Budget>,
    pub(super) slots: Arc<Budget>,
    pub(super) admitted: u64,
    pub(super) written: u64,
    pub(super) queue_drops: u64,
}

impl Startup {
    pub(super) fn new() -> Self {
        Self {
            pending: Vec::new(),
            bytes: Arc::new(Budget::new(Some(MAX_STARTUP_BYTES))),
            slots: Arc::new(Budget::new(Some(MAX_STARTUP_PACKETS))),
            admitted: 0,
            written: 0,
            queue_drops: 0,
        }
    }
}

pub(super) struct RemoteWrites {
    pub(super) writes: VecDeque<PendingWrite>,
    pub(super) flushes: VecDeque<SessionKey>,
    pub(super) pool: BufferPool,
}
impl RemoteWrites {
    pub(super) fn new() -> Self {
        Self {
            writes: VecDeque::with_capacity(REMOTE_WRITE_POOL_SIZE),
            flushes: VecDeque::with_capacity(REMOTE_WRITE_POOL_SIZE),
            pool: BufferPool::new(REMOTE_WRITE_POOL_SIZE),
        }
    }
    pub(super) fn discard(&mut self, id: SessionKey) {
        let count = self.writes.len();
        for _ in 0..count {
            let pending = self.writes.pop_front().unwrap();
            if pending.id == id {
                pending.buf.release(&mut self.pool);
            } else {
                self.writes.push_back(pending);
            }
        }
    }
}

pub(super) struct Responses {
    pub(super) queue: VecDeque<PendingResponse>,
    pub(super) pool: BufferPool,
    pub(super) flush: bool,
    pub(super) last_write: Instant,
}

impl Responses {
    pub(super) fn new(flush: bool) -> Self {
        Self {
            queue: VecDeque::with_capacity(SERVER_WRITE_POOL_SIZE),
            pool: BufferPool::new(SERVER_WRITE_POOL_SIZE),
            flush,
            last_write: Instant::now(),
        }
    }
}

pub(super) struct Lifecycle {
    pub(super) removals: HashSet<SessionKey>,
    pub(super) shutdowns: VecDeque<PendingShutdown>,
    pub(super) deadline: Option<Pin<Box<tokio::time::Sleep>>>,
    pub(super) expiry: DelayQueue<SessionKey>,
    pub(super) iteration: usize,
    pub(super) ping_timer: tokio::time::Interval,
}
impl Lifecycle {
    pub(super) fn new() -> Self {
        Self {
            removals: HashSet::new(),
            shutdowns: VecDeque::new(),
            deadline: None,
            expiry: DelayQueue::new(),
            iteration: 0,
            ping_timer: tokio::time::interval(PING_CHECK_INTERVAL),
        }
    }
}

impl SessionLookup {
    pub(super) fn new(server: &ServerStream) -> Self {
        match server {
            ServerStream::Targeted(_) => SessionLookup::ByDestination(FxHashMap::default()),
            ServerStream::Session(_) => SessionLookup::BySessionId(FxHashMap::default()),
        }
    }
    pub(super) fn get(&self, packet: &InboundPacket) -> Option<KeyState> {
        match self {
            SessionLookup::ByDestination(map) => map.get(&packet.destination),
            SessionLookup::BySessionId(map) => map.get(&packet.session_id),
        }
        .copied()
    }
    pub(super) fn remove(&mut self, lookup_key: &LookupKey) {
        match (self, lookup_key) {
            (SessionLookup::ByDestination(map), LookupKey::Destination(dest)) => {
                map.remove(dest);
            }
            (SessionLookup::BySessionId(map), LookupKey::SessionId(sid)) => {
                map.remove(sid);
            }
            _ => unreachable!(),
        }
    }
    pub(super) fn activate(&mut self, lookup_key: &LookupKey, id: SessionKey) {
        let pending_key_state = match (self, lookup_key) {
            (SessionLookup::ByDestination(map), LookupKey::Destination(dest)) => {
                map.insert(dest.clone(), KeyState::Active(id))
            }
            (SessionLookup::BySessionId(map), LookupKey::SessionId(sid)) => {
                map.insert(*sid, KeyState::Active(id))
            }
            _ => unreachable!(),
        };
        debug_assert!(matches!(pending_key_state.unwrap(), KeyState::Pending));
    }
    pub(super) fn reserve(&mut self, packet: &InboundPacket) -> LookupKey {
        let destination = &packet.destination;
        match self {
            SessionLookup::ByDestination(map) => {
                map.insert(destination.clone(), KeyState::Pending);
                LookupKey::Destination(destination.clone())
            }
            SessionLookup::BySessionId(map) => {
                map.insert(packet.session_id, KeyState::Pending);
                LookupKey::SessionId(packet.session_id)
            }
        }
    }
}
pub(super) struct Policy {
    #[cfg(all(
        any(unix, windows),
        any(feature = "flow-stack", not(target_os = "linux"))
    ))]
    pub(super) live: Option<crate::routing::live::Route>,
    pub(super) selector: Arc<ClientProxySelector>,
    pub(super) resolver: Arc<dyn Resolver>,
}
impl Policy {
    pub(super) fn new(selector: Arc<ClientProxySelector>, resolver: Arc<dyn Resolver>) -> Self {
        Self {
            #[cfg(all(
                any(unix, windows),
                any(feature = "flow-stack", not(target_os = "linux"))
            ))]
            live: selector.live_route.clone(),
            selector,
            resolver,
        }
    }
}
