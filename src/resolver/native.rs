use super::*;
impl NativeResolverState {
    fn cached(&mut self, address: &Address, max_age: Duration) -> Option<Arc<[SocketAddr]>> {
        if max_age.is_zero() {
            return None;
        }
        if let Some(cached) = self.cache.get(address)
            && cached.completed_at.elapsed() < max_age
        {
            return Some(cached.addrs.clone());
        }
        self.cache.pop(address);
        None
    }
}

struct NativeLookupOwner {
    state: Arc<Mutex<NativeResolverState>>,
    address: Address,
    registered: bool,
}

enum NativeLookupRole {
    Cached(Arc<[SocketAddr]>),
    Owner(NativeLookupOwner),
    Subscriber(broadcast::Receiver<NativeLookupResult>),
}

impl NativeLookupOwner {
    fn publish(mut self, result: &NativeLookupResult, cache_enabled: bool) {
        let mut state = self.state.lock();
        if cache_enabled && let Ok(addrs) = result {
            state.cache.put(
                self.address.clone(),
                CachedResolveResult {
                    completed_at: tokio::time::Instant::now(),
                    addrs: addrs.clone(),
                },
            );
        }
        // Cache insertion and flight removal are atomic with subscription.
        if self.registered {
            let sender = state.inflight.remove(&self.address).unwrap();
            // A panicking waker must not let Drop remove a replacement flight.
            self.registered = false;
            drop(state);
            let _ = sender.send(result.clone());
        }
    }
}

impl Drop for NativeLookupOwner {
    fn drop(&mut self) {
        if self.registered {
            // Closing outside the lock wakes subscribers to elect a replacement owner.
            let sender = self.state.lock().inflight.remove(&self.address);
            drop(sender);
        }
    }
}

fn native_lookup_error(error: Arc<std::io::Error>) -> std::io::Error {
    match error.raw_os_error() {
        Some(errno) => std::io::Error::from_raw_os_error(errno),
        None => std::io::Error::new(error.kind(), error),
    }
}

impl std::fmt::Debug for CachingNativeResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachingNativeResolver")
            .field("result_timeout_secs", &self.result_timeout_secs)
            .finish()
    }
}

impl CachingNativeResolver {
    /// Conservative application result age, not an authoritative DNS record TTL.
    pub const DEFAULT_RESULT_TIMEOUT_SECS: u64 = 60;

    pub fn new() -> Self {
        Self::with_timeout(Self::DEFAULT_RESULT_TIMEOUT_SECS)
    }

    /// Sets the maximum successful result age, not a lookup deadline or DNS TTL.
    /// Zero disables completed-result caching but still coalesces concurrent misses.
    pub fn with_timeout(result_timeout_secs: u64) -> Self {
        Self::with_lookup(Arc::new(NativeResolver::new()), result_timeout_secs)
    }

    pub(crate) fn with_lookup(lookup: Arc<dyn Resolver>, result_timeout_secs: u64) -> Self {
        Self {
            state: Arc::new(Mutex::new(NativeResolverState {
                cache: bounded_lru(CACHING_NATIVE_RESOLVER_CACHE_CAPACITY),
                inflight: HashMap::new(),
            })),
            participants: Arc::new(Semaphore::new(CACHING_NATIVE_RESOLVER_MAX_PARTICIPANTS)),
            lookup,
            result_timeout_secs,
        }
    }
}

impl Default for CachingNativeResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl Resolver for CachingNativeResolver {
    fn resolve_location(&self, location: &NetLocation) -> ResolveFuture {
        let max_age = Duration::from_secs(self.result_timeout_secs);
        let caller_port = location.port();
        if let Some(addrs) = self.state.lock().cached(location.address(), max_age) {
            let addrs = native_addrs_with_port(&addrs, caller_port);
            return Box::pin(async move { Ok(addrs) });
        }

        let query = self.query(location, max_age);
        let participants = self.participants.clone();
        Box::pin(async move {
            let permit = participants.try_acquire().ok();
            query.resolve(permit.is_some()).await
        })
    }
}
impl CachingNativeResolver {
    fn query(&self, location: &NetLocation, max_age: Duration) -> Query {
        // Tokio's (host, u16) lookup delegates to std, which passes a null service
        // to getaddrinfo and sets ports afterward. Only the exact host is a key;
        // socket candidates retain order, duplicates, IPv6 scope IDs and flowinfo.
        let query_location = NetLocation::new(location.address().clone(), 0);
        Query {
            location: query_location,
            state: self.state.clone(),
            lookup: self.lookup.clone(),
            max_age,
            caller_port: location.port(),
        }
    }
}
struct Query {
    location: NetLocation,
    state: Arc<Mutex<NativeResolverState>>,
    lookup: Arc<dyn Resolver>,
    max_age: Duration,
    caller_port: u16,
}
impl Query {
    fn role(&self, registered: bool) -> NativeLookupRole {
        let mut state = self.state.lock();
        let address = self.location.address();
        // Recheck after future creation or cancellation of an owner.
        if let Some(addrs) = state.cached(address, self.max_age) {
            return NativeLookupRole::Cached(addrs);
        }
        if registered {
            if let Some(sender) = state.inflight.get(address) {
                return NativeLookupRole::Subscriber(sender.subscribe());
            }
            let (sender, _) = broadcast::channel(1);
            state.inflight.insert(address.clone(), sender);
        }
        NativeLookupRole::Owner(NativeLookupOwner {
            state: self.state.clone(),
            address: address.clone(),
            registered,
        })
    }
    async fn resolve(&self, registered: bool) -> std::io::Result<Vec<SocketAddr>> {
        loop {
            let result = match self.role(registered) {
                NativeLookupRole::Cached(addrs) => {
                    return Ok(native_addrs_with_port(&addrs, self.caller_port));
                }
                NativeLookupRole::Subscriber(mut subscriber) => match subscriber.recv().await {
                    Ok(result) => result,
                    Err(_) => continue,
                },
                NativeLookupRole::Owner(owner) => {
                    let result = self.lookup().await;
                    owner.publish(&result, !self.max_age.is_zero());
                    result
                }
            };
            return self.answer(result);
        }
    }
    fn answer(&self, result: NativeLookupResult) -> std::io::Result<Vec<SocketAddr>> {
        let addrs = result.map_err(native_lookup_error)?;
        let caller_port = self.caller_port;
        let addrs = native_addrs_with_port(&addrs, caller_port);
        debug!(
            "CachingNativeResolver resolved {}:{caller_port} -> {addrs:?}",
            self.location.address()
        );
        Ok(addrs)
    }
    async fn lookup(&self) -> NativeLookupResult {
        let query_location = &self.location;
        self.lookup
            .resolve_location(query_location)
            .await
            .and_then(|mut addrs| {
                addrs.retain(|addr| !addr.ip().is_unspecified());
                if addrs.is_empty() {
                    Err(std::io::Error::other(format!(
                        "DNS lookup returned no addresses for {}",
                        query_location.address()
                    )))
                } else {
                    Ok(Arc::from(addrs))
                }
            })
            .map_err(Arc::new)
    }
}
