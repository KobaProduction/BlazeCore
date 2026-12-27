use super::*;
/// Cache key for routing decisions.
/// We cache based on the destination address and port.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum RoutingCacheKey {
    /// Hostname destination (e.g., "example.com:443")
    Hostname { hostname: String, port: u16 },
    /// IPv4 destination
    Ipv4 { addr: Ipv4Addr, port: u16 },
    /// IPv6 destination
    Ipv6 { addr: Ipv6Addr, port: u16 },
}

impl RoutingCacheKey {
    pub(super) fn from_location(location: &NetLocation) -> Self {
        let port = location.port();
        match location.address() {
            Address::Hostname(hostname) => Self::Hostname {
                hostname: domain::normalize(hostname)
                    .map(|s| s.into_owned())
                    .unwrap_or_else(|_| hostname.clone()),
                port,
            },
            Address::Ipv4(addr) => Self::Ipv4 { addr: *addr, port },
            Address::Ipv6(addr) => match addr.to_ipv4_mapped() {
                Some(addr) => Self::Ipv4 { addr, port },
                None => Self::Ipv6 { addr: *addr, port },
            },
        }
    }
}
/// LRU cache for routing decisions.
/// Uses RwLock for concurrent access - reads use peek() which doesn't require mutable access.
pub struct RoutingCache {
    inner: RwLock<LruCache<RoutingCacheKey, RuleKey>>,
}

impl std::fmt::Debug for RoutingCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let cache = self.inner.read();
        f.debug_struct("RoutingCache")
            .field("len", &cache.len())
            .field("cap", &cache.cap())
            .finish()
    }
}

impl RoutingCache {
    /// Default cache capacity
    pub const DEFAULT_CAPACITY: usize = 10_000;

    /// Create a new routing cache with the specified capacity.
    pub fn new(capacity: usize) -> Self {
        let cap = NonZeroUsize::new(capacity).unwrap_or(NonZeroUsize::new(1).unwrap());
        Self {
            inner: RwLock::new(LruCache::new(cap)),
        }
    }

    /// Look up a cached decision.
    /// Uses peek() which doesn't update LRU order (avoids write lock).
    #[inline]
    pub fn get(&self, location: &NetLocation) -> Option<RuleKey> {
        let key = RoutingCacheKey::from_location(location);
        self.inner.read().peek(&key).copied()
    }

    /// Insert a decision into the cache.
    #[inline]
    pub fn insert(&self, location: &NetLocation, decision: RuleKey) {
        let key = RoutingCacheKey::from_location(location);
        self.inner.write().put(key, decision);
    }

    #[cfg(test)]
    pub(super) fn clear(&self) {
        self.inner.write().clear();
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.inner.read().len()
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.inner.read().is_empty()
    }
}

pub(super) fn policy(
    rules: &[ConnectRule],
    force_cache: bool,
    cache_capacity: usize,
) -> CachePolicy {
    let traffic_dependent = rules.iter().any(|rule| {
        let dependencies = rule.predicate.dependencies;
        dependencies.protocol || dependencies.network
    });
    let has_ip_rules = rules.iter().any(|rule| rule.predicate.dependencies.ip);
    CachePolicy::new(
        rules.len(),
        cache_capacity,
        force_cache,
        CacheRules {
            traffic_dependent,
            has_ip_rules,
        },
    )
}
