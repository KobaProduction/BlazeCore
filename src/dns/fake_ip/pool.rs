use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, Ordering};

use ipnetwork::IpNetwork;
use lru::LruCache;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

#[path = "persistence.rs"]
mod persistence;
use persistence::SnapshotStore;

use super::FakeIpOptions;
use super::options::invalid;
use crate::dns::canonical_hostname;

#[derive(Debug, Clone)]
struct Range {
    network: IpNetwork,
    first: u128,
    last: u128,
    cursor: u128,
}

type AddressRanges = (Option<Range>, Option<Range>);

impl Range {
    fn parse(value: &str, ipv6: bool, seed: u128) -> io::Result<Self> {
        let network = Self::network(value, ipv6)?;
        let (base, last) = Self::bounds(network);
        // Keep the network and conventional virtual-DNS address out of the pool.
        let first = base
            .checked_add(2)
            .ok_or_else(|| invalid("fake IP range too small"))?;
        if first > last {
            return Err(invalid("fake IP range has no allocatable addresses"));
        }
        Ok(Self {
            network,
            first,
            last,
            cursor: first + seed % (last - first + 1),
        })
    }
    fn network(value: &str, ipv6: bool) -> io::Result<IpNetwork> {
        let network: IpNetwork = value
            .parse()
            .map_err(|e| invalid(format!("invalid fake IP range {value}: {e}")))?;
        if network.is_ipv6() != ipv6 || network.ip() != network.network() {
            return Err(invalid(
                "fake IP range must have the specified family and no host bits",
            ));
        }
        if let IpNetwork::V6(range) = network {
            let mapped: ipnetwork::Ipv6Network = "::ffff:0:0/96".parse().unwrap();
            if range.contains(mapped.network()) || mapped.contains(range.network()) {
                return Err(invalid(
                    "fake IPv6 range must not overlap IPv4-mapped addresses",
                ));
            }
        }
        Ok(network)
    }
    fn bounds(network: IpNetwork) -> (u128, u128) {
        match network {
            IpNetwork::V4(net) => (
                u32::from(net.network()) as u128,
                u32::from(net.broadcast()).saturating_sub(1) as u128,
            ),
            IpNetwork::V6(net) => (u128::from(net.network()), u128::from(net.broadcast())),
        }
    }
    fn take(&mut self) -> IpAddr {
        let current = self.cursor;
        self.cursor = if current == self.last {
            self.first
        } else {
            current + 1
        };
        match self.network {
            IpNetwork::V4(_) => Ipv4Addr::from(current as u32).into(),
            IpNetwork::V6(_) => Ipv6Addr::from(current).into(),
        }
    }
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct Entry {
    v4: Option<IpAddr>,
    v6: Option<IpAddr>,
}

#[derive(Debug)]
struct State {
    owner: String,
    closed: bool,
    forward: LruCache<String, Entry>,
    reverse: HashMap<IpAddr, String>,
    v4: Option<Range>,
    v6: Option<Range>,
    v4_reserved: usize,
    v6_reserved: usize,
    revision: u64,
    checkpoint_revision: Option<u64>,
    misses: u64,
    evictions: u64,
    wraps: u64,
}

impl State {
    fn cached_allocation(&mut self, name: &str, ipv6: bool) -> io::Result<Option<IpAddr>> {
        if self.closed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let Some(entry) = self.forward.get(name) else {
            return Ok(None);
        };
        let ip = if ipv6 { entry.v6 } else { entry.v4 };
        self.revision = self.revision.wrapping_add(1);
        Ok(ip)
    }

    fn record_allocation(&mut self, name: String, ip: IpAddr, ipv6: bool) {
        self.release(ip, ipv6);
        self.ensure_entry(&name);
        let entry = self.forward.get_mut(&name).unwrap();
        if ipv6 {
            entry.v6 = Some(ip);
        } else {
            entry.v4 = Some(ip);
        }
        self.reverse.insert(ip, name);
        self.revision = self.revision.wrapping_add(1);
    }
    fn release(&mut self, ip: IpAddr, ipv6: bool) {
        if let Some(previous) = self.reverse.remove(&ip)
            && let Some(entry) = self.forward.peek_mut(&previous)
        {
            if ipv6 {
                entry.v6 = None;
            } else {
                entry.v4 = None;
            }
            if entry.v4.is_none() && entry.v6.is_none() {
                self.forward.pop(&previous);
            }
        }
    }
    fn ensure_entry(&mut self, name: &str) {
        if !self.forward.contains(name) {
            if self.forward.len() == self.forward.cap().get()
                && let Some((_, entry)) = self.forward.pop_lru()
            {
                self.evictions = self.evictions.saturating_add(1);
                for address in [entry.v4, entry.v6].into_iter().flatten() {
                    self.reverse.remove(&address);
                }
            }
            self.forward.put(name.to_owned(), Entry::default());
        }
    }
    fn new(
        owner: &str,
        forward: LruCache<String, Entry>,
        v4: Option<Range>,
        v6: Option<Range>,
    ) -> Self {
        Self {
            owner: owner.into(),
            closed: false,
            forward,
            reverse: HashMap::new(),
            v4,
            v6,
            v4_reserved: 0,
            v6_reserved: 0,
            revision: 0,
            checkpoint_revision: None,
            misses: 0,
            evictions: 0,
            wraps: 0,
        }
    }
    fn reserved(&mut self, ipv6: bool) -> &mut usize {
        if ipv6 {
            &mut self.v6_reserved
        } else {
            &mut self.v4_reserved
        }
    }
    fn allocate(&mut self, name: String, ipv6: bool) -> io::Result<IpAddr> {
        let range = if ipv6 { &mut self.v6 } else { &mut self.v4 };
        let range = range
            .as_mut()
            .ok_or_else(|| invalid("fake IP family disabled"))?;
        let wrapped = range.cursor == range.last;
        let ip = range.take();
        if wrapped {
            self.wraps = self.wraps.saturating_add(1);
            log::warn!(
                "Fake IP allocation wrapped its configured range; stale addresses may be reused"
            );
        }

        self.record_allocation(name, ip, ipv6);
        Ok(ip)
    }
}

/// Bounded mappings with a cursor independent of LRU eviction.
pub struct FakeIpPool {
    staged: AtomicBool,
    state: Mutex<State>,
    store: Option<SnapshotStore>,
    pub(in crate::dns) persistence_admission: std::sync::Arc<tokio::sync::Semaphore>,
}

impl std::fmt::Debug for FakeIpPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.state.lock();
        f.debug_struct("FakeIpPool")
            .field("entries", &state.forward.len())
            .field("misses", &state.misses)
            .field("evictions", &state.evictions)
            .field("wraps", &state.wraps)
            .finish()
    }
}

impl FakeIpPool {
    pub fn validate(options: &FakeIpOptions) -> io::Result<()> {
        let (v4, v6) = Self::ranges(options, 0)?;
        Self::validate_store(options)?;
        Self::validate_persistent_ranges(options, v4.as_ref(), v6.as_ref())?;
        let capacity = [v4, v6].iter().flatten().fold(0u128, |total, range| {
            total.saturating_add(range.last - range.first + 1)
        });
        if options.max_entries == 0 || options.max_entries as u128 > capacity {
            return Err(invalid(
                "fake IP max_entries must be positive and fit the address ranges",
            ));
        }
        Ok(())
    }
    fn validate_store(options: &FakeIpOptions) -> io::Result<()> {
        if options
            .state_file
            .as_ref()
            .and_then(|path| path.file_name())
            .is_some_and(Self::reserved_suffix)
        {
            return Err(invalid(
                "fake DNS state_file suffix .lock is reserved for ownership locks",
            ));
        }
        if options.state_file.is_some() && options.max_entries > persistence::MAX_PERSISTENT_ENTRIES
        {
            return Err(invalid(format!(
                "persistent fake IP max_entries must not exceed {}",
                persistence::MAX_PERSISTENT_ENTRIES
            )));
        }
        Ok(())
    }
    fn reserved_suffix(name: &std::ffi::OsStr) -> bool {
        let bytes = name.as_encoded_bytes();
        bytes[bytes.len().saturating_sub(5)..].eq_ignore_ascii_case(b".lock")
    }
    fn validate_persistent_ranges(
        options: &FakeIpOptions,
        v4: Option<&Range>,
        v6: Option<&Range>,
    ) -> io::Result<()> {
        if options.state_file.is_some()
            && [v4, v6]
                .into_iter()
                .flatten()
                .any(|range| range.first == range.last)
        {
            return Err(invalid(
                "persistent fake IP families require at least two addresses",
            ));
        }
        Ok(())
    }
    fn ranges(options: &FakeIpOptions, seed: u128) -> io::Result<AddressRanges> {
        let v4 = options
            .ipv4_range
            .as_deref()
            .map(|s| Range::parse(s, false, seed))
            .transpose()?;
        let v6 = options
            .ipv6_range
            .as_deref()
            .map(|s| Range::parse(s, true, seed))
            .transpose()?;
        if v4.is_none() && v6.is_none() {
            return Err(invalid("fake IP requires at least one address family"));
        }
        Ok((v4, v6))
    }

    #[cfg(test)]
    pub fn new(options: &FakeIpOptions) -> io::Result<Self> {
        Self::with_seed(options, rand::random())
    }

    #[cfg(test)]
    fn with_seed(options: &FakeIpOptions, seed: u128) -> io::Result<Self> {
        Self::with_owner(options, seed, "")
    }

    pub(crate) fn new_scoped(options: &FakeIpOptions, owner: &str) -> io::Result<Self> {
        Self::with_owner(options, rand::random(), owner)
    }

    fn with_owner(options: &FakeIpOptions, seed: u128, owner: &str) -> io::Result<Self> {
        Self::validate(options)?;
        let (v4, v6) = Self::ranges(options, seed)?;
        let mut forward = LruCache::unbounded();
        forward.resize(NonZeroUsize::new(options.max_entries).unwrap());
        let mut state = State::new(owner, forward, v4, v6);
        let store = options
            .state_file
            .as_ref()
            .map(|path| SnapshotStore::open(path, &mut state))
            .transpose()?;
        Ok(Self {
            staged: AtomicBool::new(false),
            state: Mutex::new(state),
            store,
            persistence_admission: std::sync::Arc::new(tokio::sync::Semaphore::new(16)),
        })
    }

    pub(in crate::dns) fn set_staged(&self, staged: bool) {
        self.staged.store(staged, Ordering::Release);
    }

    pub(super) fn is_staged(&self) -> bool {
        self.staged.load(Ordering::Acquire)
    }

    pub(crate) fn persistent(&self) -> bool {
        self.store.is_some()
    }

    pub(crate) fn state_file_matches(&self, path: Option<&std::path::Path>) -> io::Result<bool> {
        match (&self.store, path) {
            (Some(store), Some(path)) => store.matches_path(path),
            (None, None) => Ok(true),
            _ => Ok(false),
        }
    }

    pub(crate) fn checkpoint(&self) -> io::Result<()> {
        if let Some(store) = &self.store {
            let _serial = store.serial.lock();
            let state = self.state.lock();
            if state.checkpoint_revision == Some(state.revision) {
                return Ok(());
            }
            let revision = state.revision;
            let snapshot = persistence::Snapshot::from_state(&state);
            drop(state);
            store.write(&snapshot)?;
            // Cache hits can change LRU order while the snapshot is being written.
            self.state.lock().checkpoint_revision = Some(revision);
        }
        Ok(())
    }

    pub(crate) fn shutdown_checkpoint(&self) -> io::Result<()> {
        let _serial = self.store.as_ref().map(|store| store.serial.lock());
        let mut state = self.state.lock();
        state.closed = true;
        state.v4_reserved = 0;
        state.v6_reserved = 0;
        state.revision = state.revision.wrapping_add(1);
        if let Some(store) = &self.store {
            let revision = state.revision;
            let snapshot = persistence::Snapshot::from_state(&state);
            drop(state);
            store.write(&snapshot)?;
            self.state.lock().checkpoint_revision = Some(revision);
        }
        Ok(())
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        let state = self.state.lock();
        [state.v4.as_ref(), state.v6.as_ref()]
            .iter()
            .flatten()
            .any(|r| r.network.contains(ip))
    }

    pub fn has_family(&self, ipv6: bool) -> bool {
        let state = self.state.lock();
        if ipv6 {
            state.v6.is_some()
        } else {
            state.v4.is_some()
        }
    }

    pub fn restore(&self, ip: IpAddr) -> io::Result<Option<String>> {
        let ip = ip.to_canonical();
        let mut state = self.state.lock();
        if let Some(name) = state.reverse.get(&ip).cloned() {
            state.forward.get(&name);
            state.revision = state.revision.wrapping_add(1);
            return Ok(Some(name));
        }
        if [state.v4.as_ref(), state.v6.as_ref()]
            .iter()
            .flatten()
            .any(|r| r.network.contains(ip))
        {
            state.misses = state.misses.saturating_add(1);
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "unknown fake IP address",
            ));
        }
        Ok(None)
    }

    pub fn allocate(&self, name: &str, ipv6: bool) -> io::Result<IpAddr> {
        let name = canonical_hostname(name).ok_or_else(|| invalid("invalid fake DNS hostname"))?;
        {
            let mut state = self.state.lock();
            if let Some(ip) = state.cached_allocation(&name, ipv6)? {
                return Ok(ip);
            }
        }
        let _serial = self.store.as_ref().map(|store| store.serial.lock());
        let mut state = self.state.lock();
        if let Some(ip) = state.cached_allocation(&name, ipv6)? {
            return Ok(ip);
        }
        if let Some(store) = &self.store {
            state = self.reserve(store, state, ipv6)?;
        }
        state.allocate(name, ipv6)
    }
    fn reserve<'a>(
        &'a self,
        store: &SnapshotStore,
        mut state: parking_lot::MutexGuard<'a, State>,
        ipv6: bool,
    ) -> io::Result<parking_lot::MutexGuard<'a, State>> {
        if *state.reserved(ipv6) == 0 {
            let (snapshot, count) = store.reservation(&state, ipv6)?;
            drop(state);
            store.write(&snapshot)?;
            state = self.state.lock();
            *state.reserved(ipv6) = count;
        }
        *state.reserved(ipv6) -= 1;
        Ok(state)
    }
}

#[cfg(test)]
mod tests;
