//! Epoch-owned counters. Neither a provider restart nor a retired listener owns totals.
use crate::atomic::AtomicU64;
use blazecore_application::connection_observations::TrafficSampler;
use parking_lot::{Mutex, RwLock};
use std::collections::HashMap;
use std::sync::{Arc, atomic::Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub(crate) mod diagnostics;
pub(crate) mod query;
#[cfg(test)]
mod tests;
use query::{Dimensions, Metrics};

pub(crate) fn valid_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

pub(crate) const MAX_SERIES: usize = 262_144;

type Series = (Arc<Dimensions>, Arc<Counters>);

#[derive(Debug, Default)]
struct SharedBindings {
    generation: u64,
    subjects: HashMap<String, String>,
}

#[derive(Debug)]
pub(crate) struct Registry {
    pub readers: Arc<tokio::sync::Semaphore>,
    index: RwLock<Index>,
    pub diagnostics: Arc<diagnostics::Hub>,
    shared: RwLock<SharedBindings>,
}

#[derive(Debug, Default)]
struct Index {
    by_key: HashMap<Arc<Dimensions>, usize>,
    rows: Vec<Series>,
    incomplete: bool,
    reserved: HashMap<Dimensions, usize>,
}

impl Default for Registry {
    fn default() -> Self {
        Self {
            readers: Arc::new(tokio::sync::Semaphore::new(2)),
            index: RwLock::default(),
            shared: RwLock::default(),
            diagnostics: Arc::default(),
        }
    }
}

/// Held by staged and idle managed peers. A failed batch drops its claims
/// without publishing rows. Rotations can share the same claim.
#[cfg(any(feature = "wireguard", feature = "amneziawg"))]
#[derive(Debug)]
pub(crate) struct Reservation(Arc<Registry>, Dimensions);

#[cfg(any(feature = "wireguard", feature = "amneziawg"))]
impl Drop for Reservation {
    fn drop(&mut self) {
        let mut index = self.0.index.write();
        if let Some(count) = index.reserved.get_mut(&self.1) {
            *count -= 1;
            if *count == 0 {
                index.reserved.remove(&self.1);
            }
        }
    }
}

impl Registry {
    #[cfg(any(feature = "wireguard", feature = "amneziawg"))]
    pub(crate) fn reserve(self: &Arc<Self>, key: &Dimensions) -> Result<Option<Reservation>, ()> {
        let mut index = self.index.write();
        if index.by_key.contains_key(key) {
            return Ok(None);
        }
        if index.rows.len() + index.reserved.len() >= MAX_SERIES
            && !index.reserved.contains_key(key)
        {
            return Err(());
        }
        *index.reserved.entry(key.clone()).or_default() += 1;
        Ok(Some(Reservation(self.clone(), key.clone())))
    }

    pub fn shared_subject(&self, generation: u64, tag: &str) -> Option<String> {
        let shared = self.shared.read();
        if shared.generation == generation {
            shared.subjects.get(tag).cloned()
        } else {
            None
        }
    }

    pub fn bind(&self, generation: u64, tag: &str, subject: Option<String>) {
        let mut shared = self.shared.write();
        if shared.generation != generation {
            shared.generation = generation;
            shared.subjects.clear();
        }
        match subject {
            Some(id) => {
                shared.subjects.insert(tag.to_owned(), id);
            }
            None => {
                shared.subjects.remove(tag);
            }
        }
    }

    fn existing(&self, key: &Dimensions) -> Option<Arc<Counters>> {
        let index = self.index.read();
        index.by_key.get(key).map(|id| index.rows[*id].1.clone())
    }

    pub(crate) fn counters(&self, key: Dimensions) -> Option<Arc<Counters>> {
        if let Some(row) = self.existing(&key) {
            return Some(row);
        }
        let mut index = self.index.write();
        if let Some(&id) = index.by_key.get(&key) {
            return Some(index.rows[id].1.clone());
        }
        let id = index.rows.len();
        index.reserved.remove(&key);
        if id + index.reserved.len() >= MAX_SERIES {
            index.incomplete = true;
            return None;
        }
        let key = Arc::new(key);
        let counters = Arc::new(Counters::default());
        index.by_key.insert(key.clone(), id);
        index.rows.push((key, counters.clone()));
        Some(counters)
    }
}

#[derive(Debug, Default)]
pub(crate) struct Counters {
    up: AtomicU64,
    down: AtomicU64,
    active: AtomicU64,
    last: AtomicU64,
    rate: Mutex<Rate>,
}

pub(crate) fn accumulate(counter: &AtomicU64, bytes: usize) {
    let mut previous = counter.load(Ordering::Relaxed);
    while let Err(current) = counter.compare_exchange_weak(
        previous,
        previous.saturating_add(bytes as u64),
        Ordering::Relaxed,
        Ordering::Relaxed,
    ) {
        previous = current;
    }
}

impl Counters {
    pub(crate) fn record(&self, up: usize, down: usize) {
        if up != 0 {
            accumulate(&self.up, up);
        }
        if down != 0 {
            accumulate(&self.down, down);
        }
        if up | down != 0
            && let Ok(time) = SystemTime::now().duration_since(UNIX_EPOCH)
        {
            self.last
                .fetch_max(time.as_millis() as u64, Ordering::Relaxed);
        }
    }

    pub(crate) fn connect(&self) {
        self.active.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn disconnect(&self) {
        self.active.fetch_sub(1, Ordering::Relaxed);
    }

    fn sample(&self, tunnel: bool) -> Metrics {
        let mut rate = self.rate.lock();
        let up = self.up.load(Ordering::Relaxed);
        let down = self.down.load(Ordering::Relaxed);
        let last = self.last.load(Ordering::Relaxed);
        Metrics {
            byte_basis: if tunnel {
                query::Basis::InnerIp
            } else {
                query::Basis::RelayPayload
            },
            uplink_bytes: up,
            downlink_bytes: down,
            last_activity_ms: (last != 0).then_some(last),
            active_connections: (!tunnel).then(|| self.active.load(Ordering::Relaxed)),
            rate: rate.update(up, down, Instant::now()),
        }
    }
}

#[derive(Debug, Default)]
struct Rate {
    sampler: TrafficSampler,
    previous: Option<Instant>,
    recent: Option<query::Speed>,
}

impl Rate {
    fn update(&mut self, up: u64, down: u64, now: Instant) -> Option<query::Speed> {
        let elapsed = self.previous.map(|previous| now.duration_since(previous));
        if elapsed.is_some_and(|dt| dt < Duration::from_secs(1)) {
            return self.recent;
        }
        self.previous = Some(now);
        let dt = elapsed.unwrap_or(Duration::from_secs(1));
        let sample = self.sampler.sample(up, down, dt);
        self.recent = elapsed
            .filter(|dt| *dt <= Duration::from_secs(30))
            .map(|_| query::Speed {
                uplink_bytes_per_second: sample.upload_rate,
                downlink_bytes_per_second: sample.download_rate,
            });
        self.recent
    }
}
