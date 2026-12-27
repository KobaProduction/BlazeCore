use super::*;
use tokio::{
    sync::{Semaphore, SemaphorePermit},
    time::Instant,
};
pub(super) fn interleave_tcp_addresses(addresses: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let Some(first) = addresses.first() else {
        return addresses;
    };
    let prefer_ipv6 = first.is_ipv6();
    let (preferred, alternate): (Vec<_>, Vec<_>) = addresses
        .into_iter()
        .partition(|address| address.is_ipv6() == prefer_ipv6);
    let mut alternate = alternate.into_iter();
    let mut ordered = Vec::with_capacity(preferred.len() + alternate.len());
    for address in preferred {
        ordered.push(address);
        if let Some(address) = alternate.next() {
            ordered.push(address);
        }
    }
    ordered.extend(alternate);
    ordered
}

pub(super) fn canonicalize_mapped_tcp_candidates(addresses: &mut [SocketAddr]) {
    // Normalize before scheduling so the actual IPv4 dials remain in the
    // IPv4 candidate order. Native IPv6 retains its flow and scope metadata.
    for address in addresses {
        if let SocketAddr::V6(mapped) = *address
            && let Some(ipv4) = mapped.ip().to_ipv4_mapped()
        {
            *address = SocketAddr::new(ipv4.into(), mapped.port());
        }
    }
}

pub(crate) async fn connect_tcp_candidates<T, F>(
    addresses: Vec<SocketAddr>,
    connect: impl FnMut(SocketAddr) -> std::io::Result<F>,
) -> std::io::Result<T>
where
    F: std::future::Future<Output = std::io::Result<T>>,
{
    connect_tcp_candidates_bounded(addresses, None, connect).await
}

struct Schedule<'a> {
    candidates: std::iter::Enumerate<std::vec::IntoIter<SocketAddr>>,
    fork_permit: Option<SemaphorePermit<'a>>,
    next_launch: Instant,
    last_error: Option<(usize, io::Error)>,
}

impl<'a> Schedule<'a> {
    fn new(addresses: Vec<SocketAddr>) -> Self {
        Self {
            candidates: interleave_tcp_addresses(addresses).into_iter().enumerate(),
            fork_permit: None,
            next_launch: Instant::now(),
            last_error: None,
        }
    }
    fn next(&mut self, permit: Option<SemaphorePermit<'a>>) -> (usize, SocketAddr) {
        self.fork_permit = permit;
        self.candidates.next().unwrap()
    }
    fn failed(&mut self, index: usize, address: SocketAddr, error: io::Error) {
        // Either completed branch ends the two-attempt fork, freeing its permit.
        self.fork_permit.take();
        debug!("TCP connect to {address} failed: {error}");
        if self
            .last_error
            .as_ref()
            .is_none_or(|(previous, _)| index > *previous)
        {
            self.last_error = Some((index, error));
        }
        self.next_launch = tokio::time::Instant::now();
    }
    fn exhausted(self) -> io::Error {
        self.last_error
            .map(|(_, error)| error)
            .unwrap_or_else(|| io::Error::other("no resolved addresses succeeded"))
    }
}

async fn permit_at(
    next_launch: Instant,
    has_active: bool,
    extra_attempts: Option<&Semaphore>,
) -> io::Result<Option<SemaphorePermit<'_>>> {
    tokio::time::sleep_until(next_launch).await;
    if has_active && let Some(budget) = extra_attempts {
        return budget
            .acquire()
            .await
            .map(Some)
            .map_err(std::io::Error::other);
    }
    Ok(None)
}

async fn dial<T>(
    index: usize,
    address: SocketAddr,
    attempt: impl std::future::Future<Output = io::Result<T>>,
) -> (usize, SocketAddr, io::Result<T>) {
    let result = tokio::time::timeout(TCP_ATTEMPT_TIMEOUT, attempt)
        .await
        .unwrap_or_else(|_| {
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("TCP connect to {address} timed out"),
            ))
        });
    (index, address, result)
}

pub(crate) async fn connect_tcp_candidates_bounded<T, F>(
    addresses: Vec<SocketAddr>,
    extra_attempts: Option<&tokio::sync::Semaphore>,
    mut connect: impl FnMut(SocketAddr) -> std::io::Result<F>,
) -> std::io::Result<T>
where
    F: std::future::Future<Output = std::io::Result<T>>,
{
    if addresses.len() == 1 {
        return connect(addresses[0])?.await;
    }
    race(Schedule::new(addresses), extra_attempts, connect).await
}

async fn race<'a, T, F>(
    mut schedule: Schedule<'a>,
    extra_attempts: Option<&'a Semaphore>,
    mut connect: impl FnMut(SocketAddr) -> io::Result<F>,
) -> io::Result<T>
where
    F: std::future::Future<Output = io::Result<T>>,
{
    let mut attempts = FuturesUnordered::new();
    while schedule.candidates.len() != 0 || !attempts.is_empty() {
        let active = !attempts.is_empty();
        let available = schedule.candidates.len() != 0 && attempts.len() < MAX_TCP_ATTEMPTS;
        tokio::select! {
            biased;
            Some((index, address, result)) = attempts.next(), if active => match result {
                Ok(stream) => return Ok(stream),
                Err(error) => schedule.failed(index, address, error),
            },
            permit = permit_at(schedule.next_launch, active, extra_attempts), if available => {
                let (index, address) = schedule.next(permit?);
                // Socket creation, binding and protection still fail closed.
                attempts.push(dial(index, address, connect(address)?));
                schedule.next_launch = Instant::now() + TCP_FALLBACK_DELAY;
            }
        }
    }
    Err(schedule.exhausted())
}
