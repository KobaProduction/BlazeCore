use std::{collections::BTreeMap, io, sync::Arc, time::Duration};

use http::{Request, StatusCode};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{OnceCell, OwnedSemaphorePermit, Semaphore},
};

use super::{
    carrier::{Carrier, ReceiveGuard, Reservation, Timeouts},
    connector::{DownloadCarrier, Security},
    stream::{Activity, Body, Event, Memory, Reader, Stream, Tasks, UploadSignal, Writer, pipe},
    wire::{self, Path, RequestTarget},
};
use crate::{
    address::NetLocation,
    config::xhttp::{
        MAX_PADDING_BYTES, ResolvedXhttpClientConfig, XhttpMode, XhttpVersion, XhttpXmux,
    },
    resources::Budget,
    tcp::{
        carrier_dialer::{CarrierDialer, RouteKey},
        socket_connector::SocketConnector,
    },
};

mod h1_pool;
mod pool;
mod session;
mod transport;
mod upload;
use pool::Leg;
use upload::UploadLeg;
type Gate = std::sync::Weak<tokio::sync::Mutex<()>>;
pub(super) struct Endpoint {
    pub address: NetLocation,
    pub authority: String,
    pub version: XhttpVersion,
    pub security: Security,
}
mod packet_queue;
mod xmux;

use packet_queue::PacketQueue;

struct Slot {
    logical: Arc<xmux::Reuse>,
    _dialer: Arc<dyn CarrierDialer>,
    carrier: OnceCell<Arc<Carrier>>,
    requests: Arc<Semaphore>,
    limit: usize,
    last_used: parking_lot::Mutex<tokio::time::Instant>,
}

impl Slot {
    fn active(&self) -> usize {
        self.limit - self.requests.available_permits()
    }

    fn retain(&self, idle: Duration) -> bool {
        self.active() != 0
            || self.carrier.get().is_some_and(|carrier| !carrier.closed())
                && self.logical.keep_idle()
                && self.last_used.lock().elapsed() < idle
    }

    fn permit(self: &Arc<Self>) -> Option<Arc<SlotPermit>> {
        Some(Arc::new(SlotPermit {
            _permit: self.requests.clone().try_acquire_owned().ok()?,
            slot: Some(self.clone()),
        }))
    }
    fn try_lease(self: &Arc<Self>, request_limit: usize, receive_admission: bool) -> Option<Lease> {
        let carrier = self.carrier.get()?;
        if self.active() >= carrier.capacity(request_limit) {
            return None;
        }
        let reservation = carrier.try_reserve().ok()??;
        let download_permit = if receive_admission {
            carrier.admit_download().ok()?
        } else {
            None
        };
        Some(Lease {
            logical: self.logical.clone(),
            carrier: carrier.clone(),
            reservation: Some(reservation),
            download_permit,
            slot_permit: self.permit()?,
        })
    }
}

struct SlotPermit {
    _permit: OwnedSemaphorePermit,
    slot: Option<Arc<Slot>>,
}

impl Drop for SlotPermit {
    fn drop(&mut self) {
        if let Some(slot) = &self.slot {
            *slot.last_used.lock() = tokio::time::Instant::now();
        }
    }
}

struct Lease {
    logical: Arc<xmux::Reuse>,
    carrier: Arc<Carrier>,
    reservation: Option<Reservation>,
    download_permit: Option<OwnedSemaphorePermit>,
    slot_permit: Arc<SlotPermit>,
}

#[derive(Clone, Copy)]
enum LogicalClient<'a> {
    Initial(Option<&'a Arc<()>>),
    Selected(&'a Arc<xmux::Reuse>),
}

#[derive(Clone)]
struct Session {
    id: String,
    marker: Arc<()>,
}

struct SessionPipes<'a> {
    upload: Body,
    download: &'a mut Writer,
}

#[derive(Default)]
struct PacketWindow {
    next: u64,
    completed: std::collections::BTreeSet<u64>,
}

impl PacketWindow {
    fn acknowledge(&mut self, (lane, sequence): (Lease, u64)) -> Lease {
        self.completed.insert(sequence);
        while self.completed.remove(&self.next) {
            self.next += 1;
        }
        lane
    }
}

struct RequestContext<'a> {
    packet: bool,
    tasks: &'a Tasks,
}
impl<'a> RequestContext<'a> {
    fn stream(tasks: &'a Tasks) -> Self {
        Self {
            tasks,
            packet: false,
        }
    }
}
impl Lease {
    async fn reserve(&mut self, client: &Client) -> io::Result<Reservation> {
        let reservation = match self.reservation.take() {
            Some(reservation) => reservation,
            None => {
                let timeout = Duration::from_secs(client.config.limits.setup_timeout_secs);
                tokio::time::timeout(timeout, self.carrier.reserve()).await??
            }
        };
        if self
            .slot_permit
            .slot
            .as_ref()
            .is_some_and(|slot| slot.active() > self.carrier.capacity(client.request_limit()))
        {
            return Err(crate::resources::exhausted());
        }
        Ok(reservation)
    }
    async fn request(
        &mut self,
        client: &Client,
        mut request: Request<Body>,
        memory: Memory,
        context: RequestContext<'_>,
    ) -> io::Result<http::Response<Reader>> {
        let reservation = self.reserve(client).await?;
        let RequestContext { packet, tasks } = context;
        let timeouts = if packet {
            Timeouts::packet(
                client.header_timeout(),
                Duration::from_secs(client.config.limits.packet_timeout_secs),
            )
        } else {
            Timeouts::headers(client.header_timeout())
        };
        if let Some(download) = self.download_permit.take() {
            request
                .extensions_mut()
                .insert(ReceiveGuard::new((download, self.slot_permit.clone())));
        }
        self.carrier
            .request_reserved(request, memory, tasks, timeouts.reserved(reservation))
            .await
    }
}

pub struct Client {
    config: ResolvedXhttpClientConfig,
    resources: Arc<crate::resources::ResourceScope>,
    endpoint: NetLocation,
    authority: String,
    path: Path,
    download: Option<Download>,
    version: XhttpVersion,
    mode: XhttpMode,
    security: Security,
    masks: Vec<Arc<crate::sudoku_mask::Prepared>>,
    budgets: Budgets,
    tasks: Tasks,
    reaper_started: std::sync::Once,
    slots: parking_lot::Mutex<Vec<Arc<Slot>>>,
    h1: h1_pool::Pool,
    allocation: parking_lot::Mutex<std::collections::HashMap<RouteKey, Gate>>,
    xmux: xmux::Pool<RouteKey>,
}

struct Download {
    address: NetLocation,
    authority: String,
    path: Path,
    headers: BTreeMap<String, String>,
    carrier: Option<DownloadCarrier>,
    xmux: xmux::Pool<RouteKey>,
}

struct PreparedDownload {
    address: NetLocation,
    authority: String,
    path: Path,
    headers: BTreeMap<String, String>,
    xmux: xmux::Policy,
}

impl PreparedDownload {
    fn new(config: &ResolvedXhttpClientConfig, authority: &str) -> io::Result<Option<Self>> {
        let Some(settings) = &config.download_settings else {
            return Ok(None);
        };
        let headers = Self::headers(&config.headers, &settings.headers);
        let path = Path::new(
            settings.path.as_deref().unwrap_or(&config.path),
            settings.metadata(config).uses_path(),
        )?;
        Ok(Some(Self {
            address: settings.address.clone(),
            authority: settings
                .host
                .as_deref()
                .filter(|host| !host.is_empty())
                .unwrap_or(authority)
                .to_owned(),
            path,
            headers,
            xmux: xmux::Policy::new(settings.xmux.as_ref(), config.pool.max_connections)?,
        }))
    }

    fn headers(
        base: &BTreeMap<String, String>,
        overrides: &BTreeMap<String, String>,
    ) -> BTreeMap<String, String> {
        let mut headers = base.clone();
        for (name, value) in overrides {
            headers.retain(|key, _| !key.eq_ignore_ascii_case(name));
            headers.insert(name.clone(), value.clone());
        }
        headers
    }
    fn bind(self, carrier: Option<DownloadCarrier>) -> Download {
        let mut authority = self.authority;
        if let Some(carrier) = &carrier {
            authority.clone_from(&carrier.authority);
        }
        Download {
            address: self.address,
            authority,
            path: self.path,
            headers: self.headers,
            carrier,
            xmux: xmux::Pool::from_policy(self.xmux),
        }
    }
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XhttpClient")
            .field("version", &self.version)
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

pub(super) struct PreparedClient {
    config: ResolvedXhttpClientConfig,
    endpoint: NetLocation,
    authority: String,
    path: Path,
    download: Option<PreparedDownload>,
    version: XhttpVersion,
    mode: XhttpMode,
    security: Security,
    xmux: xmux::Policy,
}

impl PreparedClient {
    pub(super) fn browser_route(
        &self,
        dialer: &super::browser::Dialer,
        download: Option<&Security>,
    ) -> super::browser::Route {
        dialer.select(
            self.mode,
            &self.security,
            download.unwrap_or(&self.security),
        )
    }

    pub(super) fn new(
        config: ResolvedXhttpClientConfig,
        target: Endpoint,
        mode: XhttpMode,
    ) -> io::Result<Self> {
        let Endpoint {
            address: endpoint,
            authority,
            version,
            security,
        } = target;
        let path = Path::new(&config.path, config.metadata().uses_path())?;
        let download = PreparedDownload::new(&config, &authority)?;
        let xmux = xmux::Policy::new(config.xmux.as_ref(), config.pool.max_connections)?;
        Ok(Self {
            config,
            endpoint,
            authority,
            path,
            download,
            version,
            mode,
            security,
            xmux,
        })
    }

    pub(super) fn bind(
        self,
        resources: &Arc<crate::resources::ResourceScope>,
        masks: Vec<Arc<crate::sudoku_mask::Prepared>>,
        carrier: Option<DownloadCarrier>,
    ) -> Client {
        let h1 = h1_pool::Pool::new(
            self.config.pool.max_h1_connections,
            Duration::from_secs(self.config.pool.idle_timeout_secs),
        );
        let budgets = Budgets::new(&self.config);
        self.assemble(resources, masks, carrier, RuntimePool { budgets, h1 })
    }
    fn assemble(
        self,
        resources: &Arc<crate::resources::ResourceScope>,
        masks: Vec<Arc<crate::sudoku_mask::Prepared>>,
        carrier: Option<DownloadCarrier>,
        pool: RuntimePool,
    ) -> Client {
        Client {
            resources: resources.clone(),
            budgets: pool.budgets,
            xmux: xmux::Pool::from_policy(self.xmux),
            allocation: Default::default(),
            tasks: Tasks::new(),
            reaper_started: std::sync::Once::new(),
            h1: pool.h1,
            config: self.config,
            endpoint: self.endpoint,
            authority: self.authority,
            path: self.path,
            download: self.download.map(|download| download.bind(carrier)),
            version: self.version,
            mode: self.mode,
            security: self.security,
            masks,
            slots: Default::default(),
        }
    }
}
struct RuntimePool {
    budgets: Budgets,
    h1: h1_pool::Pool,
}
struct Budgets {
    memory: Arc<Budget>,
    admission: Arc<Budget>,
    pending: Arc<Budget>,
    requests: Arc<Budget>,
}
impl Budgets {
    fn new(config: &ResolvedXhttpClientConfig) -> Self {
        Self {
            memory: Arc::new(Budget::new(config.limits.max_buffered_bytes)),
            admission: Arc::new(Budget::new(config.limits.max_sessions)),
            pending: Arc::new(Budget::new(config.limits.max_pending_sessions)),
            requests: Arc::new(Budget::new(config.limits.max_requests)),
        }
    }
}

impl Client {
    #[cfg(test)]
    pub fn new(
        config: ResolvedXhttpClientConfig,
        endpoint: NetLocation,
        version: XhttpVersion,
        mode: XhttpMode,
    ) -> io::Result<Self> {
        let target = Endpoint {
            address: endpoint,
            authority: "localhost".into(),
            version,
            security: Security::Plain,
        };
        let resources = crate::resources::test_support::new_scope(Default::default());
        Ok(PreparedClient::new(config, target, mode)?.bind(&resources, Vec::new(), None))
    }

    pub fn start_reaper(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        self.tasks.spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let Some(client) = weak.upgrade() else {
                    break;
                };
                client.prune();
            }
        });
    }
    fn prune(&self) {
        let idle = Duration::from_secs(self.config.pool.idle_timeout_secs);
        self.slots.lock().retain(|slot| slot.retain(idle));
        self.h1.prune();
        self.xmux.prune(idle);
        if let Some(download) = &self.download {
            download.xmux.prune(idle);
        }
        log::debug!(
            "XHTTP client resources: posts={:?} bytes={:?}",
            self.budgets.requests.snapshot(),
            self.budgets.memory.snapshot()
        );
    }
}

#[cfg(test)]
mod tests;
