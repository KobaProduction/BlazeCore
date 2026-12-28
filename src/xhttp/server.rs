use std::{
    collections::{BTreeMap, HashMap},
    io,
    net::IpAddr,
    sync::{Arc, Weak},
    time::Duration,
};

use crate::resources::ResourceScope;
use crate::tcp::tcp_server_handler_factory::HandlerServices;
mod direct;
mod http3;
mod inbound;
pub(crate) use inbound::Endpoints;
mod packets;
mod sessions;
mod streams;
mod transport;
use async_trait::async_trait;
use bytes::{Buf, Bytes};
use http::{Request, Response, StatusCode};
use http_body_util::BodyExt;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::Notify,
};
use tokio_util::sync::CancellationToken;

use super::{
    carrier,
    h2_io::{IdlePing, TimedIo},
    stream::{Activity, Body, Event, Memory, Reader, Stream, Tasks, Writer, pipe},
    wire::{self, Kind, Path},
};
use crate::{
    async_stream::AsyncStream,
    client_proxy_selector::ClientProxySelector,
    config::xhttp::{
        PaddingPlacement, ResolvedXhttpServerConfig, UplinkPlacement, XhttpPlacement, XhttpVersion,
    },
    resolver::Resolver,
    resources::{Budget, BudgetPermit},
    tcp::tcp_handler::{TcpServerHandler, TcpServerSetupResult},
};

#[derive(Clone, Debug)]
pub struct XhttpServer {
    state: Arc<State>,
}

#[cfg(test)]
mod tests;

struct State {
    resources: Arc<ResourceScope>,
    config: ResolvedXhttpServerConfig,
    path: Path,
    inner: Arc<dyn TcpServerHandler>,
    resolver: Arc<dyn Resolver>,
    memory: Arc<Budget>,
    admission: Arc<Budget>,
    pending: Arc<Budget>,
    requests: Arc<Budget>,
    sessions: parking_lot::Mutex<HashMap<String, Entry>>,
    tasks: Tasks,
}
impl std::fmt::Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XhttpService").finish_non_exhaustive()
    }
}

enum Entry {
    Live(Arc<Session>),
    Closed { when: tokio::time::Instant },
}
#[derive(Default, PartialEq)]
enum Upload {
    #[default]
    Unclaimed,
    Packet,
    Stream,
}
struct SessionState {
    upload: Upload,
    writer: Option<Writer>,
    reader: Option<Reader>,
    pending: BTreeMap<u64, Vec<Bytes>>,
    receiving: BTreeMap<u64, usize>,
    reserved: BTreeMap<u64, usize>,
    next: u64,
    downloaded: bool,
    upload_deadline: Option<tokio::time::Instant>,
    permit: Option<BudgetPermit>,
    pending_permit: Option<BudgetPermit>,
}
impl SessionState {
    fn predecessors_available(&self, sequence: u64, in_progress: &BTreeMap<u64, usize>) -> bool {
        self.downloaded
            && (self.next..sequence).all(|number| {
                self.pending.contains_key(&number) || in_progress.contains_key(&number)
            })
    }
}
struct Session {
    state: parking_lot::Mutex<SessionState>,
    memory: Memory,
    ready: Notify,
    cancel: CancellationToken,
    created: tokio::time::Instant,
    admission: parking_lot::Mutex<Option<BudgetPermit>>,
    progress: Notify,
    activity: Arc<Activity>,
    packet_requests: Arc<Budget>,
    head_request: Arc<Budget>,
}

impl Session {
    fn claim_download(&self) -> Result<(Reader, BudgetPermit), StatusCode> {
        let mut state = self.state.lock();
        // close_entry cancels before taking this lock and removing the handles.
        if self.cancel.is_cancelled() || state.downloaded {
            return Err(StatusCode::CONFLICT);
        }
        state.downloaded = true;
        state.pending_permit.take();
        Ok((state.reader.take().unwrap(), state.permit.take().unwrap()))
    }

    fn claim_stream_upload(&self) -> Result<Writer, StatusCode> {
        let mut state = self.state.lock();
        if self.cancel.is_cancelled()
            || state.upload != Upload::Unclaimed
            || state
                .upload_deadline
                .is_some_and(|deadline| tokio::time::Instant::now() >= deadline)
        {
            return Err(StatusCode::CONFLICT);
        }
        state.upload = Upload::Stream;
        state.upload_deadline = None;
        Ok(state.writer.take().unwrap())
    }
}

struct PacketRequest {
    session: Arc<Session>,
    sequence: u64,
    reserved: bool,
    primary: bool,
}

#[derive(Debug, PartialEq)]
enum Rejection {
    Status(StatusCode),
    Full,
}

impl From<StatusCode> for Rejection {
    fn from(status: StatusCode) -> Self {
        Self::Status(status)
    }
}

#[derive(Clone)]
struct Refused;

#[derive(Clone)]
struct RequestReset(CancellationToken);

use sessions::DownloadGuard;

impl XhttpServer {
    pub(crate) fn new(
        config: ResolvedXhttpServerConfig,
        selector: &Arc<ClientProxySelector>,
        resolver: &Arc<dyn Resolver>,
        bind_ip: Option<IpAddr>,
        mut services: HandlerServices,
    ) -> io::Result<Self> {
        use crate::tcp::tcp_server_handler_factory::create_tcp_server_handler_shared;
        config.validate()?;
        let inner = create_tcp_server_handler_shared(
            *config.protocol.clone(),
            selector,
            resolver,
            bind_ip,
            &mut services,
        )?
        .into();
        let state = Arc::new(State::new(
            config,
            inner,
            resolver.clone(),
            services.resources().clone(),
        )?);
        state.start_reaper();
        Ok(Self { state })
    }
}

impl State {
    fn new(
        config: ResolvedXhttpServerConfig,
        inner: Arc<dyn TcpServerHandler>,
        resolver: Arc<dyn Resolver>,
        resources: Arc<ResourceScope>,
    ) -> io::Result<Self> {
        Ok(Self {
            resources,
            path: Path::new(&config.path, config.metadata().uses_path())?,
            inner,
            resolver,
            memory: Arc::new(Budget::new(config.limits.max_buffered_bytes)),
            admission: Arc::new(Budget::new(config.limits.max_sessions)),
            pending: Arc::new(Budget::new(config.limits.max_pending_sessions)),
            requests: Arc::new(Budget::new(config.limits.max_requests)),
            sessions: parking_lot::Mutex::new(HashMap::new()),
            tasks: Tasks::new(),
            config,
        })
    }
    fn start_reaper(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        self.tasks.spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let Some(state) = weak.upgrade() else {
                    break;
                };
                state.reap();
                log::debug!(
                    "XHTTP server resources: requests={:?} bytes={:?}",
                    state.requests.snapshot(),
                    state.memory.snapshot()
                );
            }
        });
    }
}

impl State {
    fn new_memory(&self) -> Memory {
        Memory::new(self.memory.clone(), self.config.limits.session_byte_limit())
    }

    fn success_response(&self, body: Body, downstream: bool) -> Response<Body> {
        let mut response = Response::builder()
            .header("cache-control", "no-store")
            .header("x-accel-buffering", "no")
            .header("access-control-allow-origin", "*");
        if downstream && !self.config.no_sse_header {
            response = response.header("content-type", "text/event-stream");
        }
        let mut response = response.body(body).unwrap();
        wire::padding::response(
            &self.config.padding,
            &self.config.x_padding_bytes,
            response.headers_mut(),
        )
        .expect("validated XHTTP padding settings");
        response
    }

    async fn dispatch(
        self: &Arc<Self>,
        request: &Request<()>,
        body: Reader,
    ) -> Result<(Body, bool), Rejection> {
        if !wire::has_matching_headers(&self.config, request.headers()) {
            log::debug!("XHTTP request rejected: headers do not match");
            return Err(StatusCode::NOT_FOUND.into());
        }
        let endpoints = request
            .extensions()
            .get::<Endpoints>()
            .copied()
            .unwrap_or_default();
        match wire::classify(&self.config, &self.path, request)? {
            Kind::Options => Ok((Body::Empty, false)),
            Kind::One => self.stream_one(body, endpoints).map_err(Into::into),
            Kind::Download(id) => self.download(id, endpoints).map_err(Into::into),
            Kind::Upload(id) => self.stream_upload(request, body, id).map_err(Into::into),
            Kind::Packet(id, sequence) => self.packet(request, body, id, sequence).await,
        }
    }

    async fn handle(self: &Arc<Self>, request: Request<()>, body: Reader) -> Response<Body> {
        let (body, downstream) = match self.dispatch(&request, body).await {
            Ok(result) => result,
            Err(error) => return Self::rejected(request, error),
        };
        let mut response = self.success_response(body, downstream);
        self.cors(&request, &mut response);
        response
    }
    fn rejected(request: Request<()>, error: Rejection) -> Response<Body> {
        match error {
            Rejection::Full => Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .extension(Refused)
                .body(Body::Empty)
                .unwrap(),
            Rejection::Status(status) => {
                if status != StatusCode::NOT_FOUND {
                    log::debug!("XHTTP request {} rejected: {status}", request.uri().path());
                }
                Response::builder()
                    .status(status)
                    .body(Body::Empty)
                    .unwrap()
            }
        }
    }
    fn cors(&self, request: &Request<()>, response: &mut Response<Body>) {
        if let Some(origin) = request
            .headers()
            .get("origin")
            .filter(|value| !value.is_empty())
        {
            response
                .headers_mut()
                .insert("access-control-allow-origin", origin.clone());
        }
        if self.uses_cookies() {
            response.headers_mut().insert(
                "access-control-allow-credentials",
                http::HeaderValue::from_static("true"),
            );
        }
        if request.method() == http::Method::OPTIONS {
            Self::preflight(request, response);
        }
    }
    fn uses_cookies(&self) -> bool {
        let metadata = self.config.metadata();
        metadata.session.placement == XhttpPlacement::Cookie
            || metadata.sequence.placement == XhttpPlacement::Cookie
            || self.config.uplink.uplink_data_placement == UplinkPlacement::Cookie
            || self.config.padding.x_padding_obfs_mode
                && self.config.padding.x_padding_placement == PaddingPlacement::Cookie
    }
    fn preflight(request: &Request<()>, response: &mut Response<Body>) {
        for (requested, allowed) in [
            (
                "access-control-request-method",
                "access-control-allow-methods",
            ),
            (
                "access-control-request-headers",
                "access-control-allow-headers",
            ),
        ] {
            response.headers_mut().insert(
                allowed,
                request
                    .headers()
                    .get(requested)
                    .filter(|value| !value.is_empty())
                    .cloned()
                    .unwrap_or(http::HeaderValue::from_static("*")),
            );
        }
    }
}
