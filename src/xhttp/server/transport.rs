use super::*;
use tokio::{task::JoinSet, time::Instant};
type H2Connection = h2::server::Connection<TimedIo, Bytes>;
type H2Response = h2::server::SendResponse<Bytes>;
type Incoming = hyper::body::Incoming;

#[async_trait]
impl TcpServerHandler for XhttpServer {
    async fn setup_server_stream(
        &self,
        mut stream: Box<dyn AsyncStream>,
    ) -> io::Result<TcpServerSetupResult> {
        let state = self.state.clone();
        let (h2, deadline, prefix) = state.version(&mut stream).await?;
        let stream = crate::prepend_stream::PrependStream::new(stream, Some(Box::new(prefix)));
        Ok(TcpServerSetupResult::Session(Box::pin(async move {
            let result = if h2 {
                state.serve_h2(Box::new(stream), deadline).await
            } else {
                state.serve_h1(Box::new(stream), deadline).await
            };
            if let Err(error) = result {
                log::debug!("XHTTP carrier ended: {error}");
            }
        })))
    }
}

impl State {
    async fn version(
        &self,
        stream: &mut Box<dyn AsyncStream>,
    ) -> io::Result<(bool, Instant, [u8; 3])> {
        let state = self;
        let version = state.config.http_version;
        if version == XhttpVersion::H3 {
            return Err(io::Error::other("H3 requires a QUIC listener"));
        }
        let mut prefix = [0; 3];
        let deadline = tokio::time::Instant::now()
            + Duration::from_secs(state.config.limits.setup_timeout_secs.min(4));
        tokio::time::timeout_at(deadline, stream.read_exact(&mut prefix)).await??;
        let h2 = &prefix == b"PRI";
        if (version == XhttpVersion::H1 && h2) || (version == XhttpVersion::H2 && !h2) {
            return Err(io::Error::other("unexpected XHTTP version"));
        }
        Ok((h2, deadline, prefix))
    }
    pub(super) fn request_permit(&self, requests: &mut JoinSet<()>) -> Option<BudgetPermit> {
        while requests.try_join_next().is_some() {}
        if requests.len()
            >= self
                .config
                .limits
                .request_limit_with(self.resources.limits())
        {
            return None;
        }
        self.requests.acquire(1)
    }
    pub(super) fn streaming_upload(&self, request: &Request<()>) -> bool {
        matches!(
            wire::classify(&self.config, &self.path, request),
            Ok(Kind::One | Kind::Upload(_))
        )
    }
    pub(super) async fn serve_h1(
        self: Arc<Self>,
        stream: Box<dyn AsyncStream>,
        deadline: tokio::time::Instant,
    ) -> io::Result<()> {
        let endpoints = Endpoints::from_stream(stream.as_ref());
        let header_limit = self.config.header_limit();
        let first_header = Arc::new(Notify::new());
        let received_header = first_header.clone();
        let service = hyper::service::service_fn(move |request: Request<hyper::body::Incoming>| {
            received_header.notify_one();
            self.clone().h1_request(request, endpoints)
        });
        let builder = h1_builder(header_limit);
        let connection = builder.serve_connection(hyper_util::rt::TokioIo::new(stream), service);
        tokio::pin!(connection);
        tokio::select! {
            _result = &mut connection => return _result.map_err(io::Error::other),
            _result = tokio::time::timeout_at(deadline, first_header.notified()) => { _result?; }
        }
        connection.await.map_err(io::Error::other)
    }

    pub(super) async fn h1_request(
        self: Arc<Self>,
        request: Request<Incoming>,
        endpoints: Endpoints,
    ) -> io::Result<Response<Body>> {
        let Some(request_permit) = self.requests.acquire(1) else {
            return Ok(h1_refused());
        };
        let (request, body) = split_request(request, endpoints);
        let streaming_upload = self.streaming_upload(&request);
        let (tasks, reader, eof) = self.h1_upload(body);
        let response = self.handle(request, reader).await;
        let mut response = response.map(|body| body.with_guard(request_permit));
        if streaming_upload && response.status() == StatusCode::OK {
            return Ok::<_, io::Error>(response.map(|body| body.with_guard(tasks)));
        }
        if !eof.is_cancelled() {
            response
                .headers_mut()
                .insert("connection", http::HeaderValue::from_static("close"));
        }
        Ok(response)
    }
    fn h1_upload(&self, body: Incoming) -> (Arc<Tasks>, Reader, CancellationToken) {
        let state = self;
        let (writer, mut reader) = pipe(state.new_memory());
        let ready = reader.defer();
        let tasks = Arc::new(Tasks::new());
        let eof = CancellationToken::new();
        if hyper::body::Body::is_end_stream(&body) {
            eof.cancel();
        }
        let received = eof.clone();
        tasks.spawn(async move {
            if ready.await.is_ok() {
                carrier::receive_hyper(body, writer, Some(received)).await;
            }
        });
        (tasks, reader, eof)
    }
    pub(super) async fn serve_h2(
        self: Arc<Self>,
        stream: Box<dyn AsyncStream>,
        deadline: tokio::time::Instant,
    ) -> io::Result<()> {
        let endpoints = Endpoints::from_stream(stream.as_ref());
        let (mut connection, idle) = self.h2_connection(stream, deadline).await?;
        let ping = idle.as_ref().and_then(|_| connection.ping_pong());
        let health = IdlePing::run(idle, ping);
        tokio::pin!(health);
        let mut requests = tokio::task::JoinSet::new();
        loop {
            let request = tokio::select! {
                _request = connection.accept() => _request,
                _result = &mut health => return _result,
                _ = requests.join_next(), if !requests.is_empty() => continue,
            };
            let Some(request) = request else {
                return Ok(());
            };
            let (request, respond) = request.map_err(io::Error::other)?;
            self.accept_h2(&mut requests, request, respond, endpoints);
        }
    }
    fn accept_h2(
        self: &Arc<Self>,
        requests: &mut JoinSet<()>,
        request: Request<h2::RecvStream>,
        mut respond: H2Response,
        endpoints: Endpoints,
    ) {
        let Some(request_permit) = self.request_permit(requests) else {
            respond.send_reset(h2::Reason::REFUSED_STREAM);
            return;
        };
        requests.spawn(
            self.clone()
                .serve_h2_request(request, respond, endpoints, request_permit),
        );
    }
    fn h2_builder(&self) -> h2::server::Builder {
        let (stream_window, connection_window) = self.config.limits.h2_windows();
        let max_requests = self
            .config
            .limits
            .request_limit_with(self.resources.limits()) as u32;
        let mut builder = h2::server::Builder::new();
        builder
            .max_header_list_size(self.config.header_limit().min(u32::MAX as usize) as u32)
            .max_concurrent_streams(max_requests)
            .initial_window_size(stream_window)
            .initial_connection_window_size(connection_window)
            .max_encoder_header_table_size(4096);
        if let Some(h2) = &self.config.h2_params {
            h2.apply(
                &mut builder,
                max_requests,
                (stream_window, connection_window),
            );
        }
        builder
    }
    fn prohibited_cipher(&self, stream: &dyn AsyncStream) -> bool {
        !self
            .config
            .h2_params
            .as_ref()
            .is_some_and(|params| params.permit_prohibited_cipher_suites)
            && stream
                .tls_cipher_suite()
                .is_some_and(|suite| !crate::xhttp::h2_io::permits_cipher(suite))
    }
    async fn h2_connection(
        &self,
        stream: Box<dyn AsyncStream>,
        deadline: tokio::time::Instant,
    ) -> io::Result<(H2Connection, Option<IdlePing>)> {
        let builder = self.h2_builder();
        let h2_params = self.config.h2_params.as_ref();
        let prohibited_cipher = self.prohibited_cipher(stream.as_ref());
        let (stream, idle) = TimedIo::new(
            stream,
            h2_params.and_then(|params| params.ping_schedule()),
            h2_params.and_then(|params| params.write_timeout()),
        );
        let connection = tokio::time::timeout_at(deadline, builder.handshake(stream))
            .await?
            .map_err(io::Error::other)?;
        if prohibited_cipher {
            return reject_cipher(connection, deadline).await;
        }
        Ok((connection, idle))
    }

    pub(super) async fn serve_h2_request(
        self: Arc<Self>,
        request: Request<h2::RecvStream>,
        mut respond: h2::server::SendResponse<Bytes>,
        endpoints: Endpoints,
        request_permit: BudgetPermit,
    ) {
        let state = self;
        let _request_permit = request_permit;
        let (request, body) = split_request(request, endpoints);
        let streaming_upload = state.streaming_upload(&request);
        let tasks = Tasks::new();
        let (reader, upload_closed) = state.h2_upload(body, &tasks);
        let Some(response) = state.h2_dispatch(request, reader, &mut respond).await else {
            return;
        };
        if Self::send_h2(response, respond, streaming_upload).await {
            tokio::select! {
                _ = tasks.wait() => {},
                _ = upload_closed => {},
            }
        }
    }
    async fn send_h2(
        response: Response<Body>,
        mut respond: H2Response,
        streaming_upload: bool,
    ) -> bool {
        if response.extensions().get::<Refused>().is_some() {
            respond.send_reset(h2::Reason::REFUSED_STREAM);
            return false;
        }
        let keep_upload = streaming_upload && response.status() == StatusCode::OK;
        let (parts, body) = response.into_parts();
        let Ok(send) = respond.send_response(Response::from_parts(parts, ()), false) else {
            return false;
        };
        carrier::send_h2(body, send).await.is_ok() && keep_upload
    }
    async fn h2_dispatch(
        self: &Arc<Self>,
        mut request: Request<()>,
        reader: Reader,
        respond: &mut H2Response,
    ) -> Option<Response<Body>> {
        let state = self;
        let reset = CancellationToken::new();
        request.extensions_mut().insert(RequestReset(reset.clone()));
        let handle = state.handle(request, reader);
        tokio::pin!(handle);
        // Poll the reset first so a packet whose admission becomes ready in the same
        // wakeup sees RequestReset and withdraws instead of closing its session.
        let response = tokio::select! {
                    biased;
                    _ = futures::future::poll_fn(|cx| respond.poll_reset(cx)) => {
                        reset.cancel();
                        let _ = handle.await;
        return None;
                    },
                    _response = &mut handle => _response,
                };
        Some(response)
    }
    fn h2_upload(
        &self,
        body: h2::RecvStream,
        tasks: &Tasks,
    ) -> (Reader, futures::future::BoxFuture<'static, ()>) {
        let state = self;
        let (writer, mut reader) = pipe(state.new_memory());
        let ready = reader.defer();
        let upload_closed: futures::future::BoxFuture<'static, ()> = Box::pin(writer.closed());
        tasks.spawn(async move {
            if ready.await.is_ok() {
                carrier::receive_h2(body, writer).await;
            }
        });
        (reader, upload_closed)
    }
}
async fn reject_cipher(
    mut connection: H2Connection,
    deadline: Instant,
) -> io::Result<(H2Connection, Option<IdlePing>)> {
    connection.abrupt_shutdown(h2::Reason::INADEQUATE_SECURITY);
    tokio::time::timeout_at(
        deadline,
        futures::future::poll_fn(|cx| connection.poll_closed(cx)),
    )
    .await?
    .map_err(io::Error::other)?;
    Err(io::Error::other("XHTTP H2 prohibited TLS cipher suite"))
}
fn split_request<B>(request: Request<B>, endpoints: Endpoints) -> (Request<()>, B) {
    let (parts, body) = request.into_parts();
    let mut request = Request::from_parts(parts, ());
    request.extensions_mut().insert(endpoints);
    (request, body)
}
fn h1_refused() -> Response<Body> {
    Response::builder()
        .status(StatusCode::SERVICE_UNAVAILABLE)
        .header("connection", "close")
        .body(Body::Empty)
        .unwrap()
}
fn h1_builder(header_limit: usize) -> hyper::server::conn::http1::Builder {
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .max_buf_size(header_limit.max(8192))
        .timer(hyper_util::rt::TokioTimer::new())
        // Hyper starts this timer while idle, not at the first header byte.
        .header_read_timeout(None);
    builder
}
