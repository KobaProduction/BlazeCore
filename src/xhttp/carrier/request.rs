use super::*;
use crate::xhttp::h3::{Bidi, Opener, Recv};
type H1Sender = tokio::sync::Mutex<hyper::client::conn::http1::SendRequest<Body>>;
type H3Request = h3::client::RequestStream<Bidi, Bytes>;
type H3Send = h3::client::RequestStream<crate::xhttp::h3::Send, Bytes>;
type H3Receive = h3::client::RequestStream<Recv, Bytes>;
struct Exchange<'a> {
    carrier: &'a Arc<Carrier>,
    writer: Writer,
    reader: Reader,
    tasks: &'a Tasks,
    timeouts: Timeouts,
    upload: Option<Upload>,
    watch: Option<UploadWatch>,
}
impl Carrier {
    pub async fn request_reserved(
        self: &Arc<Self>,
        mut request: Request<Body>,
        memory: Memory,
        tasks: &Tasks,
        reserved: Reserved,
    ) -> io::Result<Response<Reader>> {
        let (writer, reader) = pipe(memory);
        let Reserved {
            timeouts,
            reservation,
        } = reserved;
        let (upload, watch) = tracking(&mut request, timeouts);
        let exchange = Exchange {
            carrier: self,
            writer,
            reader,
            tasks,
            timeouts,
            upload,
            watch,
        };
        exchange.request(request, reservation).await
    }
}
fn tracking(
    request: &mut Request<Body>,
    timeouts: Timeouts,
) -> (Option<Upload>, Option<UploadWatch>) {
    match timeouts.upload_idle {
        Some(_) => {
            let (mut upload, watch) = Upload::channel();
            upload.written = request.extensions_mut().remove::<UploadSignal>();
            (Some(upload), Some(watch))
        }
        None => (None, None),
    }
}
impl Exchange<'_> {
    async fn request(
        self,
        request: Request<Body>,
        reservation: Reservation,
    ) -> io::Result<Response<Reader>> {
        match &self.carrier.sender {
            Sender::Browser(bridge) => self.browser_request(bridge, request).await,
            Sender::H1(sender) => self.h1(sender, request).await,
            Sender::H2 { sender, errors, .. } => self.h2(sender, errors, request).await,
            Sender::H3 {
                sender,
                opener,
                headers,
            } => {
                self.h3(
                    request,
                    QuicHeaders::new(sender, opener, headers),
                    reservation,
                )
                .await
            }
        }
    }
    async fn h1(self, sender: &H1Sender, request: Request<Body>) -> io::Result<Response<Reader>> {
        let carrier = self.carrier;
        let tasks = self.tasks;
        let request = h1_request(request, self.upload)?;
        let tracking = (self.watch, &tasks.cancel);
        let response = h1_response(carrier, sender, request, self.timeouts, tracking).await?;
        let writer = self.writer;
        let reader = self.reader;
        if connection_close(response.headers()) {
            carrier.retired.store(true, Ordering::Relaxed);
        }
        let (parts, incoming) = response.into_parts();
        let carrier = carrier.clone();
        tasks.spawn(async move {
            let _carrier = carrier;
            receive_hyper(incoming, writer, None).await;
        });
        Ok(Response::from_parts(parts, reader))
    }
    async fn h2(
        mut self,
        sender: &h2::client::SendRequest<Bytes>,
        errors: &TransportErrors,
        mut request: Request<Body>,
    ) -> io::Result<Response<Reader>> {
        let receive_guard = request.extensions_mut().remove::<ReceiveGuard>();
        let (parts, body) = request.into_parts();
        let empty = hyper::body::Body::is_end_stream(&body);
        let (response, send) = h2_headers(sender, errors, parts, empty, self.timeouts).await?;
        let request_cancel = self.tasks.cancel.child_token();
        let guard = request_cancel.clone().drop_guard();
        if !empty {
            self.h2_upload(body, send, errors, request_cancel);
        } else if let Some(upload) = &mut self.upload {
            upload.finish();
        }
        let response = self.h2_response(response, errors).await?;
        guard.disarm();
        Ok(self.h2_body(response, errors, receive_guard))
    }
    fn h2_upload(
        &mut self,
        body: Body,
        mut send: h2::SendStream<Bytes>,
        errors: &TransportErrors,
        request_cancel: CancellationToken,
    ) {
        let carrier = self.carrier.clone();
        let cancel = self.tasks.cancel.clone();
        let upload = self.upload.take();
        let errors = errors.clone();
        let streaming = matches!(&body, Body::Stream { .. });
        self.tasks.spawn(async move {
            let _carrier = carrier;
            let result = tokio::select! {
                biased;
                _ = request_cancel.cancelled() => {
                    Err(H2SendError::Local(io::ErrorKind::ConnectionAborted.into()))
                }
                _result = send_h2_tracked(body, &mut send, upload, &errors) => _result,
            };
            if let Err(error) = result {
                h2_failure(error, &mut send, streaming, cancel);
            }
        });
    }
    async fn h2_response(
        &mut self,
        response: h2::client::ResponseFuture,
        errors: &TransportErrors,
    ) -> io::Result<Response<h2::RecvStream>> {
        let timeouts = self.timeouts;
        let carrier = self.carrier;
        timeouts
            .response(
                async { response.await.map_err(|error| errors.map(error)) },
                self.watch.take(),
                &self.tasks.cancel,
            )
            .await
            .map_err(|error| carrier.terminal_error().unwrap_or(error))
            .inspect_err(|error| {
                if timeouts.upload_idle.is_none() && error.kind() == io::ErrorKind::TimedOut {
                    carrier.retired.store(true, Ordering::Relaxed);
                }
            })
    }
    fn h2_body(
        self,
        response: Response<h2::RecvStream>,
        errors: &TransportErrors,
        receive_guard: Option<ReceiveGuard>,
    ) -> Response<Reader> {
        let Self {
            carrier,
            writer,
            reader,
            tasks,
            ..
        } = self;
        let (parts, incoming) = response.into_parts();
        let incoming = H2Body {
            stream: incoming,
            in_flight: 0,
            _guard: receive_guard,
        };
        let carrier = carrier.clone();
        let errors = errors.clone();
        tasks.spawn(async move {
            let _carrier = carrier;
            receive_h2_with_errors(incoming, writer, &errors).await;
        });
        Response::from_parts(parts, reader)
    }

    async fn h3(
        self,
        request: Request<Body>,
        headers: QuicHeaders<'_>,
        reservation: Reservation,
    ) -> io::Result<Response<Reader>> {
        let (parts, body) = request.into_parts();
        let stream = headers
            .request(parts, reservation, self.carrier, self.timeouts)
            .await?;
        let (send, mut receive) = stream.split();
        let request_cancel = self.tasks.cancel.child_token();
        let guard = request_cancel.clone().drop_guard();
        let tasks = UploadTasks::new(self.carrier.clone(), self.tasks);
        self.tasks
            .spawn(h3_upload(tasks, request_cancel, body, send, self.upload));
        let response =
            h3_response(&mut receive, self.timeouts, self.watch, &self.tasks.cancel).await?;
        guard.disarm();
        self.tasks
            .spawn(h3_download(self.carrier.clone(), receive, self.writer));
        Ok(response.map(|_| self.reader))
    }
}
mod browser;
async fn h3_response(
    receive: &mut H3Receive,
    timeouts: Timeouts,
    watch: Option<UploadWatch>,
    cancel: &CancellationToken,
) -> io::Result<Response<()>> {
    timeouts
        .response(
            async { receive.recv_response().await.map_err(io::Error::other) },
            watch,
            cancel,
        )
        .await
}

fn h1_request(mut request: Request<Body>, mut upload: Option<Upload>) -> io::Result<Request<Body>> {
    if let Some(upload) = upload.take() {
        request = request.map(|body| body.track_h1(upload));
    }
    let authority = request
        .uri()
        .authority()
        .ok_or_else(|| io::Error::other("missing XHTTP authority"))?
        .to_string();
    request
        .headers_mut()
        .insert("host", authority.parse().map_err(io::Error::other)?);
    *request.uri_mut() = request
        .uri()
        .path_and_query()
        .unwrap()
        .as_str()
        .parse()
        .map_err(io::Error::other)?;
    Ok(request)
}
async fn h1_response(
    carrier: &Carrier,
    sender: &H1Sender,
    request: Request<Body>,
    timeouts: Timeouts,
    (watch, cancel): (Option<UploadWatch>, &CancellationToken),
) -> io::Result<Response<hyper::body::Incoming>> {
    let (future, guard) = tokio::time::timeout(timeouts.headers, async {
        let mut sender = sender.lock().await;
        sender.ready().await.map_err(io::Error::other)?;
        // A cancelled partial H1 request cannot leave a reusable connection behind.
        let guard = carrier._tasks.cancel.clone().drop_guard();
        Ok::<_, io::Error>((sender.send_request(request), guard))
    })
    .await??;
    let response = timeouts
        .response(
            async { future.await.map_err(io::Error::other) },
            watch,
            cancel,
        )
        .await?;
    guard.disarm();
    Ok(response)
}
fn connection_close(headers: &http::HeaderMap) -> bool {
    headers
        .get_all(http::header::CONNECTION)
        .iter()
        .any(|value| {
            value.to_str().is_ok_and(|value| {
                value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("close"))
            })
        })
}
async fn h2_headers(
    sender: &h2::client::SendRequest<Bytes>,
    errors: &TransportErrors,
    parts: http::request::Parts,
    empty: bool,
    timeouts: Timeouts,
) -> io::Result<(h2::client::ResponseFuture, h2::SendStream<Bytes>)> {
    let mut sender = tokio::time::timeout(timeouts.headers, sender.clone().ready())
        .await?
        .map_err(|error| errors.map(error))?;
    sender
        .send_request(Request::from_parts(parts, ()), empty)
        .map_err(|error| errors.map(error))
}
fn h2_failure(
    error: H2SendError,
    send: &mut h2::SendStream<Bytes>,
    streaming: bool,
    cancel: CancellationToken,
) {
    // RFC 9113 section 8.1 allows an early response followed by NO_ERROR.
    // Drain the response; its END_STREAM, not this reset, establishes EOF.
    if streaming && error.peer_sent_no_error(send) {
        return;
    }
    let error = error.into_io();
    log::debug!("XHTTP H2 upload failed: {error}");
    send.send_reset(h2::Reason::CANCEL);
    cancel.cancel();
}
struct QuicHeaders<'a> {
    sender: H3Sender,
    opener: &'a Opener,
    headers: &'a tokio::sync::Mutex<()>,
}
impl<'a> QuicHeaders<'a> {
    fn new(sender: &H3Sender, opener: &'a Opener, headers: &'a tokio::sync::Mutex<()>) -> Self {
        Self {
            sender: sender.clone(),
            opener,
            headers,
        }
    }
    async fn request(
        mut self,
        parts: http::request::Parts,
        reservation: Reservation,
        carrier: &Carrier,
        timeouts: Timeouts,
    ) -> io::Result<H3Request> {
        tokio::time::timeout(timeouts.headers, async {
            let _lock = self.headers.lock().await;
            let _handoff = self.opener.install(reservation.0.unwrap());
            self.sender
                .send_request(Request::from_parts(parts, ()))
                .await
        })
        .await
        .map_err(|error| {
            carrier.retired.store(true, Ordering::Relaxed);
            io::Error::from(error)
        })?
        .map_err(|error| {
            carrier.retired.store(true, Ordering::Relaxed);
            io::Error::other(error)
        })
    }
}
struct UploadTasks {
    _carrier: Arc<Carrier>,
    cancel: CancellationToken,
}
impl UploadTasks {
    fn new(carrier: Arc<Carrier>, tasks: &Tasks) -> Self {
        Self {
            _carrier: carrier,
            cancel: tasks.cancel.clone(),
        }
    }
}
async fn h3_upload(
    tasks: UploadTasks,
    request_cancel: CancellationToken,
    mut body: Body,
    mut send: H3Send,
    mut sending: Option<Upload>,
) {
    let cancel = tasks.cancel;
    let result = tokio::select! {
        biased;
        _ = request_cancel.cancelled() => Err(io::ErrorKind::ConnectionAborted.into()),
        _result = send_h3(&mut body, &mut send, &mut sending) => _result,
    };
    if let Err(error) = result {
        log::debug!("XHTTP H3 upload failed: {error}");
        send.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
        cancel.cancel();
    }
}
async fn h3_download(_carrier: Arc<Carrier>, mut receive: H3Receive, mut writer: Writer) {
    let result = read_h3(&mut receive, &mut writer).await;
    if let Err(error) = result {
        receive.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
        writer.fail(error).await;
    }
}
async fn read_h3(receive: &mut H3Receive, writer: &mut Writer) -> io::Result<()> {
    while let Some(mut data) = receive.recv_data().await.map_err(io::Error::other)? {
        while data.has_remaining() {
            writer.write_all(data.chunk()).await?;
            let len = data.chunk().len();
            data.advance(len);
        }
    }
    writer.shutdown().await
}
async fn send_h3(
    body: &mut Body,
    send: &mut H3Send,
    upload: &mut Option<Upload>,
) -> io::Result<()> {
    loop {
        let frame = next_h3(body, send).await?;
        let Some(frame) = frame else {
            break;
        };
        if let Ok(data) = frame?.into_data() {
            let nonempty = !data.is_empty();
            send.send_data(data).await.map_err(io::Error::other)?;
            if nonempty && let Some(upload) = upload.as_ref() {
                upload.activity.touch();
            }
        }
    }
    send.finish().await.map_err(io::Error::other)?;
    if let Some(upload) = upload {
        upload.finish();
    }
    Ok(())
}
async fn next_h3(
    body: &mut Body,
    send: &mut H3Send,
) -> io::Result<Option<io::Result<hyper::body::Frame<Bytes>>>> {
    loop {
        match tokio::time::timeout(Duration::from_secs(10), body.frame()).await {
            Ok(frame) => return Ok(frame),
            Err(_) => {
                send.send_data(Bytes::new())
                    .await
                    .map_err(io::Error::other)?;
                continue;
            }
        };
    }
}
