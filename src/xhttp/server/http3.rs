use super::*;
use crate::xhttp::h3::{Bidi, Connection, Recv, Send};
type H3Send = h3::server::RequestStream<Send, Bytes>;
type H3Recv = h3::server::RequestStream<Recv, Bytes>;
type H3Stream = h3::server::RequestStream<Bidi, Bytes>;
impl XhttpServer {
    pub async fn serve_h3(&self, connection: quinn::Connection) -> io::Result<()> {
        let peer = connection.remote_address();
        let mut driver = self.driver(connection).await?;
        let mut requests = tokio::task::JoinSet::new();
        loop {
            let Some(resolver) = tokio::select!(
                _result = driver.accept() => _result.map_err(io::Error::other)?,
                _ = requests.join_next(), if !requests.is_empty() => continue,
            ) else {
                return Ok(());
            };
            if let Some(permit) = self.state.request_permit(&mut requests) {
                let state = self.state.clone();
                requests.spawn(async move {
                    let request = resolver.resolve_request();
                    state.resolve_h3(request, peer, permit).await
                });
            }
        }
    }
    async fn driver(
        &self,
        connection: quinn::Connection,
    ) -> io::Result<h3::server::Connection<Connection, Bytes>> {
        h3::server::builder()
            .max_field_section_size(self.state.config.header_limit() as u64)
            .build(Connection::new(connection))
            .await
            .map_err(io::Error::other)
    }
}
impl State {
    async fn resolve_h3<E>(
        self: Arc<Self>,
        request: impl std::future::Future<Output = Result<(Request<()>, H3Stream), E>>,
        peer: std::net::SocketAddr,
        _permit: BudgetPermit,
    ) {
        let state = self;
        let Ok(Ok((mut request, stream))) = tokio::time::timeout(
            Duration::from_secs(state.config.limits.setup_timeout_secs),
            request,
        )
        .await
        else {
            return;
        };
        request.extensions_mut().insert(Endpoints {
            peer: Some(peer),
            local: None,
        });
        state.h3_request(request, stream).await;
    }
    async fn h3_request(self: &Arc<Self>, request: Request<()>, stream: H3Stream) {
        let (mut send, receive) = stream.split();
        let workers = Tasks::new();
        let peer_reset = CancellationToken::new();
        let (reader, upload_closed) = self.h3_upload(receive, &workers, peer_reset.clone());
        let streaming_upload = self.streaming_upload(&request);
        let response = self.handle(request, reader).await;
        let keep_upload = streaming_upload && response.status() == StatusCode::OK;
        if peer_reset.is_cancelled() || send_response(&mut send, response).await.is_err() {
            send.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
        } else if keep_upload {
            tokio::select! {
                _ = workers.wait() => {},
                _ = upload_closed => {},
            }
        }
    }
    fn h3_upload(
        &self,
        mut receive: H3Recv,
        workers: &Tasks,
        receive_reset: CancellationToken,
    ) -> (Reader, futures::future::BoxFuture<'static, ()>) {
        let (writer, mut reader) = pipe(self.new_memory());
        let ready = reader.defer();
        let upload_closed: futures::future::BoxFuture<'static, ()> = Box::pin(writer.closed());
        workers.spawn(async move {
            if ready.await.is_err() {
                return;
            }
            receive_body(&mut receive, writer, receive_reset).await;
        });
        (reader, upload_closed)
    }
}
async fn receive_body(receive: &mut H3Recv, mut writer: Writer, reset: CancellationToken) {
    if let Err(error) = read_body(receive, &mut writer, reset).await {
        receive.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
        writer.fail(error).await;
    }
}
async fn read_body(
    receive: &mut H3Recv,
    writer: &mut Writer,
    receive_reset: CancellationToken,
) -> io::Result<()> {
    while let Some(mut data) = receive.recv_data().await.map_err(|error| {
        if matches!(error, h3::error::StreamError::RemoteTerminate { .. }) {
            receive_reset.cancel();
        }
        io::Error::other(error)
    })? {
        while data.has_remaining() {
            writer.write_all(data.chunk()).await?;
            let len = data.chunk().len();
            data.advance(len);
        }
    }
    writer.shutdown().await
}
async fn send_response(send: &mut H3Send, response: Response<Body>) -> io::Result<()> {
    let (parts, mut body) = response.into_parts();
    send.send_response(Response::from_parts(parts, ()))
        .await
        .map_err(io::Error::other)?;
    loop {
        let Some(frame) = next_frame(body.frame(), send).await? else {
            break;
        };
        if let Ok(data) = frame?.into_data() {
            send.send_data(data).await.map_err(io::Error::other)?;
        }
    }
    send.finish().await.map_err(io::Error::other)
}
async fn next_frame<T>(
    frame: impl std::future::Future<Output = Option<T>>,
    send: &mut H3Send,
) -> io::Result<Option<T>> {
    tokio::pin!(frame);
    loop {
        // h3 0.0.8 has no send-side cancellation waiter. An empty
        // DATA frame detects STOP_SENDING without changing the
        // inner byte stream or closing a shared QUIC connection.
        match tokio::time::timeout(Duration::from_secs(10), &mut frame).await {
            Ok(frame) => return Ok(frame),
            Err(_) => send
                .send_data(Bytes::new())
                .await
                .map_err(io::Error::other)?,
        }
    }
}
