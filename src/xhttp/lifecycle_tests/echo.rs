use super::*;
use tokio::net::TcpStream;
pub(super) async fn echo_peer(version: XhttpVersion, drain: bool) -> (SocketAddr, Tasks) {
    let (listener, address) = listen().await;
    let tasks = Tasks::new();
    tasks.spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            let (stream, _) = tokio::select! {
                _accepted = listener.accept() => _accepted.unwrap(),
                _ = connections.join_next(), if !connections.is_empty() => continue,
            };
            connections.spawn(serve(stream, version, drain));
        }
    });
    (address, tasks)
}
async fn serve(stream: TcpStream, version: XhttpVersion, drain: bool) {
    if version == XhttpVersion::H1 {
        let service = hyper::service::service_fn(h1);
        let _ = hyper::server::conn::http1::Builder::new()
            .half_close(true)
            .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
            .await;
    } else {
        h2_peer(stream, drain).await;
    }
}
async fn h1(request: Request<hyper::body::Incoming>) -> io::Result<Response<Body>> {
    let mut incoming = request.into_body();
    // Headers deliberately wait for the client's inner handshake.
    let first = incoming
        .frame()
        .await
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    let (mut write, read) = pipe(memory());
    let tasks = Arc::new(Tasks::new());
    tasks.spawn(async move {
        write.write_all(&first).await.unwrap();
        crate::xhttp::carrier::receive_hyper(incoming, write, None).await;
    });
    Ok::<_, io::Error>(Response::new(Body::stream(read).with_guard(tasks)))
}
async fn h2_peer(stream: TcpStream, drain: bool) {
    let mut connection = h2::server::handshake(stream).await.unwrap();
    let mut requests = tokio::task::JoinSet::new();
    loop {
        let request = tokio::select! {
            _request = connection.accept() => _request,
            _ = requests.join_next(), if !requests.is_empty() => continue,
        };
        let Some(Ok((request, respond))) = request else {
            break;
        };
        if drain {
            connection.graceful_shutdown();
        }
        requests.spawn(reflect(request.into_body(), respond));
    }
}
async fn reflect(mut incoming: h2::RecvStream, mut respond: Respond) {
    let Some(Ok(first)) = incoming.data().await else {
        return;
    };
    incoming
        .flow_control()
        .release_capacity(first.len())
        .unwrap();
    let Ok(mut send) = respond.send_response(Response::new(()), false) else {
        return;
    };
    if send.send_data(first, false).is_err() {
        return;
    }
    forward(incoming, send).await;
}
async fn forward(mut incoming: h2::RecvStream, mut send: h2::SendStream<Bytes>) {
    while let Some(Ok(data)) = incoming.data().await {
        incoming
            .flow_control()
            .release_capacity(data.len())
            .unwrap();
        if send.send_data(data, false).is_err() {
            return;
        }
    }
    let _ = send.send_data(Bytes::new(), true);
}
