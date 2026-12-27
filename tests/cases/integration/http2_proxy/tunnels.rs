use super::*;

pub(super) fn tls_config() -> rustls::ServerConfig {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut tls_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
    tls_config.alpn_protocols = vec![b"h2".to_vec()];
    tls_config
}

pub(super) async fn echo_h2(
    request: http::Request<h2::RecvStream>,
    mut send: h2::SendStream<bytes::Bytes>,
) -> io::Result<()> {
    let mut receive = request.into_body();
    let mut payload = Vec::new();
    while let Some(data) = receive.data().await {
        let data = data.map_err(io::Error::other)?;
        receive
            .flow_control()
            .release_capacity(data.len())
            .map_err(io::Error::other)?;
        payload.extend_from_slice(&data);
    }
    send.send_data(payload.into(), true)
        .map_err(io::Error::other)
}

pub(super) fn serve_h2(
    (request, mut respond): (
        http::Request<h2::RecvStream>,
        h2::server::SendResponse<bytes::Bytes>,
    ),
    tasks: &mut Tasks,
) -> io::Result<()> {
    assert_eq!(request.method(), http::Method::CONNECT);
    assert_eq!(request.version(), http::Version::HTTP_2);
    assert_eq!(request.uri().authority().unwrap(), "example.test:443");
    assert_eq!(
        request.headers()["proxy-authorization"],
        "Basic dXNlcjpwYXNz"
    );
    let send = respond
        .send_response(http::Response::new(()), false)
        .map_err(io::Error::other)?;
    tasks.spawn(echo_h2(request, send));
    Ok(())
}

pub(super) async fn carrier(
    listener: TcpListener,
    tls_config: rustls::ServerConfig,
    done: tokio::sync::oneshot::Receiver<()>,
) -> io::Result<()> {
    let (socket, _) = listener.accept().await?;
    let tls = tokio_rustls::TlsAcceptor::from(Arc::new(tls_config))
        .accept(socket)
        .await?;
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let mut connection = h2::server::handshake(tls).await.map_err(io::Error::other)?;
    let mut tasks = tokio::task::JoinSet::new();
    let requests = accept_tunnels(&listener, &mut connection, &mut tasks, done).await?;
    while let Some(task) = tasks.join_next().await {
        task.unwrap()?;
    }
    assert_eq!(requests, 3);
    Ok::<_, io::Error>(())
}

pub(super) async fn open_tunnels(
    entry: u16,
    finished: tokio::sync::oneshot::Sender<()>,
) -> io::Result<()> {
    let first = support::connect(entry, "example.test:443").await?;
    let (second, third) = tokio::try_join!(
        support::connect(entry, "example.test:443"),
        support::connect(entry, "example.test:443"),
    )?;
    tokio::try_join!(
        support::exchange(first),
        support::exchange(second),
        support::exchange(third)
    )?;
    finished.send(()).unwrap();
    Ok::<_, io::Error>(())
}

pub(super) async fn origin(
    origin: tokio::net::TcpListener,
    version: &str,
    response: &[u8],
) -> io::Result<()> {
    let (mut stream, _) = origin.accept().await?;
    let expected = format!(
        "POST /path?q=1 {version}\r\nHost: example.com\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody"
    );
    let mut received = vec![0; expected.len()];
    stream.read_exact(&mut received).await?;
    assert_eq!(received, expected.as_bytes());
    assert_eq!(stream.read(&mut [0]).await?, 0);
    stream.write_all(response).await?;
    stream.shutdown().await
}

pub(super) async fn forward(
    entry: u16,
    version: &str,
    origin_port: u16,
    response: &[u8],
) -> io::Result<()> {
    let mut stream = TcpStream::connect(("127.0.0.1", entry)).await?;
    let request = format!(
        "POST http://127.0.0.1:{origin_port}/path?q=1 {version}\r\nHost: example.com\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\nContent-Length: 4\r\nProxy-Connection: keep-alive\r\nConnection: keep-alive\r\n\r\nbody"
    );
    stream.write_all(request.as_bytes()).await?;
    stream.shutdown().await?;
    let mut received = Vec::new();
    stream.read_to_end(&mut received).await?;
    assert_eq!(received, response);
    Ok::<_, io::Error>(())
}

pub(super) async fn check_legacy(listener: &str, auth: bool, echo_port: u16) -> io::Result<()> {
    let mut ports = PortHelper::new();
    let (_, entry) = ports.get_localhost_listener_port();
    let mut protocol = json!({"type": listener});
    if auth {
        protocol["username"] = json!("user");
        protocol["password"] = json!("pass");
    }
    let config = json!([{"address": format!("0.0.0.0:{entry}"), "protocol": protocol}]);
    let _blazecore = start_blazecore_server(&serde_json::to_string(&config).unwrap())?;
    ports.wait_for_all_ports().await?;
    for version in ["HTTP/1.0", "HTTP/1.1"] {
        forward_legacy(entry, version).await?;
    }
    if listener == "mixed" {
        mixed_socks(entry, auth, echo_port).await?;
    }
    Ok(())
}

pub(super) async fn forward_legacy(entry: u16, version: &str) -> io::Result<()> {
    let listener = TcpListener::bind("0.0.0.0:0").await?;
    let origin_port = listener.local_addr()?.port();
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody";
    let server = origin(listener, version, response);
    let client = forward(entry, version, origin_port, response);
    tokio::try_join!(server, client)?;
    Ok(())
}

async fn negotiate_socks(stream: &mut TcpStream, auth: bool) -> io::Result<()> {
    let method = if auth { 2 } else { 0 };
    stream.write_all(&[5, 1, method]).await?;
    let mut response = [0; 2];
    stream.read_exact(&mut response).await?;
    assert_eq!(response, [5, method]);
    if auth {
        stream.write_all(b"\x01\x04user\x04pass").await?;
        stream.read_exact(&mut response).await?;
        assert_eq!(response, [1, 0]);
    }
    Ok(())
}

pub(super) async fn mixed_socks(entry: u16, auth: bool, echo_port: u16) -> io::Result<()> {
    let mut stream = TcpStream::connect(("127.0.0.1", entry)).await?;
    negotiate_socks(&mut stream, auth).await?;
    let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&echo_port.to_be_bytes());
    stream.write_all(&request).await?;
    let mut response = [0; 10];
    stream.read_exact(&mut response).await?;
    assert_eq!(&response[..4], &[5, 0, 0, 1]);
    support::exchange(stream).await?;
    Ok(())
}

type H2Connection =
    h2::server::Connection<tokio_rustls::server::TlsStream<TcpStream>, bytes::Bytes>;
async fn accept_tunnels(
    listener: &TcpListener,
    connection: &mut H2Connection,
    tasks: &mut Tasks,
    mut done: tokio::sync::oneshot::Receiver<()>,
) -> io::Result<usize> {
    let mut requests = 0;
    loop {
        tokio::select! {
            _incoming = connection.accept() => {
                let tunnel = _incoming.expect("carrier closed before tunnels finished").map_err(io::Error::other)?;
                requests += 1;
                serve_h2(tunnel, tasks)?;
            }
            _extra = listener.accept() => {
                _extra?;
                panic!("warm HTTP/2 tunnel opened another TCP connection");
            }
            _task = tasks.join_next(), if !tasks.is_empty() => { _task.unwrap().unwrap()?; }
            _result = &mut done => { _result.unwrap(); break; }
        }
    }
    Ok(requests)
}
