use super::*;

pub(super) async fn endpoints() -> fixture::Result {
    let echo = start_tcp_stream_echo_server("127.0.0.1", 0).await?;
    let fixture = Fixture::new().await?;
    for (version, mode) in [
        ("plain", "packet-up"),
        ("plain", "stream-up"),
        ("h2", "packet-up"),
        ("h2", "stream-up"),
        ("reality", "auto"),
    ] {
        verify_endpoint(&fixture, echo.local_addr(), version, mode).await?;
    }
    Ok(())
}

pub(super) async fn shared_session() -> fixture::Result {
    let echo = start_tcp_stream_echo_server("127.0.0.1", 0).await?;
    let fixture = Fixture::new().await?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let download = listener.local_addr()?;
    let (pair, upload) = start_session(&fixture, download).await?;
    let (head, _) = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::try_join!(
            relay_download(listener, upload, true),
            exchange(pair.socks, echo.local_addr(), 1)
        )
    })
    .await??;
    assert!(head.unwrap().starts_with("GET "));
    Ok(())
}

async fn start_session(
    fixture: &Fixture,
    download: std::net::SocketAddr,
) -> fixture::Result<(fixture::Pair, SocketAddr)> {
    let (upload_address, upload_receiver) = tokio::sync::oneshot::channel();
    let pair = fixture
        .start_with_client_patch(
            fixture::Case {
                peer: Peer::Xray,
                blazecore_client: false,
                protocol: "vless",
                version: "plain",
                mode: "packet-up",
            },
            |config| configure_outbound(config, download, upload_address),
        )
        .await?;
    let upload = upload_receiver.await?;
    Ok((pair, upload))
}

pub(super) async fn quic() -> fixture::Result {
    let echo = start_tcp_stream_echo_server("127.0.0.1", 0).await?;
    let fixture = Fixture::new().await?;
    let download = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let download_address = download.local_addr()?;
    let settings = json!({"address": download_address});
    let (pair, upload) = start_download(&fixture, "h3", "packet-up", settings, false).await?;
    let (observed, observed_receiver) = tokio::sync::oneshot::channel();
    let relay = tokio::spawn(relay_quic_download(download, upload, observed));
    let result = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::try_join!(exchange(pair.socks, echo.local_addr(), 1), async {
            observed_receiver.await.map_err(std::io::Error::other)
        })
    })
    .await;
    relay.abort();
    result??;
    Ok(())
}

pub(super) async fn tls() -> fixture::Result {
    let echo = start_tcp_stream_echo_server("127.0.0.1", 0).await?;
    let fixture = Fixture::new().await?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let download = listener.local_addr()?;
    let settings = json!({
        "address": download, "http_version": "h2",
        "security": {"type": "tls", "verify": false, "sni_hostname": "localhost", "protocol": {"type": "noop"}},
    });
    let (pair, upload) = start_download(&fixture, "plain", "stream-up", settings, false).await?;
    let acceptor = fixture.download_tls_acceptor()?;
    let relay = relay_tls(listener, acceptor, upload);
    tokio::time::timeout(Duration::from_secs(30), async {
        tokio::try_join!(relay, exchange(pair.socks, echo.local_addr(), 4))
    })
    .await??;
    Ok(())
}

pub(super) async fn h3() -> fixture::Result {
    let echo = start_tcp_stream_echo_server("127.0.0.1", 0).await?;
    let fixture = Fixture::new().await?;
    let endpoint = fixture.download_quic_endpoint()?;
    let download = endpoint.local_addr()?;
    let settings = json!({
        "address": download, "http_version": "h3", "quic_settings": {"verify": false, "sni_hostname": "localhost"},
    });
    let (pair, upload) = start_download(&fixture, "plain", "packet-up", settings, false).await?;
    check_quic_relay(endpoint, upload, pair.socks, echo.local_addr()).await
}

async fn check_quic_relay(
    endpoint: quinn::Endpoint,
    upload: std::net::SocketAddr,
    socks: SocketAddr,
    echo: SocketAddr,
) -> fixture::Result {
    let mut relay = tokio::spawn(serve_h3_download(endpoint, upload));
    let result = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::select! {
            _result = &mut relay => {
                _result.map_err(std::io::Error::other)??;
                Err(std::io::Error::other("download relay ended before the VLESS exchange"))
            }
            _result = exchange(socks, echo, 4) => _result.map(|_| ()),
        }
    })
    .await;
    relay.abort();
    result??;
    Ok(())
}

async fn relay_download(
    listener: tokio::net::TcpListener,
    upload: SocketAddr,
    inspect: bool,
) -> std::io::Result<Option<String>> {
    let (mut socket, _) = listener.accept().await?;
    let mut target = tokio::net::TcpStream::connect(upload).await?;
    let head = if inspect {
        let head = download_request_head(&mut socket).await?;
        target.write_all(head.as_bytes()).await?;
        Some(head)
    } else {
        None
    };
    tokio::spawn(async move { tokio::io::copy_bidirectional(&mut socket, &mut target).await });
    Ok(head)
}

async fn download_request_head(socket: &mut tokio::net::TcpStream) -> std::io::Result<String> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() == 8192 {
            return Err(std::io::Error::other("XHTTP fixture header too long"));
        }
        head.push(socket.read_u8().await?);
    }
    String::from_utf8(head).map_err(std::io::Error::other)
}

async fn serve_h3_download(endpoint: quinn::Endpoint, upload: SocketAddr) -> std::io::Result<()> {
    let mut h3 = accept_download(&endpoint).await?;
    let resolver = h3
        .accept()
        .await
        .map_err(Error::other)?
        .ok_or_else(|| Error::other("missing H3 download"))?;
    let (mut request, downstream) = resolver.resolve_request().await.map_err(Error::other)?;
    translate_h3_download_request(&mut request)?;
    let mut drivers = tokio::task::JoinSet::new();
    drivers.spawn(async move {
        let _ = h3.accept().await;
    });
    let response = request_upload(upload, &mut drivers, request).await?;
    respond(downstream, response).await
}

fn translate_h3_download_request(request: &mut http::Request<()>) -> std::io::Result<()> {
    use http::header::HOST;

    assert_eq!(request.method(), http::Method::GET);
    *request.version_mut() = http::Version::HTTP_11;
    let host = request
        .uri()
        .authority()
        .unwrap()
        .as_str()
        .parse()
        .map_err(Error::other)?;
    request.headers_mut().insert(HOST, host);
    *request.uri_mut() = request
        .uri()
        .path_and_query()
        .unwrap()
        .as_str()
        .parse()
        .map_err(Error::other)?;
    Ok(())
}

async fn relay_quic_download(
    download: tokio::net::UdpSocket,
    upload: SocketAddr,
    observed: tokio::sync::oneshot::Sender<()>,
) -> std::io::Result<()> {
    let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    upstream.connect(upload).await?;
    let mut incoming = vec![0; 65536];
    let mut outgoing = vec![0; 65536];
    let (length, client) = download.recv_from(&mut incoming).await?;
    download.connect(client).await?;
    upstream.send(&incoming[..length]).await?;
    let _ = observed.send(());
    loop {
        tokio::select! {
            _received = download.recv(&mut incoming) => { upstream.send(&incoming[.._received?]).await?; }
            _received = upstream.recv(&mut outgoing) => { download.send(&outgoing[.._received?]).await?; }
        }
    }
}

fn download_case<'a>(version: &'a str, mode: &'a str) -> fixture::Case<'a> {
    fixture::Case {
        peer: Peer::Xray,
        blazecore_client: true,
        protocol: "vless",
        version,
        mode,
    }
}

async fn start_download(
    fixture: &Fixture,
    version: &str,
    mode: &str,
    settings: serde_json::Value,
    use_prefix: bool,
) -> fixture::Result<(fixture::Pair, SocketAddr)> {
    let (address, receiver) = tokio::sync::oneshot::channel();
    let case = download_case(version, mode);
    let pair = fixture
        .start_with_client_patch(case, |hop| {
            let upload: SocketAddr = hop["address"].as_str().unwrap().parse().unwrap();
            address.send(upload).unwrap();
            fixture::blazecore_xhttp(hop)["download_settings"] = settings;
            if use_prefix {
                prepend_socks(hop, fixture.destination_ready);
            }
        })
        .await?;
    Ok((pair, receiver.await?))
}

fn configure_outbound(
    config: &mut serde_json::Value,
    download: SocketAddr,
    upload_address: tokio::sync::oneshot::Sender<SocketAddr>,
) {
    let outbound = &mut config["outbounds"][0];
    let port = outbound["settings"]["vnext"][0]["port"].as_u64().unwrap() as u16;
    upload_address
        .send(SocketAddr::from(([127, 0, 0, 1], port)))
        .unwrap();
    outbound["streamSettings"]["xhttpSettings"]["extra"]["downloadSettings"] = json!({
        "address": download.ip(), "port": download.port(),
        "network": "xhttp", "security": "none",
        "xhttpSettings": {"path": "/tunnel%2Freserved?download=1", "host": "front.test:8443"},
    });
}

fn assert_download(head: Option<String>, mode: &str) {
    if let Some(head) = head {
        assert!(
            head.starts_with("GET /tunnel%252Freserved/"),
            "{mode}: {head}"
        );
        assert!(head.contains("?download=1 HTTP/1.1\r\n"), "{mode}: {head}");
        assert!(head.contains("\r\nhost: front.test\r\n"), "{mode}: {head}");
        assert!(
            head.contains("\r\nx-test-download: yes\r\n"),
            "{mode}: {head}"
        );
    }
}

async fn verify_endpoint(
    fixture: &Fixture,
    echo: std::net::SocketAddr,
    version: &str,
    mode: &str,
) -> fixture::Result {
    let download = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let settings = endpoint_settings(download.local_addr()?);
    let prefix = version == "plain" && mode == "stream-up";
    let (pair, upload) = start_download(fixture, version, mode, settings, prefix).await?;
    let result = tokio::time::timeout(Duration::from_secs(30), async {
        let (head, _) = tokio::try_join!(
            relay_download(download, upload, version == "plain"),
            exchange(pair.socks, echo, 1),
        )?;
        assert_download(head, mode);
        Ok::<_, std::io::Error>(())
    })
    .await;
    let case = format!("{version} {mode}");
    result
        .map_err(|error| format!("{case}: {error}"))?
        .map_err(|error| format!("{case}: {error}"))?;

    Ok(())
}

use bytes::Bytes;
use http::header::{CONNECTION, TRANSFER_ENCODING};
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;
use std::io::Error;
type DownloadStream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;
type ServerConnection = h3::server::Connection<h3_quinn::Connection, Bytes>;
async fn accept_download(endpoint: &quinn::Endpoint) -> std::io::Result<ServerConnection> {
    let incoming = endpoint
        .accept()
        .await
        .ok_or_else(|| Error::other("missing QUIC client"))?;
    let connection = incoming.await.map_err(Error::other)?;
    h3::server::Connection::new(h3_quinn::Connection::new(connection))
        .await
        .map_err(Error::other)
}
async fn respond(
    mut downstream: DownloadStream,
    response: http::Response<hyper::body::Incoming>,
) -> std::io::Result<()> {
    let (mut parts, mut body) = response.into_parts();
    parts.version = http::Version::HTTP_3;
    parts.headers.remove(CONNECTION);
    parts.headers.remove(TRANSFER_ENCODING);
    downstream
        .send_response(http::Response::from_parts(parts, ()))
        .await
        .map_err(Error::other)?;
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame.map_err(Error::other)?.into_data() {
            downstream.send_data(data).await.map_err(Error::other)?;
        }
    }
    downstream.finish().await.map_err(Error::other)
}
async fn request_upload(
    upload: SocketAddr,
    drivers: &mut tokio::task::JoinSet<()>,
    request: http::Request<()>,
) -> std::io::Result<http::Response<hyper::body::Incoming>> {
    let socket = tokio::net::TcpStream::connect(upload).await?;
    let (mut h1, conn) = hyper::client::conn::http1::handshake(TokioIo::new(socket))
        .await
        .map_err(Error::other)?;
    drivers.spawn(async move {
        let _ = conn.await;
    });
    h1.send_request(request.map(|_| Empty::<Bytes>::new()))
        .await
        .map_err(Error::other)
}

async fn relay_tls(
    listener: tokio::net::TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    upload: std::net::SocketAddr,
) -> std::io::Result<()> {
    let (receiver, _) = listener.accept().await?;
    let mut tls = acceptor.accept(receiver).await?;
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
    let mut upstream = tokio::net::TcpStream::connect(upload).await?;
    tokio::spawn(async move { tokio::io::copy_bidirectional(&mut tls, &mut upstream).await });
    Ok::<_, std::io::Error>(())
}

fn endpoint_settings(download_address: std::net::SocketAddr) -> serde_json::Value {
    json!({
        "address": download_address,
        "path": "/tunnel%2Freserved?download=1",
        "host": "front.test",
        "headers": {"x-test-download": "yes"},
    })
}

fn prepend_socks(hop: &mut serde_json::Value, port: u16) {
    *hop = json!([{"address": format!("127.0.0.1:{port}"),"protocol":{"type":"socks"}},hop.take()]);
}
