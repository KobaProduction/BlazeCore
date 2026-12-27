use super::*;

pub(super) async fn require_h2() {
    let no_alpn_origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h2_origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let targets = [
        no_alpn_origin.local_addr().unwrap(),
        h2_origin.local_addr().unwrap(),
    ];
    let (_, tls, ca) = tls_pair();
    let (directory, _process, socks) = tcp_pair(targets).await;
    let ca_path = directory.path().join("trusted-http2.pem");
    std::fs::write(&ca_path, ca).unwrap();

    let authority = format!("{PROTECTED}:{}", targets[0].port());
    let command = probe_command(&authority, socks, ca_path);
    let report = run_comparison(command, &no_alpn_origin, &h2_origin, tls, authority).await;
    check_report(report);
    assert_quiet(&no_alpn_origin, &h2_origin).await;
}

fn probe_command(
    authority: &str,
    socks: [SocketAddr; 2],
    ca_path: std::path::PathBuf,
) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_blazecore"));
    command
        .args([
            "probe-anti-dpi",
            "--http2",
            "--get",
            "--expect-body-prefix",
            EXPECTED_BODY_PREFIX,
        ])
        .arg(format!("https://{authority}/probe?transport=h2"))
        .args(socks.map(|address| address.to_string()))
        .arg(&ca_path)
        .kill_on_drop(true);
    command
}

async fn run_comparison(
    mut command: tokio::process::Command,
    no_alpn_origin: &tokio::net::TcpListener,
    h2_origin: &tokio::net::TcpListener,
    tls: tokio_rustls::TlsAcceptor,
    authority: String,
) -> Value {
    let h2_tls = http2_acceptor(&tls);
    let (output, (), ()) = timeout(Duration::from_secs(12), async {
        tokio::join!(
            command.output(),
            expect_tls_close_without_alpn(no_alpn_origin, &tls),
            serve_http2_probe(h2_origin, &h2_tls, authority),
        )
    })
    .await
    .expect("HTTP/2 comparison did not finish");
    read_probe_cli_report(output.unwrap(), 0)
}

fn check_report(report: Value) {
    assert_eq!(report["transport"], "http2");
    let rejected = &report["baseline"];
    assert_eq!(rejected["status"], Value::Null);
    assert_eq!(rejected["failed_phase"], "tls_handshake");
    assert_eq!(rejected["failure_reason"], "failed");
    assert!(rejected["error"].is_string());
    assert!(rejected.get("body_bytes").is_none());
    let accepted = &report["strategy"];
    assert_eq!(accepted["status"], 200);
    assert_eq!(accepted["body_bytes"], EXPECTED_BODY_PREFIX.len());
    assert_eq!(accepted["error"], Value::Null);
    assert!(accepted.get("failed_phase").is_none());
    assert!(accepted.get("failure_reason").is_none());
}

async fn assert_quiet(
    no_alpn_origin: &tokio::net::TcpListener,
    h2_origin: &tokio::net::TcpListener,
) {
    let (baseline, strategy) = tokio::join!(
        timeout(QUIET_WINDOW, no_alpn_origin.accept()),
        timeout(QUIET_WINDOW, h2_origin.accept()),
    );
    assert!(
        baseline.is_err() && strategy.is_err(),
        "probe opened another origin connection"
    );
}

pub(super) async fn cancel_request() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let unused_route = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (socks, _directory, _process) = start_tcp(origin_addr).await;
    let (_, tls, ca) = tls_pair();
    let acceptor = http2_acceptor(&tls);
    let authority = format!("{PROTECTED}:{}", origin_addr.port());
    let path = "/cancel?transport=h2";
    let target = format!("https://{authority}{path}");
    let (observed, request_seen) = oneshot::channel();
    let server = hold_http2_response_until_cancel(&origin, &acceptor, &authority, path, observed);
    tokio::pin!(server);
    let strategy = unused_route.local_addr().unwrap();
    let mut probe = Box::pin(compare_cancel(&target, socks, strategy, &ca));
    before_cancel(&mut server, &mut probe, &unused_route, request_seen).await;

    assert!(futures::poll!(&mut server).is_pending());
    drop(probe);
    after_cancel(&mut server, &origin, &unused_route).await;
}

async fn before_cancel(
    server: &mut (impl Future<Output = ()> + Unpin),
    probe: &mut (impl Future<Output = ()> + Unpin),
    unused_route: &TcpListener,
    request_seen: oneshot::Receiver<()>,
) {
    timeout(Duration::from_secs(5), async {
        tokio::select! {
            _ = server => panic!("origin closed before the probe was cancelled"),
            _ = probe => panic!("HTTP/2 probe completed before cancellation"),
            _ = unused_route.accept() => panic!("comparison opened the second route early"),
            _seen = request_seen => _seen.unwrap(),
        }
    })
    .await
    .expect("origin did not receive the HTTP/2 request");
}

async fn after_cancel(
    server: &mut (impl Future<Output = ()> + Unpin),
    origin: &TcpListener,
    unused_route: &TcpListener,
) {
    timeout(Duration::from_secs(5), async {
        tokio::select! {
            biased;
            _ = unused_route.accept() => panic!("cancelled comparison opened the second route"),
            _ = origin.accept() => panic!("HTTP/2 probe opened a second origin connection"),
            _ = server => {},
        }
    })
    .await
    .expect("origin connection stayed open after dropping the HTTP/2 probe");
}

async fn hold_http2_response_until_cancel(
    origin: &TcpListener,
    acceptor: &tokio_rustls::TlsAcceptor,
    authority: &str,
    path: &str,
    observed: oneshot::Sender<()>,
) {
    let tls = accept_http2(origin, acceptor).await;
    let mut connection = h2::server::handshake::<_>(tls).await.unwrap();
    let (request, response) = connection.accept().await.unwrap().unwrap();
    assert_http2_request(&request, authority, path);
    observed.send(()).unwrap();

    // Keep ownership of the response while polling the connection for peer closure.
    match connection.accept().await {
        None => {}
        Some(Ok(_)) => panic!("origin received more than one HTTP/2 request"),
        Some(Err(error)) => assert_h2_closed(error),
    }
    drop(response);
}

fn assert_http2_request(request: &http::Request<h2::RecvStream>, authority: &str, path: &str) {
    assert_eq!(request.version(), http::Version::HTTP_2);
    assert_eq!(request.method(), http::Method::GET);
    assert_eq!(request.uri().authority().unwrap().as_str(), authority);
    assert_eq!(request.uri().path_and_query().unwrap().as_str(), path);
}

async fn expect_tls_close_without_alpn(origin: &TcpListener, acceptor: &tokio_rustls::TlsAcceptor) {
    let (tcp, _) = origin.accept().await.unwrap();
    let mut tls = acceptor.accept(tcp).await.unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), None);
    let received = tls.read(&mut [0]).await;
    match received {
        Ok(0) => {}
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset
            ) => {}
        result => panic!("the HTTP/2 probe did not close without application data: {result:?}"),
    }
}

async fn serve_http2_probe(
    origin: &TcpListener,
    acceptor: &tokio_rustls::TlsAcceptor,
    authority: String,
) {
    let tls = accept_http2(origin, acceptor).await;
    let requests = Arc::new(AtomicUsize::new(0));
    let service = hyper::service::service_fn({
        let requests = Arc::clone(&requests);
        move |request: hyper::Request<hyper::body::Incoming>| {
            check_http2_get(&request, &authority, &requests);
            ready(Ok::<_, Infallible>(prefix_response()))
        }
    });
    let result = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
        .serve_connection(TokioIo::new(tls), service)
        .await;
    assert_eq!(
        requests.load(Ordering::Relaxed),
        1,
        "HTTP/2 server result: {result:?}"
    );
}

async fn compare_cancel(target: &str, socks: SocketAddr, strategy: SocketAddr, ca: &str) {
    let _result = compare_with_options(
        ProbeRequest {
            target,
            baseline: socks,
            strategy,
            transport: Transport::Http2,
            get_body: true,
            ca_pem: Some(ca.as_bytes()),
        },
        HttpProbeOptions {
            timeout: Duration::from_secs(30),
            expected_body_prefix: Some(EXPECTED_BODY_PREFIX.as_bytes()),
        },
    )
    .await;
}

use futures::{StreamExt, stream};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::{
    convert::Infallible,
    future::ready,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

fn check_http2_get(
    request: &hyper::Request<hyper::body::Incoming>,
    authority: &str,
    requests: &AtomicUsize,
) {
    assert_eq!(requests.fetch_add(1, Ordering::Relaxed), 0);
    assert_eq!(request.version(), http::Version::HTTP_2);
    assert_eq!(request.method(), http::Method::GET);
    assert_eq!(request.uri().authority().unwrap().as_str(), authority);
    assert_eq!(
        request.uri().path_and_query().unwrap().as_str(),
        "/probe?transport=h2"
    );
}

fn prefix_response()
-> http::Response<impl hyper::body::Body<Data = bytes::Bytes, Error = Infallible>> {
    let body = hyper::body::Frame::data(bytes::Bytes::from_static(b"fixture-prefix-private-tail"));
    // Leave EOS pending so the probe has to stop once its prefix matches.
    let frames = stream::iter([Ok::<_, Infallible>(body)]).chain(stream::pending());
    http::Response::new(http_body_util::StreamBody::new(frames))
}

fn assert_h2_closed(error: h2::Error) {
    assert!(
        error.get_io().is_some_and(|error| matches!(
            error.kind(),
            ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
        )),
        "expected the peer to close the HTTP/2 connection: {error}",
    );
}

async fn accept_http2(
    origin: &TcpListener,
    acceptor: &tokio_rustls::TlsAcceptor,
) -> tokio_rustls::server::TlsStream<TcpStream> {
    let (tcp, _) = origin.accept().await.unwrap();
    let tls = acceptor.accept(tcp).await.unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
    tls
}
