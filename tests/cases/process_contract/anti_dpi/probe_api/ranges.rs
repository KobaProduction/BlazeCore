use super::*;

pub(super) async fn check_ranges() {
    let tcp = tcp_origins().await;
    let (_, tls, tcp_ca) = tls_pair();

    let (h3_baseline, h3_baseline_ca) = http3::origin();
    let (h3_strategy, h3_strategy_ca) = http3::origin();
    let tcp_targets = tcp.each_ref().map(|socket| socket.local_addr().unwrap());
    let h3_targets = h3_addresses(&h3_baseline, &h3_strategy);
    let (directory, _process, socks) = mixed_pair(tcp_targets, h3_targets).await;
    let h3_ca = format!("{h3_baseline_ca}\n{h3_strategy_ca}");
    let config = configure_ranges(&directory, tcp_ca, h3_ca, tcp_targets[0], socks);
    let origins = range_origins(tcp, tls, h3_baseline, h3_strategy);
    for case in [wrong_status(), wrong_offset(), short_body()] {
        origins.compare(&config, case).await;
    }
    assert_origins_quiet(&origins.tcp, &origins.h3_baseline, &origins.h3_strategy).await;
}

fn assert_range_request<B>(request: &http::Request<B>) {
    assert_eq!(request.method(), http::Method::GET);
    assert_eq!(
        request.uri().path_and_query().unwrap().as_str(),
        "/range?mode=probe"
    );
    let header = request.headers().get_all(http::header::RANGE);
    assert_eq!(header.iter().count(), 1);
    assert_eq!(header.iter().next().unwrap(), "bytes=19-26");
}

async fn serve_tcp_range(
    origin: &TcpListener,
    acceptor: &tokio_rustls::TlsAcceptor,
    h2: bool,
    reply: RangeReply,
    done: &Notify,
) {
    let (tcp, _) = origin.accept().await.unwrap();
    let mut tls = acceptor.accept(tcp).await.unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let exchange = exchange(&mut tls, &count, h2, reply);
    let outcome = tokio::select! {
        () = done.notified() => None,
        _outcome = exchange => { done.notified().await; Some(_outcome) }
    };
    assert_eq!(
        count.load(Ordering::Relaxed),
        1,
        "range origin result: {outcome:?}"
    );
}

async fn serve_http3_range(origin: &quinn::Endpoint, reply: RangeReply, done: &Notify) {
    let connection = origin.accept().await.unwrap().await.unwrap();
    let mut driver = h3::server::Connection::new(h3_quinn::Connection::new(connection))
        .await
        .unwrap();
    let request = driver.accept().await.unwrap().unwrap();
    let (request, mut response) = request.resolve_request().await.unwrap();
    assert_range_request(&request);
    let headers = reply.response().body(()).unwrap();
    response.send_response(headers).await.unwrap();
    for bytes in [b"ran".as_slice(), reply.tail] {
        response
            .send_data(bytes::Bytes::from_static(bytes))
            .await
            .unwrap();
    }
    response.finish().await.unwrap();
    done.notified().await;
}

#[derive(Clone, Copy)]
struct RangeReply {
    status: u16,
    content_range: Option<&'static str>,
    tail: &'static [u8],
}

impl RangeReply {
    fn response(self) -> http::response::Builder {
        let response = http::Response::builder().status(self.status);
        if let Some(content_range) = self.content_range {
            response.header(http::header::CONTENT_RANGE, content_range)
        } else {
            response
        }
    }
}

fn wrong_status() -> RangeCase {
    (
        "https",
        &[][..],
        RangeReply {
            status: 200,
            content_range: None,
            ..EXACT
        },
        "http_headers",
    )
}

fn wrong_offset() -> RangeCase {
    (
        "http2",
        &["--http2"][..],
        RangeReply {
            content_range: Some("bytes 20-27/64"),
            ..EXACT
        },
        "http_headers",
    )
}

fn short_body() -> RangeCase {
    (
        "http3",
        &["--http3"][..],
        RangeReply {
            tail: b"ge-o",
            ..EXACT
        },
        "http_body",
    )
}

type RangeCase = (
    &'static str,
    &'static [&'static str],
    RangeReply,
    &'static str,
);
const EXACT: RangeReply = RangeReply {
    status: 206,
    content_range: Some("bytes 19-26/64"),
    tail: b"ge-ok",
};

struct Origins {
    tcp: [TcpListener; 2],
    tls: tokio_rustls::TlsAcceptor,
    h2_tls: tokio_rustls::TlsAcceptor,
    h3_baseline: quinn::Endpoint,
    h3_strategy: quinn::Endpoint,
}
struct Comparison {
    socks: [SocketAddr; 2],
    target: String,
    tcp_ca_path: std::path::PathBuf,
    h3_ca_path: std::path::PathBuf,
}
impl Origins {
    async fn serve(
        &self,
        transport: &str,
        wrong: RangeReply,
        baseline_done: &Notify,
        strategy_done: &Notify,
    ) {
        if transport == "http3" {
            tokio::join!(
                serve_http3_range(&self.h3_baseline, wrong, baseline_done),
                serve_http3_range(&self.h3_strategy, EXACT, strategy_done),
            );
        } else {
            let h2 = transport == "http2";
            let acceptor = if h2 { &self.h2_tls } else { &self.tls };
            tokio::join!(
                serve_tcp_range(&self.tcp[0], acceptor, h2, wrong, baseline_done),
                serve_tcp_range(&self.tcp[1], acceptor, h2, EXACT, strategy_done),
            );
        }
    }
    async fn compare(&self, config: &Comparison, case: RangeCase) {
        let (transport, flags, wrong, phase) = case;
        let mut command = config.command(transport, flags);
        let [baseline_done, strategy_done] = [Notify::new(), Notify::new()];
        let serve = self.serve(transport, wrong, &baseline_done, &strategy_done);
        let (output, ()) = timeout(Duration::from_secs(12), async {
            tokio::join!(
                notify_probe_done(
                    notify_probe_done(command.output(), &baseline_done),
                    &strategy_done
                ),
                serve,
            )
        })
        .await
        .unwrap_or_else(|_| panic!("{transport} range comparison did not finish"));
        let report = read_probe_cli_report(output.unwrap(), 0);
        assert_range_report(report, transport, phase, wrong);
    }
}
fn assert_range_report(report: Value, transport: &str, phase: &str, wrong: RangeReply) {
    assert_eq!(report["transport"], transport);
    let rejected = &report["baseline"];
    assert_eq!(rejected["status"], wrong.status);
    assert_eq!(rejected["failed_phase"], phase);
    assert_eq!(rejected["failure_reason"], "range_mismatch");
    assert!(rejected.get("body_bytes").is_none());
    let accepted = &report["strategy"];
    assert_eq!(accepted["status"], 206);
    assert_eq!(accepted["body_bytes"], 8);
    assert_eq!(accepted["error"], Value::Null);
    assert!(accepted.get("failed_phase").is_none());
    assert!(accepted.get("failure_reason").is_none());
}
impl Comparison {
    fn command(&self, transport: &str, flags: &[&str]) -> tokio::process::Command {
        let ca = self.ca(transport);
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_blazecore"));
        command
            .args([
                "probe-anti-dpi",
                "--get",
                "--range",
                "19-26",
                "--expect-body-prefix",
                "range-",
            ])
            .args(flags)
            .arg(&self.target)
            .args(self.socks.map(|address| address.to_string()))
            .arg(ca)
            .kill_on_drop(true);
        command
    }
}

fn configure_ranges(
    directory: &tempfile::TempDir,
    tcp_ca: String,
    h3_ca: String,
    baseline: SocketAddr,
    socks: [SocketAddr; 2],
) -> Comparison {
    let tcp_ca_path = directory.path().join("trusted-tcp.pem");
    std::fs::write(&tcp_ca_path, tcp_ca).unwrap();
    let h3_ca_path = directory.path().join("trusted-http3.pem");
    std::fs::write(&h3_ca_path, h3_ca).unwrap();
    let target = format!("https://{PROTECTED}:{}/range?mode=probe", baseline.port());
    Comparison {
        socks,
        target,
        tcp_ca_path,
        h3_ca_path,
    }
}

use hyper_util::rt::{TokioExecutor, TokioIo};
use std::{
    convert::Infallible,
    future::ready,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

async fn exchange(
    tls: &mut tokio_rustls::server::TlsStream<TcpStream>,
    count: &Arc<AtomicUsize>,
    h2: bool,
    reply: RangeReply,
) -> Result<(), hyper::Error> {
    let requests = Arc::clone(count);
    let service = hyper::service::service_fn(move |request| {
        assert_eq!(requests.fetch_add(1, Ordering::Relaxed), 0);
        assert_range_request(&request);
        let body = response_body(reply);
        ready(Ok::<_, Infallible>(reply.response().body(body).unwrap()))
    });

    let io = TokioIo::new(tls);
    if h2 {
        hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(io, service)
            .await
    } else {
        hyper::server::conn::http1::Builder::new()
            .serve_connection(io, service)
            .await
    }
}

impl Comparison {
    fn ca(&self, transport: &str) -> &std::path::Path {
        if transport == "http3" {
            &self.h3_ca_path
        } else {
            &self.tcp_ca_path
        }
    }
}

fn response_body(
    reply: RangeReply,
) -> impl hyper::body::Body<Data = bytes::Bytes, Error = Infallible> {
    let chunks = [b"ran".as_slice(), reply.tail].map(|bytes| {
        Ok::<_, Infallible>(hyper::body::Frame::data(bytes::Bytes::from_static(bytes)))
    });
    http_body_util::StreamBody::new(futures::stream::iter(chunks))
}

fn range_origins(
    tcp: [TcpListener; 2],
    tls: tokio_rustls::TlsAcceptor,
    h3_baseline: quinn::Endpoint,
    h3_strategy: quinn::Endpoint,
) -> Origins {
    Origins {
        tcp,
        h2_tls: http2_acceptor(&tls),
        tls,
        h3_baseline,
        h3_strategy,
    }
}
