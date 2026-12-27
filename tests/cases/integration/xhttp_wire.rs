use std::{io, net::SocketAddr, time::Duration};

use blazecore_test_support::{
    process::ProcessGuard,
    test_fixture::start_blazecore_server,
    test_servers::{TestServer, start_tcp_stream_echo_server},
    xray,
};
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use serde_json::json;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    task::JoinSet,
};

use super::fixture::{POST_BYTES, Result, port};

struct WireServer {
    address: SocketAddr,
    _process: (ProcessGuard, tempfile::NamedTempFile),
    _echo: TestServer,
}

impl WireServer {
    async fn start() -> Result<Self> {
        let echo = start_tcp_stream_echo_server("0.0.0.0", 0).await?;
        let remote = port();
        let ready = port();
        let process = start_blazecore_server(&serde_json::to_string(&json!([
            {"address":format!("0.0.0.0:{remote}"),"protocol":{"type":"xhttp",
                "path":"/wire","host":"front.test","mode":"packet-up",
                "sc_max_each_post_bytes":POST_BYTES,
                "limits":{"packet_timeout_secs":2,"max_session_buffered_bytes":65536,
                    "max_buffered_bytes":131072,"max_sessions":2,"max_pending_sessions":2},
                "protocol":{"type":"forward","target":format!("127.0.0.1:{}",echo.local_addr().port())}}},
            {"address":format!("0.0.0.0:{ready}"),"protocol":{"type":"socks"}}
        ]))?)?;
        xray::wait_socks(([127, 0, 0, 1], ready).into()).await?;
        Ok(Self {
            address: ([127, 0, 0, 1], remote).into(),
            _process: process,
            _echo: echo,
        })
    }

    async fn request(
        &self,
        tasks: &mut JoinSet<()>,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Result<Response<Incoming>> {
        self.request_headers(tasks, (method, path), body, ("front.test", true))
            .await
    }

    async fn request_headers(
        &self,
        tasks: &mut JoinSet<()>,
        (method, path): (&str, &str),
        body: &[u8],
        (host, padding): (&str, bool),
    ) -> Result<Response<Incoming>> {
        let socket = tokio::net::TcpStream::connect(self.address).await?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(socket)).await?;
        tasks.spawn(async move {
            let _ = connection.await;
        });
        let request = Self::build_request(method, path, host, padding);
        Ok(tokio::time::timeout(
            Duration::from_secs(5),
            sender.send_request(request.body(Full::new(Bytes::copy_from_slice(body)))?),
        )
        .await??)
    }

    fn build_request(
        method: &str,
        path: &str,
        host: &str,
        padding: bool,
    ) -> http::request::Builder {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("host", host);
        if padding {
            request = request.header(
                "referer",
                format!("https://front.test/?x_padding={}", "X".repeat(100)),
            );
        }
        request
    }
}

async fn read_bytes(body: &mut Incoming, length: usize) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        while data.len() < length {
            let frame = body
                .frame()
                .await
                .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))??;
            if let Ok(bytes) = frame.into_data() {
                data.extend_from_slice(&bytes);
            }
        }
        Ok::<_, Box<dyn std::error::Error>>(())
    })
    .await??;
    Ok(data)
}

#[tokio::test]
async fn reordered_packets_duplicates_and_download_ownership() -> Result {
    let server = WireServer::start().await?;
    let mut tasks = JoinSet::new();
    send_reordered(&server, &mut tasks).await?;
    let download = server
        .request(&mut tasks, "GET", "/wire/order", b"")
        .await?;
    assert_eq!(download.status(), StatusCode::OK);
    let mut body = download.into_body();
    assert_eq!(read_bytes(&mut body, 11).await?, b"firstsecond");
    check_ownership(&server, &mut tasks).await?;
    assert_eq!(read_bytes(&mut body, 4).await?, b"tail");
    assert!(
        tokio::time::timeout(Duration::from_millis(100), body.frame())
            .await
            .is_err(),
        "duplicate bytes or unexpected EOF"
    );
    Ok(())
}

async fn send_reordered(server: &WireServer, tasks: &mut JoinSet<()>) -> Result {
    for (sequence, data, expected) in [
        (1, b"second".as_slice(), StatusCode::OK),
        (1, b"second", StatusCode::OK),
        (1, b"conflict", StatusCode::CONFLICT),
        (0, b"first", StatusCode::OK),
    ] {
        assert_eq!(
            server
                .request(tasks, "POST", &format!("/wire/order/{sequence}"), data)
                .await?
                .status(),
            expected
        );
    }
    Ok(())
}

async fn check_ownership(server: &WireServer, tasks: &mut JoinSet<()>) -> Result {
    assert_eq!(
        server
            .request(tasks, "GET", "/wire/order", b"")
            .await?
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        server
            .request(tasks, "POST", "/wire/order/2", b"tail")
            .await?
            .status(),
        StatusCode::OK
    );
    Ok(())
}

#[tokio::test]
async fn invalid_requests_do_not_consume_session_admission() -> Result {
    let server = WireServer::start().await?;
    let mut tasks = JoinSet::new();
    for attempt in 0..3 {
        check_invalid(&server, &mut tasks, attempt).await?;
    }
    assert_eq!(
        server
            .request(&mut tasks, "POST", "/wire/healthy/0", b"alive")
            .await?
            .status(),
        StatusCode::OK
    );
    let mut body = server
        .request(&mut tasks, "GET", "/wire/healthy", b"")
        .await?
        .into_body();
    assert_eq!(read_bytes(&mut body, 5).await?, b"alive");
    Ok(())
}

#[tokio::test]
async fn slow_packet_body_outlives_idle_timeout_but_stalled_body_releases_admission() -> Result {
    let server = WireServer::start().await?;
    let mut tasks = JoinSet::new();
    let download = server.request(&mut tasks, "GET", "/wire/slow", b"").await?;
    assert_eq!(download.status(), StatusCode::OK);
    let mut body = download.into_body();
    let data = super::payload(20 * 1024, 81);
    tokio::time::timeout(Duration::from_secs(15), async {
        send_slow_packet(&server, &data).await?;
        assert_eq!(read_bytes(&mut body, data.len()).await?, data);
        expect_stall_timeout(&server).await
    })
    .await??;
    Ok(())
}

struct Rejected {
    method: &'static str,
    path: &'static str,
    host: &'static str,
    padding: bool,
    data: Vec<u8>,
    expected: StatusCode,
}
fn wrong_path() -> Rejected {
    Rejected {
        method: "GET",
        path: "/wrong/session",
        host: "front.test",
        padding: true,
        data: Vec::new(),
        expected: StatusCode::NOT_FOUND,
    }
}
fn wrong_host() -> Rejected {
    Rejected {
        method: "GET",
        path: "/wire/session",
        host: "wrong.test",
        padding: true,
        data: Vec::new(),
        expected: StatusCode::NOT_FOUND,
    }
}
fn missing_padding() -> Rejected {
    Rejected {
        method: "GET",
        path: "/wire/session",
        host: "front.test",
        padding: false,
        data: Vec::new(),
        expected: StatusCode::BAD_REQUEST,
    }
}
fn oversized_post() -> Rejected {
    Rejected {
        method: "POST",
        path: "/wire/session/0",
        host: "front.test",
        padding: true,
        data: vec![0; POST_BYTES + 1],
        expected: StatusCode::PAYLOAD_TOO_LARGE,
    }
}
fn missing_session() -> Rejected {
    Rejected {
        method: "POST",
        path: "/wire/",
        host: "front.test",
        padding: true,
        data: Vec::new(),
        expected: StatusCode::BAD_REQUEST,
    }
}
fn sequence_gap() -> Rejected {
    Rejected {
        method: "POST",
        path: "/wire/gap/1024",
        host: "front.test",
        padding: true,
        data: b"too far ahead".to_vec(),
        expected: StatusCode::SERVICE_UNAVAILABLE,
    }
}

async fn check_invalid(server: &WireServer, tasks: &mut JoinSet<()>, attempt: usize) -> Result {
    for case in invalid_requests() {
        let path = case
            .path
            .replace("session", &format!("session{attempt}"))
            .replace("gap", &format!("gap{attempt}"));
        let response = server
            .request_headers(
                tasks,
                (case.method, &path),
                &case.data,
                (case.host, case.padding),
            )
            .await?;
        case.assert_response(&path, &response);
    }

    Ok(())
}

fn upload_head(session: &str, length: usize) -> String {
    format!(
        "POST /wire/{session}/0 HTTP/1.1\r\n\
Host: front.test\r\n\
Referer: /?x_padding={}\r\n\
Content-Length: {length}\r\n\r\n",
        "X".repeat(100),
    )
}
async fn send_slow_packet(server: &WireServer, data: &[u8]) -> Result {
    let mut upload = tokio::net::TcpStream::connect(server.address).await?;
    let headers = upload_head("slow", data.len());
    upload.write_all(headers.as_bytes()).await?;
    let start = tokio::time::Instant::now();
    for chunk in data.chunks(1024) {
        upload.write_all(chunk).await?;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(start.elapsed() > Duration::from_secs(2));
    let mut line = String::new();
    BufReader::new(upload).read_line(&mut line).await?;
    assert!(line.starts_with("HTTP/1.1 200"), "{line}");
    Ok(())
}

async fn expect_stall_timeout(server: &WireServer) -> Result {
    // Repeat more times than the pending-session limit, without a download.
    for id in 0..3 {
        let mut stalled = tokio::net::TcpStream::connect(server.address).await?;
        let mut request = upload_head(&format!("stalled{id}"), 4096);
        request.push('x');
        stalled.write_all(request.as_bytes()).await?;
        let mut line = String::new();
        tokio::time::timeout(
            Duration::from_secs(4),
            BufReader::new(stalled).read_line(&mut line),
        )
        .await??;
        assert!(line.starts_with("HTTP/1.1 408"), "{line}");
    }
    Ok::<_, Box<dyn std::error::Error>>(())
}

fn invalid_requests() -> [Rejected; 6] {
    [
        wrong_path(),
        wrong_host(),
        missing_padding(),
        oversized_post(),
        missing_session(),
        sequence_gap(),
    ]
}

impl Rejected {
    fn assert_response(&self, path: &str, response: &Response<Incoming>) {
        assert_eq!(
            response.status(),
            self.expected,
            "{} {path} host={}",
            self.method,
            self.host
        );
        if self.expected == StatusCode::NOT_FOUND {
            assert!(!response.headers().contains_key("x-accel-buffering"));
            assert!(!response.headers().contains_key("content-type"));
        }
    }
}
