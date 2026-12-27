use super::*;

pub(super) async fn check_hello() {
    let origins = [
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
    ];
    let targets = origins
        .each_ref()
        .map(|listener| listener.local_addr().unwrap());
    let (_, tls, ca) = tls_pair();
    let (directory, _process, socks) = tcp_pair(targets).await;
    let ca_path = directory.path().join("trusted-gateway.pem");
    std::fs::write(&ca_path, ca).unwrap();

    let authority = format!("{PROTECTED}:{}", targets[0].port());
    let command = gateway_command(&authority, socks, ca_path);
    let output = run_gateway(command, &origins, &tls, &authority).await;
    assert_gateway(output);
    assert_quiet(&origins).await;
}

fn gateway_command(
    authority: &str,
    socks: [SocketAddr; 2],
    ca_path: std::path::PathBuf,
) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_blazecore"));
    command
        .args(["probe-anti-dpi", "--discord-gateway"])
        .arg(format!("wss://{authority}{PATH}"))
        .args(socks.map(|address| address.to_string()))
        .arg(&ca_path)
        .kill_on_drop(true);
    command
}

async fn run_gateway(
    mut command: tokio::process::Command,
    origins: &[TcpListener; 2],
    tls: &tokio_rustls::TlsAcceptor,
    authority: &str,
) -> std::process::Output {
    let wrong = json!({"op": 11, "d": {"heartbeat_interval": INTERVAL_MS, "detail": "fixture-private-gateway-payload"}});
    let hello = json!({"op": 10, "d": {"heartbeat_interval": INTERVAL_MS}});
    let (output, (), ()) = timeout(Duration::from_secs(12), async {
        tokio::join!(
            command.output(),
            serve_gateway_event(
                &origins[0],
                tls,
                (authority, PATH),
                wrong.to_string(),
                false
            ),
            serve_gateway_event(&origins[1], tls, (authority, PATH), hello.to_string(), true),
        )
    })
    .await
    .expect("Discord Gateway comparison did not finish");
    output.unwrap()
}

fn assert_gateway(output: std::process::Output) {
    assert!(!String::from_utf8_lossy(&output.stdout).contains("fixture-private-gateway-payload"));
    let report = read_probe_cli_report(output, 0);
    assert_eq!(report["transport"], "discord_gateway");
    let rejected = &report["baseline"];
    assert_eq!(rejected["status"], 101);
    assert_eq!(rejected["reachable"], false);
    assert_eq!(rejected["failed_phase"], "gateway_hello");
    assert_eq!(rejected["failure_reason"], "failed");
    assert!(rejected["error"].is_string());
    assert!(rejected.get("heartbeat_interval_ms").is_none());
    let accepted = &report["strategy"];
    assert_eq!(accepted["status"], 101);
    assert_eq!(accepted["reachable"], true);
    assert_eq!(accepted["heartbeat_interval_ms"], INTERVAL_MS);
    assert_eq!(accepted["error"], Value::Null);
    assert!(accepted.get("failed_phase").is_none());
    assert!(accepted.get("failure_reason").is_none());
}

async fn assert_quiet(origins: &[TcpListener; 2]) {
    let (baseline, strategy) = tokio::join!(
        timeout(QUIET_WINDOW, origins[0].accept()),
        timeout(QUIET_WINDOW, origins[1].accept()),
    );
    assert!(
        baseline.is_err() && strategy.is_err(),
        "Gateway probe opened an extra origin connection"
    );
}

pub(super) async fn serve_gateway_event(
    origin: &TcpListener,
    acceptor: &tokio_rustls::TlsAcceptor,
    (authority, path): (&str, &str),
    event: String,
    ping_first: bool,
) {
    let (tcp, _) = origin.accept().await.unwrap();
    let tls = acceptor.accept(tcp).await.unwrap();
    let mut websocket = accept_hdr_async(tls, GatewayRequestCheck { authority, path })
        .await
        .unwrap();
    if ping_first {
        websocket
            .send(Message::Ping(bytes::Bytes::from_static(PING_PAYLOAD)))
            .await
            .unwrap();
    }
    websocket.send(Message::Text(event.into())).await.unwrap();
    await_close(websocket, ping_first).await;
}

use futures::{SinkExt, StreamExt};
use tokio_tungstenite::{
    accept_hdr_async,
    tungstenite::{
        Error, Message,
        error::ProtocolError,
        handshake::server::{Callback, ErrorResponse, Request, Response},
    },
};

struct GatewayRequestCheck<'a> {
    authority: &'a str,
    path: &'a str,
}

impl Callback for GatewayRequestCheck<'_> {
    fn on_request(self, request: &Request, response: Response) -> Result<Response, ErrorResponse> {
        assert_eq!(request.version(), http::Version::HTTP_11);
        assert_eq!(request.method(), http::Method::GET);
        assert_eq!(
            request.headers()[http::header::HOST].to_str().unwrap(),
            self.authority
        );
        assert_eq!(request.uri().path_and_query().unwrap().as_str(), self.path);
        Ok(response)
    }
}

async fn await_close(mut websocket: GatewaySocket, ping_first: bool) {
    loop {
        match websocket.next().await {
            Some(Ok(Message::Pong(data))) if ping_first => assert_eq!(data.as_ref(), PING_PAYLOAD),
            Some(Ok(Message::Close(_))) | None => break,
            Some(Err(Error::Protocol(ProtocolError::ResetWithoutClosingHandshake))) => break,
            Some(Err(Error::Io(error)))
                if matches!(
                    error.kind(),
                    ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset
                ) =>
            {
                break;
            }
            result => {
                panic!("expected the Gateway probe to close without application frames: {result:?}")
            }
        }
    }
}

type GatewaySocket = tokio_tungstenite::WebSocketStream<tokio_rustls::server::TlsStream<TcpStream>>;

const INTERVAL_MS: u64 = 41_250;
const PATH: &str = "/gateway?v=10&encoding=json";
const PING_PAYLOAD: &[u8] = b"gateway fixture";
