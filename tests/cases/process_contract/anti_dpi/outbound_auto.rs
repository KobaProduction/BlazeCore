use std::{io, net::SocketAddr, time::Duration};

use futures::FutureExt;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use super::{
    Process, RESPONSE,
    diagnostics::{SECRET, connections_snapshot},
    read_client_hello, relay_tls_record, replace_config, tls_pair_for_names,
    try_socks_connection_at,
};

#[path = "outbound_auto/http3.rs"]
mod http3;
#[path = "outbound_auto/quic_v2.rs"]
mod quic_v2;

const HOST: &str = "localhost";
const USER_REQUEST: &[u8] = b"GET /app HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
const HAS_NETWORK_OBSERVER: bool = cfg!(any(target_os = "linux", windows));

fn config(proxy: SocketAddr, gateway: SocketAddr, dns: SocketAddr, ca: &str) -> Value {
    json!([
        {"pem": "probe-ca", "data": ca},
        {"global_settings": {"anti_dpi_profiles": {
            "rejected": {"strategy": "tls_record_split", "record_split_offsets": [8]},
            "working": {"strategy": "tls_record_split", "record_split_offsets": [4]},
        }}},
        {
            "address": proxy,
            "protocol": {"type": "socks"},
            "dns": {"servers": format!("udp://{dns}"), "hosts": {(HOST): "127.0.0.1"}},
            "rules": route_rules(gateway),
        },
    ])
}

async fn request(proxy: SocketAddr, port: u16, connector: &TlsConnector) -> io::Result<Vec<u8>> {
    let (client, tap) = tokio::io::duplex(64 * 1024);
    let (response, ()) = tokio::try_join!(
        https_request(client, connector),
        relay_application(proxy, port, tap)
    )?;
    Ok(response)
}

async fn relay_application(
    proxy: SocketAddr,
    port: u16,
    mut tap: tokio::io::DuplexStream,
) -> io::Result<()> {
    // Prepare the hello outside the inspection window, but send it only after SOCKS success.
    let hello = read_client_hello(&mut tap).await;
    let mut socks = try_socks_connection_at(proxy, HOST, port).await?;
    socks.write_all(&hello.wire).await?;
    tokio::io::copy_bidirectional(&mut tap, &mut socks).await?;
    Ok(())
}

async fn https_request(
    stream: tokio::io::DuplexStream,
    connector: &TlsConnector,
) -> io::Result<Vec<u8>> {
    let mut tls = connector.connect(HOST.try_into().unwrap(), stream).await?;
    tls.write_all(USER_REQUEST).await?;
    let mut response = Vec::new();
    tls.read_to_end(&mut response).await?;
    tls.shutdown().await?;
    Ok(response)
}

async fn assert_request(proxy: SocketAddr, port: u16, connector: &TlsConnector) {
    // Fail inside the joined client future before a server waits for a connection that cannot arrive.
    let response = request(proxy, port, connector)
        .await
        .unwrap_or_else(|error| panic!("HTTPS via SOCKS {proxy} to {HOST}:{port} failed: {error}"));
    assert_eq!(response, RESPONSE);
}

async fn serve_request(origin: &TcpListener, acceptor: &TlsAcceptor, path: &str) {
    serve_response(origin, acceptor, path, RESPONSE).await;
}

async fn serve_response(origin: &TcpListener, acceptor: &TlsAcceptor, path: &str, response: &[u8]) {
    let mut tls = accept_request(origin, acceptor, path).await;
    tls.write_all(response).await.unwrap();
    tls.shutdown().await.unwrap();
}

async fn accept_request(
    origin: &TcpListener,
    acceptor: &TlsAcceptor,
    path: &str,
) -> tokio_rustls::server::TlsStream<TcpStream> {
    let (stream, _) = origin.accept().await.unwrap();
    let mut tls = BufReader::new(acceptor.accept(stream).await.unwrap());
    assert_eq!(tls.get_ref().get_ref().1.server_name(), Some(HOST));
    let mut line = String::new();
    tls.read_line(&mut line).await.unwrap();
    assert_eq!(line, format!("GET {path} HTTP/1.1\r\n"));
    loop {
        line.clear();
        assert_ne!(tls.read_line(&mut line).await.unwrap(), 0);
        if line == "\r\n" {
            return tls.into_inner();
        }
    }
}

fn reserve_controller(config: &mut Value) -> std::net::TcpListener {
    let controller = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    config.as_array_mut().unwrap().push(json!({
        "clash_api_address": controller.local_addr().unwrap(), "secret": SECRET,
    }));
    controller
}

struct SelectionView {
    controller: SocketAddr,
    profile: &'static str,
    outcome: &'static str,
}

impl SelectionView {
    async fn assert_active(self, destination: SocketAddr) {
        let snapshot = connections_snapshot(self.controller).await;
        let destination_port = destination.port().to_string();
        let connection = snapshot["connections"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["metadata"]["destinationPort"] == destination_port)
            .unwrap_or_else(|| panic!("expected a live application flow: {snapshot}"));
        assert_eq!(
            connection["blazecoreAutoSelection"],
            json!({"profile": self.profile, "outcome": self.outcome}),
        );
    }
}

#[tokio::test]
async fn explicit_fallback_follows_authenticated_candidate_exhaustion() {
    let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (stand, view) = HttpsStand::start(gateway, Selection::ExplicitFallback).await;
    stand.fallback(view).await;
}

async fn serve_rejected_probe(gateway: &TcpListener, origin: &TcpListener, acceptor: &TlsAcceptor) {
    let (record, ()) = tokio::join!(
        relay_tls_record(gateway, origin.local_addr().unwrap(), false),
        serve_response(
            origin,
            acceptor,
            "/probe",
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 2\r\nConnection: close\r\n\r\nNO",
        ),
    );
    assert_eq!(record, 8, "the probe must use the configured candidate");
}

async fn serve_candidate_round(
    gateway: &TcpListener,
    origin: &TcpListener,
    acceptor: &TlsAcceptor,
) {
    let origin_addr = origin.local_addr().unwrap();
    assert_eq!(relay_tls_record(gateway, origin_addr, true).await, 8);
    let (record, ()) = tokio::join!(
        relay_tls_record(gateway, origin_addr, true),
        serve_request(origin, acceptor, "/probe"),
    );
    assert_eq!(record, 4, "the second candidate must reach the HTTPS probe");
}

async fn serve_selected_flow(
    gateway: &TcpListener,
    origin: &TcpListener,
    acceptor: &TlsAcceptor,
    selection: Option<SelectionView>,
) {
    let (record, ()) = tokio::join!(
        relay_tls_record(gateway, origin.local_addr().unwrap(), true),
        async {
            let mut tls = accept_request(origin, acceptor, "/app").await;
            if let Some(selection) = selection {
                selection.assert_active(gateway.local_addr().unwrap()).await;
            }
            tls.write_all(RESPONSE).await.unwrap();
            tls.shutdown().await.unwrap();
        },
    );
    assert_eq!(
        record, 4,
        "application flow must use the four-byte TLS record"
    );
}

async fn check_reloaded_route(
    proxy: SocketAddr,
    gateway: &TcpListener,
    origin: SocketAddr,
    connector: &TlsConnector,
) {
    let port = gateway.local_addr().unwrap().port();
    let (result, record) = timeout(Duration::from_secs(8), async {
        tokio::join!(
            request(proxy, port, connector),
            relay_tls_record(gateway, origin, true)
        )
    })
    .await
    .expect("the reloaded route did not fail promptly after its only probe was rejected");
    assert_eq!(
        record, 8,
        "the reloaded rule must try its current candidate"
    );
    assert_closed_route(result);
    assert!(
        gateway.accept().now_or_never().is_none(),
        "the failed probe must not open another upstream connection"
    );
}

fn assert_closed_route(result: io::Result<Vec<u8>>) {
    let error = result.expect_err("an unconfirmed profile must not relay the user request");
    assert!(
        matches!(
            error.kind(),
            io::ErrorKind::ConnectionRefused
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::UnexpectedEof
                | io::ErrorKind::BrokenPipe
        ),
        "expected the route to close, got {error:?}"
    );
}

#[tokio::test]
async fn real_https_selects_applied_profile_only_for_the_configured_authority() {
    let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ordinary_gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (mut stand, view) = HttpsStand::start(gateway, Selection::Verified).await;
    stand.check_selection(view).await;
    stand.check_cached().await;
    stand.check_ordinary(&ordinary_gateway).await;
    stand.reload().await;
}

fn route_rules(gateway: SocketAddr) -> Value {
    json!([
        {
            "conditions": {"all": [{"network": "tcp"}, {"destination_port": [gateway.port()]}]},
            "anti_dpi_auto": {
                "target": format!("https://{HOST}:{}/probe", gateway.port()),
                "profiles": ["rejected", "working"],
                "ca_pem": "probe-ca",
            },
        },
        {"conditions": {"all": [{"network": "tcp"}, {"domain": [HOST]}]}},
        "block-all",
    ])
}

struct Running {
    core: Process,
    _directory: tempfile::TempDir,
    path: std::path::PathBuf,
    config: Value,
}
struct HttpsStand {
    running: Running,
    _dns: UdpSocket,
    proxy: SocketAddr,
    selected: SocketAddr,
    gateway: TcpListener,
    origin: TcpListener,
    connector: TlsConnector,
    acceptor: TlsAcceptor,
}
enum Selection {
    ExplicitFallback,
    Verified,
}
impl Selection {
    fn configure(&self, config: &mut Value) {
        if matches!(self, Self::ExplicitFallback) {
            config[1]["global_settings"]["anti_dpi_profiles"]["rescue"] =
                config[1]["global_settings"]["anti_dpi_profiles"]["working"].clone();
            let auto = &mut config[2]["rules"][0]["anti_dpi_auto"];
            auto["profiles"] = json!(["rejected"]);
            auto["fallback_profile"] = json!("rescue");
        }
    }
    fn view(&self, controller: SocketAddr) -> SelectionView {
        let (profile, outcome) = match self {
            Self::ExplicitFallback => ("rescue", "fallback"),
            Self::Verified => ("working", "verified"),
        };
        SelectionView {
            controller,
            profile,
            outcome,
        }
    }
}
impl HttpsStand {
    async fn start(gateway: TcpListener, mode: Selection) -> (Self, SelectionView) {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (reservation, proxy) = reserve_proxy();
        let selected = gateway.local_addr().unwrap();
        let (connector, acceptor, ca) = stand_tls();
        let (running, view) =
            Running::launch(mode, reservation, selected, dns.local_addr().unwrap(), &ca).await;
        let stand = Self {
            running,
            _dns: dns,
            proxy,
            selected,
            gateway,
            origin,
            connector,
            acceptor,
        };
        (stand, view)
    }
    async fn fallback(&self, view: SelectionView) {
        timeout(Duration::from_secs(8), async {
            self.request_fallback(Some(view)).await;
            self.request_fallback(None).await;
        })
        .await
        .expect("explicit fallback after candidate exhaustion did not finish");
    }
    async fn check_selection(&self, view: SelectionView) {
        let deadline = Duration::from_secs(8);
        timeout(deadline, async {
            tokio::join!(
                assert_request(self.proxy, self.selected.port(), &self.connector),
                async {
                    serve_candidate_round(&self.gateway, &self.origin, &self.acceptor).await;
                    serve_selected_flow(&self.gateway, &self.origin, &self.acceptor, Some(view))
                        .await;
                }
            )
        })
        .await
        .expect("automatic profile selection over local SOCKS did not finish");
    }
    async fn check_cached(&self) {
        let deadline = Duration::from_secs(8);

        timeout(deadline, async {
            tokio::join!(
                assert_request(self.proxy, self.selected.port(), &self.connector),
                async {
                    if !HAS_NETWORK_OBSERVER {
                        serve_candidate_round(&self.gateway, &self.origin, &self.acceptor).await;
                    }
                    serve_selected_flow(&self.gateway, &self.origin, &self.acceptor, None).await;
                }
            )
        })
        .await
        .expect("a second request to the selected authority did not finish");
    }
    async fn check_ordinary(&self, ordinary_gateway: &TcpListener) {
        let port = ordinary_gateway.local_addr().unwrap().port();
        let deadline = Duration::from_secs(8);

        let ((), record, ()) = timeout(deadline, async {
            tokio::join!(
                assert_request(self.proxy, port, &self.connector),
                relay_tls_record(ordinary_gateway, self.origin.local_addr().unwrap(), false),
                serve_request(&self.origin, &self.acceptor, "/app"),
            )
        })
        .await
        .expect("the request to a different authority did not finish");
        assert!(
            record > 8,
            "the other port must get an ordinary TLS connection"
        );
    }
    async fn reload(&mut self) {
        self.running.config[2]["rules"][0]["anti_dpi_auto"]["profiles"] = json!(["rejected"]);
        replace_config(&self.running.path, &self.running.config);
        self.running.core.wait_for("Servers ready").await;
        check_reloaded_route(
            self.proxy,
            &self.gateway,
            self.origin.local_addr().unwrap(),
            &self.connector,
        )
        .await;
    }
}

impl Running {
    async fn launch(
        mode: Selection,
        reservation: std::net::TcpListener,
        selected: SocketAddr,
        dns: SocketAddr,
        ca: &str,
    ) -> (Self, SelectionView) {
        let proxy = reservation.local_addr().unwrap();

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config.json");
        let mut config = config(proxy, selected, dns, ca);
        mode.configure(&mut config);
        let controller = reserve_controller(&mut config);
        let view = mode.view(controller.local_addr().unwrap());
        replace_config(&path, &config);
        drop((reservation, controller));
        let core = Self::start_mode(mode, &path).await;
        let running = Self {
            core,
            _directory: directory,
            path,
            config,
        };
        (running, view)
    }

    async fn start_mode(mode: Selection, path: &std::path::Path) -> Process {
        let args: &[&str] = match mode {
            Selection::ExplicitFallback => &["--no-reload"],
            Selection::Verified => &[],
        };
        let mut core = Process::start(path, args);
        core.wait_for("Servers ready").await;
        core
    }
}

impl HttpsStand {
    async fn request_fallback(&self, view: Option<SelectionView>) {
        tokio::join!(
            assert_request(self.proxy, self.selected.port(), &self.connector),
            async {
                if view.is_some() || !HAS_NETWORK_OBSERVER {
                    serve_rejected_probe(&self.gateway, &self.origin, &self.acceptor).await;
                }
                serve_selected_flow(&self.gateway, &self.origin, &self.acceptor, view).await;
            }
        );
    }
}

fn stand_tls() -> (TlsConnector, TlsAcceptor, String) {
    tls_pair_for_names(&[HOST], true, None, &rustls::version::TLS13)
}

fn reserve_proxy() -> (std::net::TcpListener, SocketAddr) {
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = reservation.local_addr().unwrap();
    (reservation, proxy)
}
