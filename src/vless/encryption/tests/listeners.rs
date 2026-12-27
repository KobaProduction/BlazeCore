use std::{io, sync::Arc, time::Duration};

use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

use super::{
    compiled_server, fixture_settings,
    transports::{Tasks, echo, request},
};
use crate::{
    async_stream::AsyncStream, resolver::NativeResolver, vless::encryption::ClientEncryption,
};

const LIMIT: Duration = Duration::from_secs(10);
const UUID: &str = "550e8400-e29b-41d4-a716-446655440000";

async fn port() -> u16 {
    TcpListener::bind("0.0.0.0:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn listen(config: serde_json::Value) -> Tasks {
    let config = compiled_server(config);
    Tasks(
        crate::tcp::tcp_server::start_servers(
            crate::config::ResolvedConfig::Server(config),
            Arc::new(NativeResolver::new()),
            &crate::resources::test_support::new_scope(Default::default()),
        )
        .await
        .unwrap(),
    )
}

async fn exchange(stream: &mut (impl AsyncStream + ?Sized), target: u16) -> io::Result<()> {
    stream.write_all(&request(target, 1, false)).await?;
    stream.write_all(b"scope").await?;
    stream.flush().await?;
    let mut reply = [0; 7];
    stream.read_exact(&mut reply).await?;
    assert_eq!(&reply, b"\0\0scope");
    Ok(())
}

use crate::{
    address::{Address, NetLocation, ResolvedLocation},
    tcp::tcp_handler::TcpClientHandler,
    tls_client_handler::TlsClientHandler,
    websocket::WebsocketTcpClientHandler,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::{sync::Barrier, task::JoinSet};
fn counted_target(target: TcpListener, count: Arc<AtomicUsize>) -> Tasks {
    Tasks(vec![tokio::spawn(async move {
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                _result = target.accept() => {
                    let (mut stream, _) = _result.unwrap();
                    count.fetch_add(1, Ordering::SeqCst);
                    tasks.spawn(async move {
                        let (mut r, mut w) = stream.split();
                        let _ = tokio::io::copy(&mut r, &mut w).await;
                    });
                }
                _ = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }
    })])
}
async fn warm(client: &ClientEncryption, port: u16, target_port: u16) {
    let mut warm = client
        .handshake(TcpStream::connect(("127.0.0.1", port)).await.unwrap())
        .await
        .unwrap();
    exchange(&mut warm, target_port).await.unwrap();
    drop(warm);
}
async fn resume_flight(client: &ClientEncryption, target_port: u16) -> Vec<u8> {
    // Capture an unspent resumed flight, then race its identical bytes on both listeners.
    let (a, mut b) = tokio::io::duplex(8192);
    let mut resumed = client.handshake(a).await.unwrap();
    assert!(resumed.is_resumed());
    resumed
        .write_all(&request(target_port, 1, false))
        .await
        .unwrap();
    resumed.write_all(b"scope").await.unwrap();
    resumed.shutdown().await.unwrap();
    drop(resumed);
    let mut flight = Vec::new();
    b.read_to_end(&mut flight).await.unwrap();
    flight
}
async fn send_flight(i: usize, port: u16, barrier: Arc<Barrier>, flight: Vec<u8>) {
    let mut stream = TcpStream::connect((
        if i.is_multiple_of(2) {
            "127.0.0.1"
        } else {
            "127.0.0.2"
        },
        port,
    ))
    .await
    .unwrap();
    barrier.wait().await;
    stream.write_all(&flight).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut response = Vec::new();
    // A rejected flight may reset TCP with unread application bytes.
    // Wait for EOF/reset, not just the server's initial random prefix.
    if let Err(error) = stream.read_to_end(&mut response).await {
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    }
}
async fn race(port: u16, flight: Vec<u8>) {
    let barrier = Arc::new(Barrier::new(16));
    let mut tasks = JoinSet::new();
    for i in 0..16 {
        tasks.spawn(send_flight(i, port, barrier.clone(), flight.clone()));
    }
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
}
async fn echo_barrier(target_port: u16) {
    // A final echo drains the accept queue before the duplicate-count assertion.
    let mut sentinel = TcpStream::connect(("127.0.0.1", target_port))
        .await
        .unwrap();
    sentinel.write_all(b"done").await.unwrap();
    sentinel.read_exact(&mut [0; 4]).await.unwrap();
}
async fn bind_pair(decryption: String) -> (u16, Tasks) {
    let port = port().await;
    let listeners = listen(json!({
        "addresses":[format!("127.0.0.1:{port}"),format!("127.0.0.2:{port}")],
        "protocol":{"type":"vless","user_id":UUID,"decryption":decryption}
    }))
    .await;
    (port, listeners)
}
#[tokio::test]
async fn simultaneous_resumed_replays_across_bind_addresses_reach_destination_once() {
    timeout(LIMIT, async {
        let (encryption, decryption) = fixture_settings("random", true, &[32]);
        let client = ClientEncryption::new(&encryption).unwrap();
        let (port, mut listeners) = bind_pair(decryption).await;
        let target = TcpListener::bind("0.0.0.0:0").await.unwrap();
        let target_port = target.local_addr().unwrap().port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let mut destination = counted_target(target, accepted.clone());
        warm(&client, port, target_port).await;
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
        let flight = resume_flight(&client, target_port).await;
        race(port, flight).await;
        echo_barrier(target_port).await;
        assert_eq!(accepted.load(Ordering::SeqCst), 3);
        listeners.stop().await;
        destination.stop().await;
    })
    .await
    .unwrap();
}

#[derive(Debug)]
struct Carrier;

#[async_trait::async_trait]
impl crate::tcp::tcp_handler::TcpClientHandler for Carrier {
    async fn setup_client_tcp_stream(
        &self,
        stream: Box<dyn AsyncStream>,
        _: crate::address::ResolvedLocation,
    ) -> io::Result<crate::tcp::tcp_handler::TcpClientSetupResult> {
        Ok(crate::tcp::tcp_handler::TcpClientSetupResult {
            client_stream: stream,
            early_data: None,
        })
    }
}

struct ScopeTest {
    tls: bool,
    config: Arc<rustls::ClientConfig>,
    client: ClientEncryption,
    port: u16,
    target: u16,
}
async fn scoped_listeners(
    tls: bool,
    decryption: String,
) -> (u16, Tasks, Arc<rustls::ClientConfig>) {
    let cert =
        rcgen::generate_simple_self_signed(vec!["a.local".into(), "b.local".into()]).unwrap();
    let protocol = json!({"type":"vless","user_id":UUID,"decryption":decryption});
    let outer = if tls {
        let target = json!({"cert":cert.cert.pem(),"key":cert.signing_key.serialize_pem(),"protocol":protocol});
        json!({"type":"tls","tls_targets":{"a.local":target,"b.local":target}})
    } else {
        json!({"type":"websocket","targets":[
            {"matching_path":"/a","protocol":protocol},
            {"matching_path":"/b","protocol":protocol}
        ]})
    };
    let port = port().await;
    let listeners = listen(json!({
        "addresses":[format!("127.0.0.1:{port}"),format!("127.0.0.2:{port}")],"protocol":outer
    }))
    .await;
    (port, listeners, tls_config(cert.cert.der().clone()))
}
fn tls_config(der: rustls::pki_types::CertificateDer<'static>) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}
impl ScopeTest {
    fn wrapper(&self, scope: &str) -> Box<dyn TcpClientHandler> {
        if self.tls {
            Box::new(TlsClientHandler::new(
                self.config.clone(),
                None,
                format!("{scope}.local").try_into().unwrap(),
                Box::new(Carrier),
            ))
        } else {
            Box::new(WebsocketTcpClientHandler::new(
                "localhost:443".into(),
                Some(format!("/{scope}")),
                None,
                Default::default(),
                Box::new(Carrier),
            ))
        }
    }
    async fn connect(&self, scope: &str, ip: u8) -> Box<dyn AsyncStream> {
        let wrapper = self.wrapper(scope);
        let socket = TcpStream::connect((std::net::Ipv4Addr::new(127, 0, 0, ip), self.port))
            .await
            .unwrap();
        let location = ResolvedLocation::new(NetLocation::new(
            Address::Ipv4(std::net::Ipv4Addr::LOCALHOST),
            self.target,
        ));
        wrapper
            .setup_client_tcp_stream(Box::new(socket), location)
            .await
            .unwrap()
            .client_stream
    }
    async fn exercise(&self) {
        let cases = [
            ("a", 1, false, false),
            ("a", 2, true, false),
            ("b", 1, true, true),
            ("b", 1, false, false),
            ("b", 2, true, false),
            ("a", 2, true, true),
            ("a", 1, false, false),
        ];
        for (scope, ip, resumed, rejected) in cases {
            let carrier = self.connect(scope, ip).await;
            let mut stream = self.client.handshake(carrier).await.unwrap();
            assert_eq!(stream.is_resumed(), resumed);
            let failed = exchange(&mut stream, self.target).await.is_err();
            assert_eq!(failed, rejected, "tls={}, scope={scope}, ip={ip}", self.tls);
        }
    }
}
#[tokio::test]
async fn native_tickets_are_shared_across_bind_ips_but_isolated_by_sni_and_websocket_path() {
    timeout(LIMIT, async {
        for tls in [false, true] {
            exercise_scope(tls).await;
        }
    })
    .await
    .unwrap();
}

async fn exercise_scope(tls: bool) {
    let (encryption, decryption) = fixture_settings("native", true, &[32]);
    let client = ClientEncryption::new(&encryption).unwrap();
    let (port, mut listeners, config) = scoped_listeners(tls, decryption).await;
    let (target, mut destination) = echo().await;
    ScopeTest {
        tls,
        config,
        client,
        port,
        target,
    }
    .exercise()
    .await;
    listeners.stop().await;
    destination.stop().await;
}
