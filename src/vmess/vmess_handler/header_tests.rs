use super::*;
use crate::async_stream::{AsyncShutdownMessageExt, test_streams::FlushGatedStream};
use crate::prepend_stream::PrependStream;
use crate::resolver::NativeResolver;
use crate::routing::ingress::{
    UdpSetup,
    fixed::{
        DeadlineProfile, EarlyAction, FixedError, FixedInbound, FixedRequest, FixedSetup,
        FixedUdpIngress, FixedUdpSetup,
    },
    session::SessionUdpIngress,
};
use crate::socket_util::EgressSockets;
use crate::tcp::chain_builder::ClientTransportFactory;
use crate::thread_util::WorkerCount;
use crate::vless::VlessMessageStream;
use parking_lot::Mutex;
use std::future::poll_fn;
use std::net::SocketAddr;
use std::pin::Pin;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadBuf};

struct TestFixedUdpSetup {
    destination: NetLocation,
    source: SocketAddr,
    resolver: Arc<dyn Resolver>,
    outbound: Mutex<Option<DuplexStream>>,
}

#[async_trait]
impl FixedUdpSetup for TestFixedUdpSetup {
    async fn setup(
        &self,
        _: &mut dyn FixedInbound,
        resolver: &Arc<dyn Resolver>,
        request: FixedRequest,
    ) -> Result<FixedSetup, FixedError> {
        assert!(Arc::ptr_eq(resolver, &self.resolver));
        assert_eq!(request.destination, self.destination);
        assert_eq!(request.source, Some(self.source));
        assert_eq!(request.early_action, EarlyAction::None);
        assert_eq!(request.deadlines, DeadlineProfile::WholeSetup);
        let outbound = self.outbound.lock().take().expect("one fixed UDP setup");
        Ok(FixedSetup {
            outbound: UdpSetup {
                stream: Box::new(VlessMessageStream::new(outbound)),
                reply_identity: request.destination,
                disposition: blazecore_application::datagram_setup::Disposition::Forwarding,
            },
            reply: Default::default(),
            initial_flush_done: false,
        })
    }
}

use crate::clock::RuntimeClock;
use crate::config::ResolvedServerProxyConfig;
use crate::resources::ResourceScope;
use crate::tcp::tcp_server_handler_factory::{
    HandlerServices, ServerSecurity, create_tcp_server_handler_shared,
};
use crate::vmess::Replay;
fn udp_setup() -> (Arc<TestFixedUdpSetup>, DuplexStream) {
    let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
    let source = "198.51.100.7:24000".parse().unwrap();
    let destination = NetLocation::from_str("192.0.2.10:5353", None).unwrap();
    let (outbound, target) = tokio::io::duplex(256);
    let setup = Arc::new(TestFixedUdpSetup {
        destination,
        source,
        resolver,
        outbound: Mutex::new(Some(outbound)),
    });
    (setup, target)
}
fn factory<'a>(
    resources: &'a Arc<ResourceScope>,
    clock: &'a Arc<RuntimeClock>,
) -> ClientTransportFactory<'a> {
    ClientTransportFactory::new(
        resources,
        WorkerCount::STANDALONE,
        clock,
        &EgressSockets::Standalone,
    )
}
fn udp_handler(
    setup: &Arc<TestFixedUdpSetup>,
    uuid: &str,
    udp_enabled: bool,
    clock: &Arc<RuntimeClock>,
    resources: &Arc<ResourceScope>,
) -> VmessTcpServerHandler {
    let factory = factory(resources, clock);
    let selector = Arc::new(ClientProxySelector::new(Vec::new()));
    VmessTcpServerHandler::with_replay(
        "aes-128-gcm",
        uuid,
        udp_enabled,
        (
            VmessRoutes {
                session_udp: SessionUdpIngress::new(selector.clone()),
                selector,
                fixed_udp: FixedUdpIngress::new(setup.clone()),
            },
            Arc::new(NativeResolver::new()),
        ),
        &factory,
        Arc::new(Replay::new(clock.clone())),
    )
    .unwrap()
}
async fn first_packet(
    uuid: &str,
    destination: NetLocation,
) -> (Box<dyn AsyncMessageStream>, DuplexStream, Vec<u8>) {
    let client_handler = VmessTcpClientHandler::new("aes-128-gcm", uuid, true).unwrap();
    let (transport, mut wire) = tokio::io::duplex(4096);
    let mut client = client_handler
        .setup_client_udp_bidirectional(Box::new(transport), ResolvedLocation::new(destination))
        .await
        .unwrap();
    poll_fn(|cx| Pin::new(&mut *client).poll_write_message(cx, b"data"))
        .await
        .unwrap();
    poll_fn(|cx| Pin::new(&mut *client).poll_flush_message(cx))
        .await
        .unwrap();

    // Deliver the command and first datagram together in the server's initial read.
    let mut request = Vec::with_capacity(4096);
    wire.read_buf(&mut request).await.unwrap();
    (client, wire, request)
}
fn offset(handler: &VmessTcpServerHandler, request: &[u8]) -> i64 {
    let auth_id: [u8; 16] = request[..16].try_into().unwrap();
    // Keep the randomized AuthID away from the replay window's edge.
    let timestamp =
        i64::try_from(handler.authentication.static_timestamp(auth_id).unwrap()).unwrap();
    let now = i64::try_from(unix_time_secs(SystemTime::now()).unwrap()).unwrap();
    (timestamp - now) * 1_000_000
}
async fn exchange(mut client: Box<dyn AsyncMessageStream>, mut target: DuplexStream) {
    let mut forwarded = [0; 6];
    target.read_exact(&mut forwarded).await.unwrap();
    assert_eq!(&forwarded, b"\x00\x04data");
    target.write_all(b"\x00\x05reply").await.unwrap();

    let mut bytes = [0; 32];
    let mut received = ReadBuf::new(&mut bytes);
    poll_fn(|cx| Pin::new(&mut *client).poll_read_message(cx, &mut received))
        .await
        .unwrap();
    assert_eq!(received.filled(), b"reply");

    client.shutdown_message().await.unwrap();
    let mut remaining = Vec::new();
    target.read_to_end(&mut remaining).await.unwrap();
    assert!(remaining.is_empty(), "first datagram was replayed twice");
}
async fn exercise_command_two(udp_enabled: bool) {
    let uuid = crate::uuid_util::generate_uuid();
    let resources = crate::resources::test_support::new_scope(Default::default());
    let clock = Arc::default();
    let (setup, target) = udp_setup();
    let handler = udp_handler(&setup, &uuid, udp_enabled, &clock, &resources);
    let (client, wire, request) = first_packet(&uuid, setup.destination.clone()).await;
    let _clock_sample = crate::clock::test_offset(&clock, offset(&handler, &request));
    let inbound = PrependStream::new(
        FlushGatedStream::new(wire).with_peer_addr(setup.source),
        Some(request.into_boxed_slice()),
    );
    drive(handler, inbound, &resources, setup, client, target).await;
}
async fn drive(
    handler: VmessTcpServerHandler,
    inbound: impl AsyncStream + 'static,
    resources: &Arc<ResourceScope>,
    setup: Arc<TestFixedUdpSetup>,
    client: Box<dyn AsyncMessageStream>,
    target: DuplexStream,
) {
    let udp_enabled = handler.udp_enabled;
    let resolver = setup.resolver.clone();
    let driver =
        crate::tcp::tcp_server::process_stream(inbound, Arc::new(handler), resolver, resources);

    if !udp_enabled {
        let error = driver.await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("UDP not enabled"), "{error}");
        assert!(setup.outbound.lock().is_some());
        return;
    }
    let (result, ()) = tokio::join!(driver, exchange(client, target));
    result.unwrap();
    assert!(setup.outbound.lock().is_none());
}

#[tokio::test]
async fn command_two_preserves_fixed_udp_wire_contract() {
    tokio::time::timeout(Duration::from_secs(5), async {
        exercise_command_two(true).await;
        exercise_command_two(false).await;
    })
    .await
    .expect("VMess command 2 did not complete");
}

fn clock_server(
    uuid: &str,
    resources: &Arc<ResourceScope>,
    clock: &Arc<RuntimeClock>,
    replay: Arc<Replay>,
) -> VmessTcpServerHandler {
    let factory = factory(resources, clock);
    let selector = Arc::new(ClientProxySelector::new(Vec::new()));
    VmessTcpServerHandler::with_replay(
        "none",
        uuid,
        true,
        (
            VmessTcpServerHandler::routes(selector),
            Arc::new(NativeResolver::new()),
        ),
        &factory,
        replay,
    )
    .unwrap()
}
async fn write_auth_id(client: &VmessTcpClientHandler, transport: DuplexStream, udp: bool) {
    let target = ResolvedLocation::new(NetLocation::from_str("127.0.0.1:443", None).unwrap());
    if udp {
        client
            .setup_client_udp_bidirectional(Box::new(transport), target)
            .await
            .unwrap();
    } else {
        client
            .setup_client_tcp_stream(Box::new(transport), target)
            .await
            .unwrap();
    }
}
async fn generated_at(client: &VmessTcpClientHandler, server: &VmessTcpServerHandler, udp: bool) {
    let (transport, mut wire) = tokio::io::duplex(4096);
    let before = unix_time_secs(SystemTime::now()).unwrap();
    write_auth_id(client, transport, udp).await;
    let mut auth_id = [0; 16];
    wire.read_exact(&mut auth_id).await.unwrap();
    let after = unix_time_secs(SystemTime::now()).unwrap();
    let generated = server.authentication.static_timestamp(auth_id).unwrap();
    let earliest = before + 600 - AUTH_ID_TIME_WINDOW_SECS;
    let latest = after + 600 + AUTH_ID_TIME_WINDOW_SECS;
    assert!(
        (earliest..=latest).contains(&generated),
        "UDP {udp}: timestamp {generated}, expected {earliest}..={latest}"
    );
}
async fn generated_ids(client: &VmessTcpClientHandler, server: &VmessTcpServerHandler) {
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        for udp in [false, true] {
            generated_at(client, server, udp).await;
        }
    })
    .await
    .expect("VMess setup did not produce an AuthID");
}
fn verify_high_water(clock: &Arc<RuntimeClock>, replay: &Replay, raw: u64) {
    let identity = rand::random();
    let auth_id = rand::random();
    replay.admit(identity, auth_id, raw + 600).unwrap();
    assert!(replay.admit(identity, auth_id, raw + 600).is_err());
    independent_clock(identity, auth_id);
    let _forward = crate::clock::test_offset(clock, 1_200_000_000);
    assert!(replay.admit(identity, rand::random(), 0).is_err());
    let _backward = crate::clock::test_offset(clock, 600_000_000);
    let error = replay
        .admit(identity, rand::random(), raw + 600)
        .unwrap_err();
    assert!(error.to_string().contains("clock rollback"));
    let _recovered = crate::clock::test_offset(clock, 1_200_000_000);
    let timestamp = clock.unix_seconds().unwrap();
    let auth_id = rand::random();
    replay.admit(identity, auth_id, timestamp).unwrap();
    assert!(replay.admit(identity, auth_id, timestamp).is_err());
}

fn independent_clock(identity: [u8; 16], auth_id: [u8; 16]) {
    let independent = Arc::new(crate::clock::RuntimeClock::default());
    let independent_replay = super::super::Replay::new(independent.clone());
    independent_replay
        .admit(identity, auth_id, independent.unix_seconds().unwrap())
        .unwrap();
}
#[tokio::test]
async fn corrected_clock_drives_generation_and_preserves_replay_high_water() {
    const CHILD: &str = "BLAZECORE_VMESS_CLOCK_CHILD";
    if std::env::var_os(CHILD).is_none() {
        blazecore_test_support::isolated::run_isolated(
            "vmess::vmess_handler::header_tests::corrected_clock_drives_generation_and_preserves_replay_high_water",
            CHILD,
            "1",
        );
        return;
    }
    let uuid = crate::uuid_util::generate_uuid();
    let clock = Arc::new(crate::clock::RuntimeClock::default());
    let replay = Arc::new(super::super::Replay::new(clock.clone()));
    let client = VmessTcpClientHandler::with_clock("none", &uuid, true, clock.clone()).unwrap();
    let resources = crate::resources::test_support::new_scope(Default::default());
    let server = clock_server(&uuid, &resources, &clock, replay.clone());
    let raw = unix_time_secs(SystemTime::now()).unwrap();
    let _first = crate::clock::test_offset(&clock, 600_000_000);
    generated_ids(&client, &server).await;
    verify_high_water(&clock, &replay, raw);
}
fn check_unsupported(name: &str, uuid: &str) {
    let expected = format!("unsupported VMess cipher: {name}");
    let server = VmessTcpServerHandler::new(
        name,
        uuid,
        false,
        Arc::new(ClientProxySelector::new(vec![])),
        Arc::new(crate::resolver::NativeResolver::new()),
        &crate::resources::test_support::new_scope(Default::default()),
    );
    let client = VmessTcpClientHandler::new(name, uuid, false);
    for error in [
        DataCipher::try_from(name).unwrap_err(),
        server.unwrap_err(),
        client.unwrap_err(),
    ] {
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(error.to_string(), expected);
    }
}
#[test]
fn configured_ciphers_share_one_fallible_parser() {
    for (name, cipher) in [
        ("", DataCipher::Any),
        ("any", DataCipher::Any),
        ("none", DataCipher::None),
        ("aes-128-gcm", DataCipher::Aes128Gcm),
        ("chacha20-poly1305", DataCipher::ChaCha20Poly1305),
        ("chacha20-ietf-poly1305", DataCipher::ChaCha20Poly1305),
    ] {
        assert_eq!(DataCipher::try_from(name).unwrap(), cipher);
    }
    let uuid = crate::uuid_util::generate_uuid();
    for name in ["auto", "AES-128-GCM", "unsupported"] {
        check_unsupported(name, &uuid);
    }
}
fn cases(client: &VmessTcpClientHandler) -> [([u8; 16], std::io::ErrorKind); 4] {
    let make_auth_id = |valid, time| test_auth_id(client, valid, time);
    let now = unix_time_secs(SystemTime::now()).unwrap();
    [
        (make_auth_id(false, now), std::io::ErrorKind::InvalidData),
        (
            make_auth_id(true, now.saturating_sub(121)),
            std::io::ErrorKind::InvalidData,
        ),
        (
            make_auth_id(true, now),
            std::io::ErrorKind::ConnectionAborted,
        ),
        (
            make_auth_id(true, now),
            std::io::ErrorKind::PermissionDenied,
        ),
    ]
}

fn test_auth_id(client: &VmessTcpClientHandler, valid_checksum: bool, timestamp: u64) -> [u8; 16] {
    let mut id = [0; 16];
    id[..8].copy_from_slice(&timestamp.to_be_bytes());
    let checksum = super::super::crc32::crc32c(&id[..12]) ^ u32::from(!valid_checksum);
    id[12..].copy_from_slice(&checksum.to_be_bytes());
    client
        .aead_encrypting_key
        .less_safe_encrypt(&mut id, EncryptionContext::None)
        .unwrap();
    id
}
async fn reject(handler: Box<dyn TcpServerHandler>, id: [u8; 16], expected: std::io::ErrorKind) {
    let (server, mut peer) = tokio::io::duplex(64);
    peer.write_all(&id).await.unwrap();
    drop(peer);
    let error = match handler.setup_server_stream(Box::new(server)).await {
        Err(error) => error,
        Ok(_) => panic!("header unexpectedly accepted"),
    };
    assert_eq!(error.kind(), expected, "{error}");
}
fn handler(
    uuid: &str,
    selector: &Arc<ClientProxySelector>,
    resolver: &Arc<dyn Resolver>,
    factory: &ClientTransportFactory<'_>,
    security: &ServerSecurity,
) -> Box<dyn TcpServerHandler> {
    create_tcp_server_handler_shared(
        ResolvedServerProxyConfig::Vmess {
            cipher: "none".into(),
            user_id: Some(uuid.to_owned()),
            managed_users: false,
            udp_enabled: false,
        },
        selector,
        resolver,
        None,
        &mut HandlerServices::for_workers(factory, security),
    )
    .unwrap()
}
#[tokio::test]
async fn replay_protection_survives_handler_recreation() {
    let uuid = crate::uuid_util::generate_uuid();
    let client = VmessTcpClientHandler::new("none", &uuid, false).unwrap();
    let resources = crate::resources::test_support::new_scope(Default::default());
    let security = ServerSecurity::new(Arc::default());
    let factory = ClientTransportFactory::new(
        &resources,
        WorkerCount::STANDALONE,
        security.clock(),
        &EgressSockets::Standalone,
    );
    let selector = Arc::new(ClientProxySelector::new(vec![]));
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    for (id, expected) in cases(&client) {
        let handler = handler(&uuid, &selector, &resolver, &factory, &security);
        reject(handler, id, expected).await;
    }
}
#[tokio::test]
async fn decrypted_header_reads_are_bounded_and_non_consuming_on_error() {
    for len in [0, 1, 16, 37, 38] {
        let (stream, _) = tokio::io::duplex(1);
        let mut reader = AeadHeaderReader {
            server_stream: Box::new(stream),
            decrypted_header: vec![7; len],
            cursor: 0,
        };
        assert_eq!(reader.read_slice_into(&mut [0; 38]).is_ok(), len == 38);
        if len < 38 {
            assert_eq!(reader.cursor, 0);
            reader.read_slice_into(&mut vec![0; len]).unwrap();
        }
        reader.read_slice_into(&mut []).unwrap();
        assert_eq!(
            reader.read_slice_into(&mut [0]).unwrap_err().kind(),
            std::io::ErrorKind::UnexpectedEof
        );
    }
}

#[test]
fn clock_before_epoch_is_an_error() {
    assert!(unix_time_secs(SystemTime::UNIX_EPOCH - std::time::Duration::from_secs(1)).is_err());
    assert_eq!(unix_time_secs(SystemTime::UNIX_EPOCH).unwrap(), 0);
}
