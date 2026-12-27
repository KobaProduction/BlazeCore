use super::*;

pub(super) async fn logical_upload() {
    let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (proxy_reservation, proxy) = reserve();
    let (controller_reservation, controller) = reserve();
    let destination = gateway.local_addr().unwrap();
    let config = upload_config(proxy, controller, destination);
    let _stand = launch(
        (proxy_reservation, controller_reservation),
        &config,
        &["--no-reload"],
    )
    .await;

    let ordinary =
        measure_tls_upload(proxy, controller, (&gateway, &origin), ORDINARY, false).await;
    let profiled =
        measure_tls_upload(proxy, controller, (&gateway, &origin), PROTECTED, true).await;
    assert_eq!(ordinary + 5, profiled);
}

pub(super) async fn coalesce() {
    let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = proxy_reservation.local_addr().unwrap();
    let destination = gateway.local_addr().unwrap();
    let config = coalesce_config(proxy, destination);
    let _stand = launch(proxy_reservation, &config, &["--no-reload"]).await;
    for (route, input, coalesce) in hello_cases() {
        check_coalesced_https(proxy, (&gateway, &origin), route, input, coalesce).await;
    }
}

async fn measure_tls_upload(
    proxy: SocketAddr,
    controller: SocketAddr,
    (gateway, origin): (&TcpListener, &TcpListener),
    route: &'static str,
    split: bool,
) -> usize {
    let (connector, acceptor, _) = tls_pair_with_options(false, None);
    let (client, mut tap) = tokio::io::duplex(16 * 1024);
    let request = request_observed_https(client, route, &connector);
    let relay = observe_upload((proxy, gateway, origin), route, &mut tap, controller, split);
    let ((), wire_bytes, ()) = timeout(Duration::from_secs(8), async {
        tokio::join!(request, relay, serve_https(origin, &acceptor))
    })
    .await
    .expect("the live TLS upload observation or HTTPS exchange did not complete");
    wire_bytes
}

async fn request_observed_https(
    stream: DuplexStream,
    name: &'static str,
    connector: &TlsConnector,
) {
    let mut tls = connector
        .connect(name.try_into().unwrap(), stream)
        .await
        .unwrap();
    tls.write_all(b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    tls.read_to_end(&mut response).await.unwrap();
    assert_eq!(response, RESPONSE);
    tls.shutdown().await.unwrap();
}

async fn finish_observed_tls_exchange(
    tap: &mut DuplexStream,
    socks: &mut TcpStream,
    upstream: &mut TcpStream,
    origin: SocketAddr,
    outgoing: &[u8],
) {
    let mut server = TcpStream::connect(origin).await.unwrap();
    server.write_all(outgoing).await.unwrap();
    tokio::try_join!(
        tokio::io::copy_bidirectional(tap, socks),
        tokio::io::copy_bidirectional(upstream, &mut server),
    )
    .unwrap();
}

async fn assert_live_tls_upload(controller: SocketAddr, source_port: &str, expected: u64) {
    loop {
        let rows = connections(controller).await;
        if let Some(upload) = rows.iter().find_map(|row| {
            (row["metadata"]["sourcePort"] == source_port)
                .then(|| row["upload"].as_u64().unwrap())
                .filter(|&bytes| bytes >= expected)
        }) {
            assert_eq!(upload, expected, "logical TCP upload before ServerHello");
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn read_client_hello(io: &mut (impl tokio::io::AsyncRead + Unpin)) -> ClientHelloRecords {
    let mut hello = ClientHelloRecords::default();
    loop {
        append_hello_record(io, &mut hello).await;
        if let Some(&[kind, hi, mid, lo]) = hello.payload.first_chunk::<4>() {
            assert_eq!(kind, 1);
            let expected = 4 + u32::from_be_bytes([0, hi, mid, lo]) as usize;
            assert!(hello.payload.len() <= expected);
            if hello.payload.len() == expected {
                return hello;
            }
        }
    }
}

async fn check_coalesced_https(
    proxy: SocketAddr,
    (gateway, origin): (&TcpListener, &TcpListener),
    route: &str,
    input: ClientHelloInput,
    coalesce: bool,
) {
    let (connector, acceptor, _) =
        tls_pair_with_version(input.enable_sni, Some(input.fragment_size), input.version);
    let (client, mut tap) = tokio::io::duplex(16 * 1024);
    let request = request_observed_https(client, PROTECTED, &connector);
    let relay = observe_coalescing((proxy, gateway, origin), route, &mut tap, input, coalesce);
    timeout(Duration::from_secs(8), async {
        tokio::join!(request, relay, serve_https(origin, &acceptor));
    })
    .await
    .expect("trusted HTTPS did not complete through the observed ClientHello");
}

const PIPELINE: &str = "pipeline.test";

fn upload_config(proxy: SocketAddr, controller: SocketAddr, destination: SocketAddr) -> Value {
    json!([
        {"global_settings": {"anti_dpi_profiles": {
            "tls-split": {"strategy": "tls_record_split", "record_split_offsets": [4]},
        }}},
        {"clash_api_address": controller, "secret": SECRET},
        {
            "address": proxy, "protocol": {"type": "socks"}, "sniff": false,
            "rules": [
                {"conditions": {"all": [{"network": "tcp"}, {"domain": [PROTECTED]}]},
                 "client_chain": "direct",
                 "anti_dpi": "tls-split", "override_address": destination},
                {"conditions": {"all": [{"network": "tcp"}, {"domain": [ORDINARY]}]},
                 "client_chain": "direct",
                 "override_address": destination},
                {"conditions": {"any_destination": true}, "action": "block"},
            ],
        },
    ])
}

fn coalesce_config(proxy: SocketAddr, destination: SocketAddr) -> Value {
    let tcp_route = |name: &str| json!({"all": [{"network": "tcp"}, {"domain": [name]}]});
    json!([
        coalescing_profiles(),
        {"client_group": "coalesced-direct", "client_chain": "direct", "anti_dpi": "coalesce"},
        {"client_group": "pipeline-direct", "client_chain": "direct", "anti_dpi": "coalescing-pipeline"},
        {
            "address": proxy, "protocol": {"type": "socks"}, "sniff": false,
            "rules": [
                {"conditions": tcp_route(ORDINARY), "client_chain": "direct", "override_address": destination},
                {"conditions": tcp_route(PROTECTED), "client_chain": "coalesced-direct", "override_address": destination},
                {"conditions": tcp_route(PIPELINE), "client_chain": "pipeline-direct", "override_address": destination},
                {"conditions": {"any_destination": true}, "action": "block"},
            ],
        },
    ])
}

#[derive(Default)]
struct ClientHelloRecords {
    wire: Vec<u8>,
    payload: Vec<u8>,
    record_lengths: Vec<usize>,
}

#[derive(Clone, Copy)]
struct ClientHelloInput {
    version: &'static rustls::SupportedProtocolVersion,
    fragment_size: usize,
    enable_sni: bool,
}

fn assert_split_records(original: &ClientHelloRecords, outgoing: &ClientHelloRecords, split: bool) {
    assert_eq!(outgoing.payload, original.payload);
    if split {
        assert_eq!(outgoing.record_lengths, [4, original.payload.len() - 4]);
        assert_eq!(outgoing.wire.len(), original.wire.len() + 5);
    } else {
        assert_eq!(outgoing.wire, original.wire);
    }
}

fn assert_fragmented(original: &ClientHelloRecords, input: ClientHelloInput) {
    assert!(
        (2..=3).contains(&original.record_lengths.len()),
        "expected genuinely fragmented ClientHello records: {:?}",
        original.record_lengths,
    );
    assert!(
        original.record_lengths.iter().copied().eq(original
            .payload
            .chunks(input.fragment_size)
            .map(<[u8]>::len)),
        "Rustls did not produce the configured original record sizes",
    );
}

fn assert_coalesced(original: &ClientHelloRecords, outgoing: &ClientHelloRecords, coalesce: bool) {
    assert!(
        outgoing.payload == original.payload,
        "the ClientHello handshake bytes changed"
    );
    if coalesce {
        assert_eq!(outgoing.record_lengths, [original.payload.len()]);
        assert_eq!(outgoing.wire[..3], original.wire[..3]);
        assert_eq!(outgoing.wire.len(), original.payload.len() + 5);
    } else {
        assert!(
            outgoing.wire == original.wire,
            "ordinary Direct altered TLS records"
        );
    }
}

type Observation<'a> = (SocketAddr, &'a TcpListener, &'a TcpListener);

async fn observe_upload(
    endpoints: Observation<'_>,
    route: &str,
    tap: &mut DuplexStream,
    controller: SocketAddr,
    split: bool,
) -> usize {
    let (proxy, gateway, origin) = endpoints;
    let mut socks = socks_connection(proxy, route).await;
    let source_port = socks.local_addr().unwrap().port().to_string();
    let original = send_original_hello(tap, &mut socks).await;

    let (mut upstream, _) = gateway.accept().await.unwrap();
    let outgoing = read_client_hello(&mut upstream).await;
    assert_split_records(&original, &outgoing, split);
    assert_live_tls_upload(controller, &source_port, original.wire.len() as u64).await;

    finish_observed_tls_exchange(
        tap,
        &mut socks,
        &mut upstream,
        origin.local_addr().unwrap(),
        &outgoing.wire,
    )
    .await;
    outgoing.wire.len()
}

async fn send_original_hello(
    tap: &mut DuplexStream,
    socks: &mut tokio::net::TcpStream,
) -> ClientHelloRecords {
    let original = read_client_hello(tap).await;
    assert_eq!(original.record_lengths, [original.payload.len()]);
    socks.write_all(&original.wire).await.unwrap();
    original
}

async fn observe_coalescing(
    endpoints: Observation<'_>,
    route: &str,
    tap: &mut DuplexStream,
    input: ClientHelloInput,
    coalesce: bool,
) {
    let (proxy, gateway, origin) = endpoints;
    let mut socks = socks_connection(proxy, route).await;
    let original = read_client_hello(tap).await;
    assert_fragmented(&original, input);
    socks.write_all(&original.wire).await.unwrap();

    let (mut upstream, _) = gateway.accept().await.unwrap();
    let outgoing = read_client_hello(&mut upstream).await;
    assert_coalesced(&original, &outgoing, coalesce);
    finish_observed_tls_exchange(
        tap,
        &mut socks,
        &mut upstream,
        origin.local_addr().unwrap(),
        &outgoing.wire,
    )
    .await;
}

async fn append_hello_record(
    io: &mut (impl tokio::io::AsyncRead + Unpin),
    hello: &mut ClientHelloRecords,
) {
    let mut header = [0; 5];
    io.read_exact(&mut header).await.unwrap();
    assert_eq!(&header[..2], &[22, 3]);
    let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    let start = hello.payload.len();
    assert!(len != 0 && start + len <= 64 * 1024);
    hello.payload.resize(start + len, 0);
    io.read_exact(&mut hello.payload[start..]).await.unwrap();
    hello.wire.extend_from_slice(&header);
    hello.wire.extend_from_slice(&hello.payload[start..]);
    hello.record_lengths.push(len);
}

fn coalescing_profiles() -> Value {
    json!({"global_settings": {"anti_dpi_profiles": {
        "coalesce": {"strategy": "tls_client_hello_coalesce"},
        "coalescing-pipeline": {
            "strategy": "tcp_pipeline",
            "prepare": {"strategy": "tls_client_hello_coalesce"},
            "tcp_client_hello_chunk": {"chunk_bytes": 64},
        },
    }}})
}

fn hello_cases() -> [(&'static str, ClientHelloInput, bool); 4] {
    let tls13 = ClientHelloInput {
        version: &rustls::version::TLS13,
        fragment_size: 768,
        enable_sni: true,
    };
    let tls12 = ClientHelloInput {
        version: &rustls::version::TLS12,
        fragment_size: 96,
        ..tls13
    };
    let blind = ClientHelloInput {
        enable_sni: false,
        ..tls13
    };
    [
        (ORDINARY, tls13, false),
        (PROTECTED, tls13, true),
        (PIPELINE, blind, true),
        (PROTECTED, tls12, true),
    ]
}
