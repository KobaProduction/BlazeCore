use super::*;
use http::StatusCode;
type Tunnel = (h2::SendStream<Bytes>, h2::RecvStream);

pub(super) async fn multiplexed() {
    let mut fixture = Fixture::new();
    let (tcp, _, _echo) = echoes().await;
    let _core = fixture.start().await;
    let grant = mutation(
        &fixture.get().await,
        json!({"op":"upsert","grant":grant(FIRST, FIRST_KEY)}),
    );
    assert_eq!(fixture.post(grant).await.0, 200);
    let (mut mux, _driver) = open_h2mux(fixture.entry).await;
    let (_first_upload, mut first) = h2mux_echo(&mut mux, tcp, b"one").await;
    let (_second_upload, mut second) = h2mux_echo(&mut mux, tcp, b"two").await;
    revoke_mux(&fixture).await;
    for body in [&mut first, &mut second] {
        let next = timeout(Duration::from_secs(3), body.data()).await.unwrap();
        assert!(matches!(next, None | Some(Err(_))));
    }
}

async fn revoke_mux(fixture: &Fixture) {
    let before = fixture.get().await;
    let subject = &before["subjects"][0];
    assert_eq!(subject["upload"], "6");
    assert_eq!(subject["download"], "6");
    assert_eq!(subject["active_sessions"], 1);
    let revoke = mutation(&before, json!({"op":"revoke","subject":FIRST}));
    assert_eq!(fixture.post(revoke).await.0, 200);
}

pub(super) async fn naive() {
    let mut fixture = Fixture::new();
    let certificate = configure_naive(&fixture);
    let (tcp, udp, _echo) = echoes().await;
    let _core = fixture.start().await;
    let (mut carrier, _driver) = open_naive_h2(fixture.entry, &certificate).await;
    let target = tcp.to_string();
    assert_naive_denied(&mut carrier, &target).await;
    grant_naive(&fixture).await;
    let ((_send_first, mut first), (mut send_second, mut second)) =
        open_pair(&mut carrier, &target).await;
    let (_send_udp, mut datagrams) = open_datagrams(&mut carrier, udp).await;
    revoke_naive(&fixture, &mut first, &mut datagrams).await;
    assert_naive_denied(&mut carrier, &target).await;
    send_second
        .send_data(Bytes::from_static(b"ok"), false)
        .unwrap();
    assert_h2_data(&mut second, b"ok").await;
    assert_subject_totals(&fixture.get().await, "11", "5");
}

fn configure_naive(fixture: &Fixture) -> rcgen::CertifiedKey<rcgen::KeyPair> {
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    fixture.write_entry(
        "managed-naiveproxy",
        json!({"protocol":{"type":"tls","default_target":{
            "cert":certificate.cert.pem(),"key":certificate.signing_key.serialize_pem(),
            "protocol":{"type":"naiveproxy","managed_users":true,"padding":false}
        }}}),
    );
    certificate
}

async fn grant_naive(fixture: &Fixture) {
    let add = mutation(
        &fixture.get().await,
        json!({"op":"replace","grants":[
            grant_with_credentials(FIRST, json!([{"protocol":"naiveproxy","username":"first","password":"fixture-one"}])),
            grant_with_credentials(SECOND, json!([{"protocol":"naiveproxy","username":"second","password":"fixture-two"}]))
        ]}),
    );
    assert_eq!(fixture.post(add).await.0, 200);
}

async fn open_pair(carrier: &mut SendRequest<Bytes>, target: &str) -> (Tunnel, Tunnel) {
    let (mut send_first, mut first) =
        basic_connect(carrier, target, "first:fixture-one", StatusCode::OK).await;
    let (mut send_second, mut second) =
        basic_connect(carrier, target, "second:fixture-two", StatusCode::OK).await;
    send_first
        .send_data(Bytes::from_static(b"one"), false)
        .unwrap();
    assert_h2_data(&mut first, b"one").await;
    send_second
        .send_data(Bytes::from_static(b"two"), false)
        .unwrap();
    assert_h2_data(&mut second, b"two").await;
    ((send_first, first), (send_second, second))
}

async fn open_datagrams(carrier: &mut SendRequest<Bytes>, udp: std::net::SocketAddr) -> Tunnel {
    let (mut send_udp, mut datagrams) = basic_connect(
        carrier,
        "sp.v2.udp-over-tcp.arpa:0",
        "first:fixture-one",
        StatusCode::OK,
    )
    .await;
    let mut request = vec![1, 1, 127, 0, 0, 1];
    request.extend(udp.port().to_be_bytes());
    request.extend(b"\0\x08datagram");
    send_udp.send_data(request.into(), false).unwrap();
    assert_h2_data(&mut datagrams, b"\0\x08datagram").await;
    (send_udp, datagrams)
}

async fn revoke_naive(
    fixture: &Fixture,
    first: &mut h2::RecvStream,
    datagrams: &mut h2::RecvStream,
) {
    let before = fixture.get().await;
    assert_subject_totals(&before, "11", "3");
    assert_eq!(before["subjects"][0]["active_sessions"], 2);
    assert_eq!(before["subjects"][1]["active_sessions"], 1);
    let revoke = mutation(&before, json!({"op":"revoke","subject":FIRST}));
    assert_eq!(fixture.post(revoke).await.0, 200);
    for stream in [first, datagrams] {
        let next = timeout(Duration::from_secs(3), stream.data())
            .await
            .unwrap();
        assert!(matches!(next, None | Some(Err(_))));
    }
}

async fn open_h2mux(entry: SocketAddr) -> (SendRequest<Bytes>, AbortOnDropHandle<()>) {
    const DESTINATION: &[u8] = b"sp.mux.sing-box.arpa";
    let mut stream = TcpStream::connect(entry).await.unwrap();
    let mut request = vec![0];
    request.extend_from_slice(Uuid::parse_str(FIRST_KEY).unwrap().as_bytes());
    request.extend([0, 1]);
    request.extend(444_u16.to_be_bytes());
    request.extend([2, DESTINATION.len() as u8]);
    request.extend(DESTINATION);
    // H2Mux session version zero uses HTTP/2 without padding.
    request.extend([0, 2]);
    stream.write_all(&request).await.unwrap();
    check_ack(&mut stream).await;
    open_h2_client(stream).await
}

async fn check_ack(stream: &mut tokio::net::TcpStream) {
    let mut acknowledgement = [0; 2];
    timeout(
        Duration::from_secs(3),
        stream.read_exact(&mut acknowledgement),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(acknowledgement, [0, 0]);
}

pub(super) async fn open_h2_client(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
) -> (SendRequest<Bytes>, AbortOnDropHandle<()>) {
    let (request, connection) = timeout(Duration::from_secs(3), h2::client::handshake(stream))
        .await
        .unwrap()
        .unwrap();
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });
    (request, AbortOnDropHandle::new(driver))
}

async fn h2mux_echo(
    mux: &mut SendRequest<Bytes>,
    destination: SocketAddr,
    payload: &[u8],
) -> (h2::SendStream<Bytes>, h2::RecvStream) {
    let (response, mut send) = mux
        .send_request(
            http::Request::connect("https://localhost")
                .version(http::Version::HTTP_2)
                .body(())
                .unwrap(),
            false,
        )
        .unwrap();
    send_payload(&mut send, payload, destination);
    let mut body = timeout(Duration::from_secs(3), response)
        .await
        .unwrap()
        .unwrap()
        .into_body();
    let expected = [b"\0", payload].concat();
    assert_h2_data(&mut body, &expected).await;
    (send, body)
}

fn send_payload(
    send: &mut h2::SendStream<Bytes>,
    payload: &[u8],
    destination: std::net::SocketAddr,
) {
    let mut request = vec![0, 0, 1, 127, 0, 0, 1];
    request.extend(destination.port().to_be_bytes());
    request.extend(payload);
    send.send_data(request.into(), false).unwrap();
}

pub(super) async fn assert_h2_data(body: &mut h2::RecvStream, expected: &[u8]) {
    let data = timeout(Duration::from_secs(3), async {
        let mut data = Vec::new();
        while data.len() < expected.len() {
            let frame = body.data().await.unwrap().unwrap();
            body.flow_control().release_capacity(frame.len()).unwrap();
            data.extend_from_slice(&frame);
        }
        data
    })
    .await
    .unwrap();
    assert_eq!(data, expected);
}

fn naive_connector(
    certificate: &rcgen::CertifiedKey<rcgen::KeyPair>,
) -> tokio_rustls::TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate.cert.der().clone()).unwrap();
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    tokio_rustls::TlsConnector::from(Arc::new(config))
}

async fn open_naive_h2(
    entry: SocketAddr,
    certificate: &rcgen::CertifiedKey<rcgen::KeyPair>,
) -> (SendRequest<Bytes>, AbortOnDropHandle<()>) {
    let connector = naive_connector(certificate);
    let stream = TcpStream::connect(entry).await.unwrap();
    let stream = timeout(
        Duration::from_secs(3),
        connector.connect("localhost".try_into().unwrap(), stream),
    )
    .await
    .unwrap()
    .unwrap();
    open_h2_client(stream).await
}

pub(super) async fn basic_connect(
    carrier: &mut SendRequest<Bytes>,
    destination: &str,
    credentials: &str,
    expected: http::StatusCode,
) -> (h2::SendStream<Bytes>, h2::RecvStream) {
    let request = http::Request::connect(destination)
        .version(http::Version::HTTP_2)
        .header(
            "proxy-authorization",
            format!("Basic {}", STANDARD.encode(credentials)),
        )
        .body(())
        .unwrap();
    let (response, send) = carrier.send_request(request, false).unwrap();
    let response = timeout(Duration::from_secs(3), response)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), expected);
    (send, response.into_body())
}

async fn assert_naive_denied(carrier: &mut SendRequest<Bytes>, destination: &str) {
    let (_send, mut body) = basic_connect(
        carrier,
        destination,
        "first:fixture-one",
        http::StatusCode::BAD_REQUEST,
    )
    .await;
    assert!(
        timeout(Duration::from_secs(3), body.data())
            .await
            .unwrap()
            .is_none()
    );
}
