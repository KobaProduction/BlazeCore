use super::*;

const QUIC_ARGS: &[&str] = &["--no-reload", "--threads", "2"];

pub(super) async fn hysteria2() {
    let mut fixture = Fixture::new();
    let entry = fixture.write_managed_quic_entry("hysteria2");
    let (tcp, udp, _echo) = echoes().await;
    drop(entry);
    let mut core = fixture.start_with_arguments(QUIC_ARGS).await;
    let password = "hysteria2-fixture-first";
    let other_password = "hysteria2-fixture-second";
    let (proxy, mut client) = admit_hysteria(&fixture, tcp, password, other_password).await;
    let other_files = tempfile::tempdir().unwrap();
    let (other_proxy, _other_client) =
        start_hysteria2_client(other_files.path(), fixture.entry, other_password).await;
    let (mut stream, association) = open_hysteria(&mut core, &mut client, proxy, tcp, udp).await;
    let mut unrelated = socks_attempt(other_proxy, tcp).await.unwrap();
    exchange(&mut unrelated, b"other", b"other").await;
    revoke_hysteria(&fixture, &association, &mut stream).await;
    assert_denied(&association, udp, proxy, tcp).await;
    exchange(&mut unrelated, b"ok", b"ok").await;
    check_totals(&fixture).await;
}

async fn admit_hysteria(
    fixture: &Fixture,
    tcp: std::net::SocketAddr,
    password: &str,
    other_password: &str,
) -> (SocketAddr, Process) {
    let (proxy, client) =
        start_hysteria2_client(fixture.directory.path(), fixture.entry, password).await;
    assert_socks_denied(proxy, tcp).await;
    let add = mutation(
        &fixture.get().await,
        json!({"op":"replace","grants":[
            grant_with_credentials(FIRST, json!([{"protocol":"hysteria2","password":password}])),
            grant_with_credentials(SECOND, json!([{"protocol":"hysteria2","password":other_password}]))
        ]}),
    );
    assert_eq!(fixture.post(add).await.0, 200);
    (proxy, client)
}

async fn open_hysteria(
    core: &mut Process,
    client: &mut Process,
    proxy: std::net::SocketAddr,
    tcp: std::net::SocketAddr,
    udp: std::net::SocketAddr,
) -> (TcpStream, Socks5UdpAssociation) {
    let Some(mut stream) = socks_attempt(proxy, tcp).await else {
        let server = std::iter::from_fn(|| core.lines.try_recv().ok()).collect::<Vec<_>>();
        let client = std::iter::from_fn(|| client.lines.try_recv().ok()).collect::<Vec<_>>();
        panic!(
            "managed Hysteria2 denied an active subject\nserver: {server:?}\nclient: {client:?}"
        );
    };
    exchange(&mut stream, b"stream", b"stream").await;
    let association = Socks5UdpAssociation::connect("127.0.0.1", proxy.port())
        .await
        .unwrap();
    assert_eq!(
        association.send_to(udp, b"datagram").await.unwrap(),
        b"datagram"
    );
    (stream, association)
}

async fn revoke_hysteria(
    fixture: &Fixture,
    association: &Socks5UdpAssociation,
    stream: &mut tokio::net::TcpStream,
) {
    let before = fixture.get().await;
    assert_subject_totals(&before, "14", "5");
    assert_eq!(before["subjects"][0]["active_sessions"], 1);
    assert_eq!(before["subjects"][1]["active_sessions"], 1);
    let revoke = mutation(&before, json!({"op":"revoke","subject":FIRST}));
    revoke_hysteria2_under_udp_load(fixture, revoke, association, stream).await;
}

async fn assert_denied(
    association: &Socks5UdpAssociation,
    udp: std::net::SocketAddr,
    proxy: std::net::SocketAddr,
    tcp: std::net::SocketAddr,
) {
    assert!(
        association
            .send_to_with_timeout(SocksDestination::Ip(udp), b"denied", Duration::from_secs(1))
            .await
            .is_err()
    );
    assert_socks_denied(proxy, tcp).await;
}

async fn check_totals(fixture: &Fixture) {
    let after = fixture.get().await;
    let first = &after["subjects"][0];
    assert!(first["upload"].as_str().unwrap().parse::<u64>().unwrap() >= 18);
    assert_eq!(first["download"], "14");
    assert_eq!(after["subjects"][1]["upload"], "7");
    assert_eq!(after["subjects"][1]["download"], "7");
}

pub(super) async fn tuic() {
    let mut fixture = Fixture::new();
    let entry = fixture.write_managed_quic_entry("tuic");
    let (tcp, udp, _echo) = echoes().await;
    drop(entry);
    let _core = fixture.start_with_arguments(QUIC_ARGS).await;
    let password = "tuic-fixture-first";
    let other_password = "tuic-fixture-second";
    let (proxy, _client, _files) = admit_tuic(&fixture, tcp, password, other_password).await;
    let (other_proxy, _other_client, _other_files) =
        start_tuic_client(fixture.entry, SECOND_KEY, other_password, "quic").await;
    let (mut first, mut other) = open_tuic_tcp(proxy, other_proxy, tcp).await;
    let (association, _other_association) = open_tuic_udp(proxy, other_proxy, udp).await;
    let replacement = rotate(&fixture, other_password).await;
    closed(&mut first).await;
    assert_denied(&association, udp, proxy, tcp).await;
    exchange(&mut other, b"ok", b"ok").await;
    check_rotated(&fixture, tcp, replacement).await;
}

async fn admit_tuic(
    fixture: &Fixture,
    tcp: std::net::SocketAddr,
    password: &str,
    other_password: &str,
) -> (SocketAddr, Process, tempfile::TempDir) {
    let (proxy, client, files) =
        start_tuic_client(fixture.entry, FIRST_KEY, password, "native").await;
    assert_socks_denied(proxy, tcp).await;
    let add = mutation(
        &fixture.get().await,
        json!({"op":"replace","grants":[
            tuic_grant(FIRST, FIRST_KEY, password), tuic_grant(SECOND, SECOND_KEY, other_password)
        ]}),
    );
    assert_eq!(fixture.post(add).await.0, 200);
    (proxy, client, files)
}

async fn open_tuic_tcp(
    proxy: std::net::SocketAddr,
    other_proxy: std::net::SocketAddr,
    tcp: std::net::SocketAddr,
) -> (TcpStream, TcpStream) {
    let mut first = socks_attempt(proxy, tcp).await.unwrap();
    let mut other = socks_attempt(other_proxy, tcp).await.unwrap();
    exchange(&mut first, b"stream", b"stream").await;
    exchange(&mut other, b"peer", b"peer").await;
    (first, other)
}

async fn open_tuic_udp(
    proxy: std::net::SocketAddr,
    other_proxy: std::net::SocketAddr,
    udp: std::net::SocketAddr,
) -> (Socks5UdpAssociation, Socks5UdpAssociation) {
    let association = Socks5UdpAssociation::connect("127.0.0.1", proxy.port())
        .await
        .unwrap();
    let other_association = Socks5UdpAssociation::connect("127.0.0.1", other_proxy.port())
        .await
        .unwrap();
    assert_eq!(
        association.send_to(udp, b"datagram").await.unwrap(),
        b"datagram"
    );
    assert_eq!(
        other_association.send_to(udp, b"uni").await.unwrap(),
        b"uni"
    );
    (association, other_association)
}

async fn rotate(fixture: &Fixture, other_password: &str) -> &'static str {
    let before = fixture.get().await;
    assert_subject_totals(&before, "14", "7");
    assert_eq!(before["subjects"][0]["active_sessions"], 1);
    assert_eq!(before["subjects"][1]["active_sessions"], 1);
    let conflict = mutation(
        &before,
        json!({"op":"upsert","grant":tuic_grant(SECOND, FIRST_KEY, other_password)}),
    );
    assert_eq!(fixture.post(conflict).await.0, 409);
    let replacement = "tuic-fixture-rotated";
    let rotate = mutation(
        &before,
        json!({"op":"upsert","grant":tuic_grant(FIRST, FIRST_KEY, replacement)}),
    );
    assert_eq!(fixture.post(rotate).await.0, 200);
    replacement
}

async fn check_rotated(fixture: &Fixture, tcp: std::net::SocketAddr, replacement: &str) {
    let (new_proxy, _new_client, _new_files) =
        start_tuic_client(fixture.entry, FIRST_KEY, replacement, "native").await;
    let mut rotated = socks_attempt(new_proxy, tcp).await.unwrap();
    exchange(&mut rotated, b"new", b"new").await;
    assert_subject_totals(&fixture.get().await, "17", "9");
}

async fn start_hysteria2_client(
    directory: &Path,
    upstream: SocketAddr,
    password: &str,
) -> (SocketAddr, Process) {
    start_proxy_client(
        directory,
        upstream,
        json!({
            "transport":"quic",
            "quic_settings":{"verify":false,"sni_hostname":"localhost","num_endpoints":1},
            "protocol":{"type":"hysteria2","password":password}
        }),
    )
    .await
}

fn tuic_grant(subject: &str, uuid: &str, password: &str) -> Value {
    grant_with_credentials(
        subject,
        json!([{"protocol":"tuic","uuid":uuid,"password":password}]),
    )
}

async fn start_tuic_client(
    upstream: SocketAddr,
    uuid: &str,
    password: &str,
    udp_mode: &str,
) -> (SocketAddr, Process, tempfile::TempDir) {
    let directory = tempfile::tempdir().unwrap();
    let (proxy, client) = start_proxy_client(directory.path(), upstream, json!({
        "transport":"quic",
        "quic_settings":{"verify":false,"sni_hostname":"localhost","num_endpoints":1},
        "protocol":{"type":"tuic","uuid":uuid,"password":password,"udp_enabled":true,"udp_relay_mode":udp_mode}
    })).await;
    (proxy, client, directory)
}

async fn revoke_hysteria2_under_udp_load(
    fixture: &Fixture,
    revoke: Value,
    association: &Socks5UdpAssociation,
    stream: &mut TcpStream,
) {
    let sink = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let destination = SocksDestination::Ip(sink.local_addr().unwrap());
    let frame = encode_udp_datagram(&destination, b"load").unwrap();
    let load = load_peer(association, &frame);
    let revoke = async {
        let mut data = [0; 8];
        let size = timeout(Duration::from_secs(3), sink.recv(&mut data))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&data[..size], b"load");
        assert_eq!(fixture.post(revoke).await.0, 200);
        closed(stream).await;
    };
    tokio::select! {
        () = revoke => (),
        _ = load => unreachable!(),
    }
}

async fn load_peer(association: &Socks5UdpAssociation, frame: &[u8]) {
    loop {
        for _ in 0..8 {
            association
                .socket()
                .send_to(frame, association.relay_addr())
                .await
                .unwrap();
        }
        tokio::task::yield_now().await;
    }
}
