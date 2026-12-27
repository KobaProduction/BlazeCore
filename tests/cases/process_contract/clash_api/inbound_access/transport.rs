use super::*;

pub(super) async fn vision() {
    use blazecore_test_support::test_fixture::generate_reality_keypair;
    let (target, _files, _decoy) = start_decoy().await;
    let (private_key, public_key) = generate_reality_keypair();
    let destination = format!("localhost:{}", target.port());
    assert_managed_transport(
        json!({"protocol":{"type":"tls","reality_targets":{"localhost":{
            "private_key":private_key,"short_ids":["0123456789abcdef"],
            "dest":destination,"vision":true,
            "protocol":{"type":"vless","managed_users":true}
        }}}}),
        json!({"protocol":{"type":"reality","public_key":public_key,
            "short_id":"0123456789abcdef","sni_hostname":"localhost","vision":true,
            "protocol":{"type":"vless","user_id":FIRST_KEY}
        }}),
    )
    .await;
}

async fn start_decoy() -> (SocketAddr, tempfile::TempDir, Process) {
    let files = tempfile::tempdir().unwrap();
    let config = files.path().join("decoy.json");
    // The target's encrypted TLS flight must be large enough for REALITY.
    let names = std::iter::once("localhost".into())
        .chain((0..40).map(|i| format!("fixture-{i}.local.test")))
        .collect::<Vec<_>>();
    let (listener, target, decoy) = decoy_config(names);
    std::fs::write(
        &config,
        blazecore_test_support::config::to_string(&decoy).unwrap(),
    )
    .unwrap();
    drop(listener);
    let mut decoy = Process::start(&config, &["--no-reload"]);
    decoy.wait_for("Servers ready").await;
    (target, files, decoy)
}

fn decoy_config(names: Vec<String>) -> (std::net::TcpListener, SocketAddr, Value) {
    let certificate = rcgen::generate_simple_self_signed(names).unwrap();
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target = listener.local_addr().unwrap();
    let decoy = json!([{"address":target.to_string(),"protocol":{
        "type":"tls","default_target":{
            "cert":certificate.cert.pem(),"key":certificate.signing_key.serialize_pem(),
            "key_exchange_groups":["X25519MLKEM768"],
            "alpn_protocols":["h2","http/1.1"],"protocol":{"type":"http"}
        }
    }}]);
    (listener, target, decoy)
}

pub(super) async fn xhttp() {
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = certificate.cert.pem();
    let key = certificate.signing_key.serialize_pem();
    for (http, alpn) in [("h1", "http/1.1"), ("h2", "h2"), ("h3", "h3")] {
        check_http(http, alpn, &key, &cert).await;
    }
}

async fn assert_managed_transport(server: Value, client: Value) {
    let mut fixture = Fixture::new();
    let udp_reservation = (server["transport"] == "quic").then(|| fixture.reserve_udp_entry());
    fixture.write_entry("managed-transport", server);
    let (tcp, _, _echo) = echoes().await;
    drop(udp_reservation);
    let mut core = fixture.start().await;
    grant_managed_transport_subjects(&fixture).await;
    let (proxy, mut client) =
        start_proxy_client(fixture.directory.path(), fixture.entry, client).await;
    let (mut first, mut second, mut unrelated) =
        connect_managed_transport_subjects(&fixture, proxy, tcp, &mut core, &mut client).await;
    assert_managed_transport_revocation(&fixture, &mut first, &mut second, &mut unrelated).await;
}

async fn grant_managed_transport_subjects(fixture: &Fixture) {
    let add = mutation(
        &fixture.get().await,
        json!({"op":"replace","grants":[
            grant(FIRST, FIRST_KEY),
            grant_with_credentials(SECOND, json!([{"protocol":"trojan","password":"other-secret"}]))
        ]}),
    );
    assert_eq!(fixture.post(add).await.0, 200);
}

async fn connect_managed_transport_subjects(
    fixture: &Fixture,
    proxy: SocketAddr,
    tcp: SocketAddr,
    core: &mut Process,
    client: &mut Process,
) -> (TcpStream, TcpStream, TcpStream) {
    let Some(mut first) = socks_attempt(proxy, tcp).await else {
        let server = std::iter::from_fn(|| core.lines.try_recv().ok()).collect::<Vec<_>>();
        let client = std::iter::from_fn(|| client.lines.try_recv().ok()).collect::<Vec<_>>();
        panic!("managed transport denied a valid subject\nserver: {server:?}\nclient: {client:?}");
    };
    exchange(&mut first, b"one", b"one").await;
    let mut second = socks_attempt(proxy, tcp).await.unwrap();
    exchange(&mut second, b"two", b"two").await;
    let mut unrelated = trojan(fixture.trojan, tcp, "other-secret").await;
    exchange(&mut unrelated, b"other", b"other").await;
    (first, second, unrelated)
}

async fn revoke_managed_transport_subject(fixture: &Fixture) {
    let before = fixture.get().await;
    let subject = &before["subjects"][0];
    assert_eq!(subject["subject"], FIRST);
    assert_eq!(subject["upload"], "6");
    assert_eq!(subject["download"], "6");
    assert_eq!(subject["active_sessions"], 2);
    let revoke = mutation(&before, json!({"op":"revoke","subject":FIRST}));
    assert_eq!(fixture.post(revoke).await.0, 200);
}

async fn assert_managed_transport_revocation(
    fixture: &Fixture,
    first: &mut TcpStream,
    second: &mut TcpStream,
    unrelated: &mut TcpStream,
) {
    revoke_managed_transport_subject(fixture).await;
    closed(first).await;
    closed(second).await;
    exchange(unrelated, b"ok", b"ok").await;
    let after = fixture.get().await;
    assert_eq!(after["subjects"][0]["upload"], "6");
    assert_eq!(after["subjects"][0]["download"], "6");
    assert_eq!(after["subjects"][1]["upload"], "7");
    assert_eq!(after["subjects"][1]["download"], "7");
}

async fn check_http(http: &str, alpn: &str, key: &str, cert: &str) {
    let server = json!({
        "type":"xhttp","path":"/tunnel","http_version":http,
        "protocol":{"type":"vless","managed_users":true}
    });
    let client = json!({
        "type":"xhttp","path":"/tunnel","http_version":http,"mode":"stream-one",
        "protocol":{"type":"vless","user_id":FIRST_KEY}
    });
    let (entry, outbound) = if http == "h3" {
        with_quic(server, client, cert, key, alpn)
    } else {
        with_tls(server, client, cert, key, alpn)
    };
    assert_managed_transport(entry, outbound).await;
}

fn with_quic(server: Value, client: Value, cert: &str, key: &str, alpn: &str) -> (Value, Value) {
    (
        json!({"protocol":server,"transport":"quic","quic_settings":{
            "cert":cert,"key":key,"alpn_protocols":[alpn],"num_endpoints":1
        }}),
        json!({"protocol":client,"transport":"quic","quic_settings":{
            "verify":false,"sni_hostname":"localhost","alpn_protocols":[alpn],"num_endpoints":1
        }}),
    )
}
fn with_tls(server: Value, client: Value, cert: &str, key: &str, alpn: &str) -> (Value, Value) {
    (
        json!({"protocol":{"type":"tls","default_tls_target":{
            "cert":cert,"key":key,"alpn_protocols":[alpn],"protocol":server
        }}}),
        json!({"protocol":{"type":"tls","verify":false,"sni_hostname":"localhost",
            "alpn_protocols":[alpn],"protocol":client
        }}),
    )
}
