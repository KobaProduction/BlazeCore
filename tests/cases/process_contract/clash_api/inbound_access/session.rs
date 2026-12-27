use super::*;

pub(super) async fn vmess() {
    let mut fixture = Fixture::new();
    let (tcp, _, _echo) = echoes().await;
    let _core = fixture.start().await;
    admit_vmess(&fixture).await;
    let (proxy, _vmess_client) = start_proxy_client(
        fixture.directory.path(),
        fixture.vmess,
        json!({"protocol":{"type":"vmess","cipher":"aes-128-gcm","user_id":VMESS_KEY}}),
    )
    .await;
    let mut stream = socks_attempt(proxy, tcp)
        .await
        .expect("VMess grant admits the client");
    exchange(&mut stream, b"vmess", b"vmess").await;
    revoke_vmess(&fixture).await;
    closed(&mut stream).await;
    assert_socks_denied(proxy, tcp).await;
}

async fn revoke_vmess(fixture: &Fixture) {
    let snapshot = fixture.get().await;
    assert_eq!(snapshot["subjects"][0]["upload"], "5");
    assert_eq!(snapshot["subjects"][0]["download"], "5");
    let revoke = mutation(&snapshot, json!({"op":"revoke","subject":FIRST}));
    assert_eq!(fixture.post(revoke).await.0, 200);
}

async fn admit_vmess(fixture: &Fixture) {
    let active = grant_with_credentials(FIRST, json!([{"protocol":"vmess","uuid":VMESS_KEY}]));
    let other = grant_with_credentials(SECOND, json!([{"protocol":"vmess","uuid":NEW_KEY}]));
    let write = mutation(
        &fixture.get().await,
        json!({"op":"replace","grants":[other, active]}),
    );
    assert_eq!(fixture.post(write).await.0, 200);
}

pub(super) async fn anytls() {
    let mut fixture = Fixture::new();
    configure_anytls(&fixture);
    let (tcp, udp, _echo) = echoes().await;
    let _core = fixture.start().await;
    let password = "anytls-fixture-password";
    let (proxy, _client) = admit_anytls(&fixture, password, tcp).await;
    let (mut stream, association, mut unrelated) = open_anytls(&fixture, proxy, tcp, udp).await;
    revoke_anytls(&fixture).await;
    check_denial(&mut stream, &association, proxy, tcp, udp).await;
    exchange(&mut unrelated, b"ok", b"ok").await;
    verify_anytls(&fixture).await;
}

fn configure_anytls(fixture: &Fixture) {
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    fixture.write_entry(
        "managed-anytls",
        json!({"protocol":{"type":"tls","default_target":{
            "cert":certificate.cert.pem(),"key":certificate.signing_key.serialize_pem(),
            "protocol":{"type":"anytls","managed_users":true}
        }}}),
    );
}

async fn admit_anytls(
    fixture: &Fixture,
    password: &str,
    tcp: std::net::SocketAddr,
) -> (SocketAddr, Process) {
    let (proxy, client) = start_proxy_client(
        fixture.directory.path(),
        fixture.entry,
        json!({"protocol":{"type":"tls","verify":false,"sni_hostname":"localhost",
            "protocol":{"type":"anytls","password":password}
        }}),
    )
    .await;
    assert_socks_denied(proxy, tcp).await;
    let add = mutation(
        &fixture.get().await,
        json!({"op":"replace","grants":[
            grant_with_credentials(FIRST, json!([{"protocol":"anytls","password":password}])),
            grant_with_credentials(SECOND, json!([{"protocol":"trojan","password":"other-secret"}]))
        ]}),
    );
    assert_eq!(fixture.post(add).await.0, 200);
    (proxy, client)
}

async fn open_anytls(
    fixture: &Fixture,
    proxy: std::net::SocketAddr,
    tcp: std::net::SocketAddr,
    udp: std::net::SocketAddr,
) -> (TcpStream, Socks5UdpAssociation, TcpStream) {
    let mut stream = socks_attempt(proxy, tcp).await.unwrap();
    exchange(&mut stream, b"stream", b"stream").await;
    let association = Socks5UdpAssociation::connect("127.0.0.1", proxy.port())
        .await
        .unwrap();
    assert_eq!(
        association.send_to(udp, b"datagram").await.unwrap(),
        b"datagram"
    );
    let mut unrelated = trojan(fixture.trojan, tcp, "other-secret").await;
    exchange(&mut unrelated, b"other", b"other").await;
    (stream, association, unrelated)
}

async fn revoke_anytls(fixture: &Fixture) {
    let before = fixture.get().await;
    let subject = &before["subjects"][0];
    assert_eq!(subject["subject"], FIRST);
    assert_eq!(subject["upload"], "14");
    assert_eq!(subject["download"], "14");
    let revoke = mutation(&before, json!({"op":"revoke","subject":FIRST}));
    assert_eq!(fixture.post(revoke).await.0, 200);
}

async fn check_denial(
    stream: &mut tokio::net::TcpStream,
    association: &Socks5UdpAssociation,
    proxy: std::net::SocketAddr,
    tcp: std::net::SocketAddr,
    udp: std::net::SocketAddr,
) {
    closed(stream).await;
    assert!(
        association
            .send_to_with_timeout(SocksDestination::Ip(udp), b"denied", Duration::from_secs(1))
            .await
            .is_err()
    );
    assert_socks_denied(proxy, tcp).await;
}

async fn verify_anytls(fixture: &Fixture) {
    let after = fixture.get().await;
    assert_eq!(after["subjects"][0]["upload"], "14");
    assert_eq!(after["subjects"][0]["download"], "14");
    assert_eq!(after["subjects"][1]["upload"], "7");
    assert_eq!(after["subjects"][1]["download"], "7");
}

pub(super) async fn shared() {
    let mut fixture = Fixture::new();
    let (tcp, _, _echo) = echoes().await;
    let _core = fixture.start().await;
    let password = "trojan-fixture-password";
    closed(&mut trojan(fixture.trojan, tcp, password).await).await;
    configure_shared(&fixture, password).await;
    let mut vless = vless(fixture.entry, tcp, FIRST_KEY, 1).await;
    let mut trojan = trojan(fixture.trojan, tcp, password).await;
    exchange(&mut vless, b"abc", b"\0\0abc").await;
    exchange(&mut trojan, b"defg", b"defg").await;
    revoke_shared(&fixture).await;
    closed(&mut vless).await;
    closed(&mut trojan).await;
}

async fn configure_shared(fixture: &Fixture, password: &str) {
    let initial = fixture.get().await;
    let invalid = mutation(
        &initial,
        json!({"op":"upsert","grant":grant_with_credentials(
            FIRST, json!([{"protocol":"trojan","password":FIRST}])
        )}),
    );
    assert_eq!(fixture.post(invalid).await.0, 400);
    let mut credentials = grant(FIRST, FIRST_KEY);
    credentials["credentials"]
        .as_array_mut()
        .unwrap()
        .push(json!({"protocol":"trojan","password":password}));
    let write = mutation(&initial, json!({"op":"upsert","grant":credentials}));
    assert_eq!(fixture.post(write).await.0, 200);
}

async fn revoke_shared(fixture: &Fixture) {
    let snapshot = fixture.get().await;
    assert_eq!(snapshot["subjects"][0]["upload"], "7");
    assert_eq!(snapshot["subjects"][0]["download"], "7");
    assert_eq!(snapshot["subjects"][0]["active_sessions"], 2);
    let revoke = mutation(&snapshot, json!({"op":"revoke","subject":FIRST}));
    assert_eq!(fixture.post(revoke).await.0, 200);
}
