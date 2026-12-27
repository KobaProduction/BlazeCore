use super::*;
use std::io::{Read, Write};

#[track_caller]
fn connection_pair(
    client: &Arc<rustls::ClientConfig>,
    server: &Arc<rustls::ServerConfig>,
) -> (rustls::Connection, rustls::Connection) {
    (
        rustls::Connection::Client(
            rustls::ClientConnection::new(client.clone(), "localhost".try_into().unwrap()).unwrap(),
        ),
        rustls::Connection::Server(rustls::ServerConnection::new(server.clone()).unwrap()),
    )
}

#[test]
fn prebuilt_dns_tls_config_uses_positive_and_negative_clock_corrections() {
    const CHILD: &str = "BLAZECORE_DNS_TLS_CLOCK_CHILD";
    if std::env::var_os(CHILD).is_none() {
        blazecore_test_support::isolated::run_isolated(
            "rustls_config_util::material_tests::prebuilt_dns_tls_config_uses_positive_and_negative_clock_corrections",
            CHILD,
            "1",
        );
        return;
    }
    let clock = Arc::new(crate::clock::RuntimeClock::default());
    for seconds in [600, -600] {
        check_dns_clock(&clock, seconds);
    }
}
use std::time::{Duration, SystemTime};
fn check_dns_clock(clock: &Arc<RuntimeClock>, seconds: i64) {
    let raw = SystemTime::now();
    let corrected = if seconds > 0 {
        raw + Duration::from_secs(600)
    } else {
        raw - Duration::from_secs(600)
    };
    let (client, server) = dns_configs(clock, corrected);
    let (mut c, mut s) = connection_pair(&client, &server);
    transfer_tls(&mut c, &mut s).unwrap();
    assert!(transfer_tls(&mut s, &mut c).is_err());
    let guard = crate::clock::test_offset(clock, seconds * 1_000_000);
    let (mut c, mut s) = connection_pair(&client, &server);
    finish_handshake(&mut c, &mut s);
    drop(guard);
    let (mut c, mut s) = connection_pair(&client, &server);
    transfer_tls(&mut c, &mut s).unwrap();
    assert!(transfer_tls(&mut s, &mut c).is_err());
}

type Configs = (Arc<rustls::ClientConfig>, Arc<rustls::ServerConfig>);
fn temporary_certificate(corrected: SystemTime) -> (rcgen::Certificate, rcgen::KeyPair) {
    let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
    params.not_before = (corrected - Duration::from_secs(100)).into();
    params.not_after = (corrected + Duration::from_secs(100)).into();
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    (cert, key)
}
fn dns_configs(clock: &Arc<RuntimeClock>, corrected: SystemTime) -> Configs {
    let (cert, key) = temporary_certificate(corrected);
    let server = Arc::new(
        try_create_server_config(
            ServerTlsIdentity::pem(cert.pem().as_bytes(), key.serialize_pem().as_bytes()),
            ServerTlsSettings::new(&Default::default()),
        )
        .unwrap(),
    );
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.der().clone()).unwrap();
    let mut client = with_test_roots(roots, || create_dns_client_config_at(clock.time_provider()));
    client.resumption = rustls::client::Resumption::disabled();
    (Arc::new(client), server)
}
#[test]
fn prebuilt_tls_configs_use_corrected_clock_for_both_certificate_roles() {
    const CHILD: &str = "BLAZECORE_TLS_CLOCK_CHILD";
    if std::env::var_os(CHILD).is_none() {
        blazecore_test_support::isolated::run_isolated(
            "rustls_config_util::material_tests::prebuilt_tls_configs_use_corrected_clock_for_both_certificate_roles",
            CHILD,
            "1",
        );
        return;
    }
    let clock = Arc::new(crate::clock::RuntimeClock::default());
    let (client, server) = mutual_configs(&clock);
    check_mutual_clock(&clock, client, server);
}
fn check_mutual_clock(
    clock: &Arc<RuntimeClock>,
    client: Arc<rustls::ClientConfig>,
    server: Arc<rustls::ServerConfig>,
) {
    let (mut c, mut s) = connection_pair(&client, &server);
    transfer_tls(&mut c, &mut s).unwrap();
    assert!(transfer_tls(&mut s, &mut c).is_err());
    let guard = crate::clock::test_offset(clock, 600_000_000);
    let (mut c, mut s) = connection_pair(&client, &server);
    finish_handshake(&mut c, &mut s);
    assert!(s.peer_certificates().is_some());
    // The server also resolves time when verifying the client's certificate flight.
    let (mut c, mut s) = connection_pair(&client, &server);
    transfer_tls(&mut c, &mut s).unwrap();
    transfer_tls(&mut s, &mut c).unwrap();
    drop(guard);
    assert!(transfer_tls(&mut c, &mut s).is_err());
}
fn mutual_configs(clock: &Arc<RuntimeClock>) -> Configs {
    let (cert, key) = temporary_certificate(SystemTime::now() + Duration::from_secs(600));
    let pem = cert.pem().into_bytes();
    let key = key.serialize_pem().into_bytes();
    let server = mutual_server(&pem, &key, clock);
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.der().clone()).unwrap();
    let mut client = with_test_roots(roots, || mutual_client(key, pem, clock));
    client.resumption = rustls::client::Resumption::disabled();
    (Arc::new(client), server)
}
fn mutual_client(key: Vec<u8>, pem: Vec<u8>, clock: &Arc<RuntimeClock>) -> rustls::ClientConfig {
    try_create_client_config_at(
        ClientTlsSettings {
            verify_webpki: true,
            server_fingerprints: vec![],
            alpn_protocols: vec![],
            enable_sni: true,
            client_key_and_cert: Some((key, pem)),
            tls13_only: false,
            key_exchange_groups: &Default::default(),
        },
        clock.time_provider(),
    )
    .unwrap()
}
fn mutual_server(pem: &[u8], key: &[u8], clock: &Arc<RuntimeClock>) -> Arc<rustls::ServerConfig> {
    Arc::new(
        try_create_server_config_at(
            ServerTlsIdentity::pem(pem, key),
            ServerTlsSettings {
                ca_cert_bytes: vec![pem.to_vec()],
                alpn_protocols: &[],
                client_fingerprints: &[],
                key_exchange_groups: &Default::default(),
            },
            clock.time_provider(),
        )
        .unwrap(),
    )
}
#[test]
fn bundled_roots_exclude_removed_emsign_anchors() {
    use x509_parser::prelude::{FromDer, X509Name};

    let subjects = get_root_cert_store().subjects();
    assert!(!subjects.is_empty());
    for subject in subjects {
        let (remaining, name) = X509Name::from_der(subject.as_ref()).unwrap();
        assert!(remaining.is_empty());
        for common_name in name.iter_common_name() {
            let common_name = common_name.as_str().unwrap();
            assert!(
                ![
                    "emSign Root CA - C1",
                    "emSign ECC Root CA - C3",
                    "emSign ECC Root CA - G3",
                ]
                .contains(&common_name),
                "removed trust anchor: {common_name}"
            );
        }
    }
}

fn resumption_configs() -> (Arc<rustls::ClientConfig>, rustls::ServerConfig) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let server = try_create_server_config(
        ServerTlsIdentity::pem(
            cert.cert.pem().as_bytes(),
            cert.signing_key.serialize_pem().as_bytes(),
        ),
        ServerTlsSettings::new(&Default::default()),
    )
    .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let mut client = rustls::ClientConfig::builder_with_provider(get_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.enable_early_data = true;
    (Arc::new(client), server)
}

fn transfer_tls(
    from: &mut rustls::Connection,
    to: &mut rustls::Connection,
) -> Result<(), rustls::Error> {
    let mut wire = Vec::new();
    from.write_tls(&mut wire).unwrap();
    let mut wire = std::io::Cursor::new(wire);
    while wire.position() < wire.get_ref().len() as u64 {
        assert!(to.read_tls(&mut wire).unwrap() > 0);
        to.process_new_packets()?;
    }
    Ok(())
}

fn finish_handshake(client: &mut rustls::Connection, server: &mut rustls::Connection) {
    for _ in 0..8 {
        transfer_tls(client, server).unwrap();
        transfer_tls(server, client).unwrap();
        if !client.is_handshaking()
            && !server.is_handshaking()
            && !client.wants_write()
            && !server.wants_write()
        {
            return;
        }
    }
    panic!("TLS handshake did not complete");
}

#[test]
fn tcp_tls_disables_early_data_without_disabling_resumption() {
    let (client_config, server_config) = resumption_configs();
    assert_eq!(server_config.max_early_data_size, 0);
    let server_config = Arc::new(server_config);
    for expected in [rustls::HandshakeKind::Full, rustls::HandshakeKind::Resumed] {
        let mut client =
            rustls::ClientConnection::new(client_config.clone(), "localhost".try_into().unwrap())
                .unwrap();
        assert!(client.early_data().is_none());
        let mut client = rustls::Connection::Client(client);
        let mut server = rustls::Connection::Server(
            rustls::ServerConnection::new(server_config.clone()).unwrap(),
        );
        finish_handshake(&mut client, &mut server);
        assert_eq!(client.handshake_kind(), Some(expected));
        assert_eq!(server.handshake_kind(), Some(expected));
        send_request(client, server);
    }
}
fn send_request(mut client: rustls::Connection, mut server: rustls::Connection) {
    client.writer().write_all(b"proxy request").unwrap();
    transfer_tls(&mut client, &mut server).unwrap();
    let mut request = [0; 13];
    server.reader().read_exact(&mut request).unwrap();
    assert_eq!(&request, b"proxy request");
}
#[test]
fn tcp_tls_rejects_stale_early_data_and_bounds_discarded_bytes() {
    for early_len in [1024, 32 * 1024] {
        let (mut client, mut server) = resume_with_data(early_len);
        let result = transfer_tls(&mut client, &mut server);
        if early_len > 16 * 1024 {
            assert!(
                result.is_err(),
                "stale early data must not be discarded without a bound"
            );
            continue;
        }
        result.unwrap();
        finish_handshake(&mut client, &mut server);
        assert_rejected(client, server);
    }
}
fn resume_with_data(early_len: usize) -> (rustls::Connection, rustls::Connection) {
    let (client_config, mut previous_config) = resumption_configs();
    previous_config.max_early_data_size = u32::MAX;
    let mut current_config = previous_config.clone();
    current_config.max_early_data_size = 0;
    let (mut client, mut server) = connection_pair(&client_config, &Arc::new(previous_config));
    finish_handshake(&mut client, &mut server);

    let mut resumed =
        rustls::ClientConnection::new(client_config, "localhost".try_into().unwrap()).unwrap();
    resumed.set_buffer_limit(None);
    resumed
        .early_data()
        .unwrap()
        .write_all(&vec![b'x'; early_len])
        .unwrap();
    let client = rustls::Connection::Client(resumed);
    let server = rustls::Connection::Server(
        rustls::ServerConnection::new(Arc::new(current_config)).unwrap(),
    );
    (client, server)
}
fn assert_rejected(client: rustls::Connection, mut server: rustls::Connection) {
    let rustls::Connection::Client(ref client_conn) = client else {
        unreachable!()
    };
    assert!(!client_conn.is_early_data_accepted());
    assert_eq!(
        client.handshake_kind(),
        Some(rustls::HandshakeKind::Resumed)
    );
    let rustls::Connection::Server(ref mut server_conn) = server else {
        unreachable!()
    };
    assert!(server_conn.early_data().is_none());
    assert_eq!(
        server.reader().read(&mut [0]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    retry(client, server);
}
fn retry(mut client: rustls::Connection, mut server: rustls::Connection) {
    client.writer().write_all(b"retried").unwrap();
    transfer_tls(&mut client, &mut server).unwrap();
    let mut request = [0; 7];
    server.reader().read_exact(&mut request).unwrap();
    assert_eq!(&request, b"retried");
}
#[test]
fn certificate_errors_are_fallible_for_both_roles() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let other = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let pem = cert.cert.pem();
    let key = cert.signing_key.serialize_pem();
    let wrong_key = other.signing_key.serialize_pem();
    for (cert, key, valid) in [
        (pem.as_str(), key.as_str(), true),
        ("invalid", key.as_str(), false),
        (pem.as_str(), "invalid", false),
        (pem.as_str(), wrong_key.as_str(), false),
    ] {
        check_pair(cert, key, valid);
    }
    invalid_ca(&pem, &key);

    assert!(process_fingerprints(&["\u{e9}ab".into()]).is_err());
}
fn invalid_ca(pem: &str, key: &str) {
    assert!(
        try_create_server_config(
            ServerTlsIdentity::pem(pem.as_bytes(), key.as_bytes()),
            ServerTlsSettings {
                ca_cert_bytes: vec![b"invalid".to_vec()],
                alpn_protocols: &[],
                client_fingerprints: &[],
                key_exchange_groups: &Default::default()
            }
        )
        .is_err()
    );
}
fn check_pair(cert: &str, key: &str, valid: bool) {
    assert_eq!(
        try_create_server_config(
            ServerTlsIdentity::pem(cert.as_bytes(), key.as_bytes()),
            ServerTlsSettings::new(&Default::default())
        )
        .is_ok(),
        valid
    );
    assert_eq!(client_pair(cert, key).is_ok(), valid);
}
fn client_pair(cert: &str, key: &str) -> io::Result<rustls::ClientConfig> {
    try_create_client_config(ClientTlsSettings {
        verify_webpki: false,
        server_fingerprints: vec![],
        alpn_protocols: vec![],
        enable_sni: true,
        client_key_and_cert: Some((key.as_bytes().to_vec(), cert.as_bytes().to_vec())),
        tls13_only: false,
        key_exchange_groups: &Default::default(),
    })
}
