use super::*;
use rustls::{ClientConnection, HandshakeKind, NamedGroup, ServerConnection};
use std::io::{Read, Write};

mod transport;
type Certificate = rcgen::CertifiedKey<rcgen::KeyPair>;
fn configured_groups(names: &str) -> TlsKeyExchangeGroups {
    if names.is_empty() {
        return TlsKeyExchangeGroups::default();
    }
    serde_json::from_value(serde_json::json!(
        names.split(',').map(str::trim).collect::<Vec<_>>()
    ))
    .unwrap()
}

fn fingerprint(cert: &rcgen::Certificate) -> String {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, cert.der())
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn configs(
    client_groups: &str,
    server_groups: &str,
) -> (rustls::ClientConfig, rustls::ServerConfig) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let client = try_create_client_config(ClientTlsSettings {
        verify_webpki: false,
        server_fingerprints: vec![fingerprint(&cert.cert)],
        alpn_protocols: vec!["hybrid-test".into()],
        enable_sni: true,
        client_key_and_cert: None,
        tls13_only: false,
        key_exchange_groups: &configured_groups(client_groups),
    })
    .unwrap();
    let server = server_config(&cert, server_groups, &["hybrid-test".into()], &[]);
    (client, server)
}
fn server_config(
    cert: &Certificate,
    server_groups: &str,
    alpn_protocols: &[String],
    client_fingerprints: &[String],
) -> rustls::ServerConfig {
    try_create_server_config(
        ServerTlsIdentity::pem(
            cert.cert.pem().as_bytes(),
            cert.signing_key.serialize_pem().as_bytes(),
        ),
        ServerTlsSettings {
            ca_cert_bytes: vec![],
            alpn_protocols,
            client_fingerprints,
            key_exchange_groups: &configured_groups(server_groups),
        },
    )
    .unwrap()
}
fn handshake(
    client: Arc<rustls::ClientConfig>,
    server: Arc<rustls::ServerConfig>,
) -> Result<(ClientConnection, ServerConnection), rustls::Error> {
    let mut client = ClientConnection::new(client, "localhost".try_into().unwrap()).unwrap();
    let mut server = ServerConnection::new(server).unwrap();
    for _ in 0..16 {
        exchange_flight(&mut client, &mut server)?;
        if !client.is_handshaking()
            && !server.is_handshaking()
            && !client.wants_write()
            && !server.wants_write()
        {
            return Ok((client, server));
        }
    }
    panic!("handshake did not converge");
}
fn exchange_flight(
    client: &mut ClientConnection,
    server: &mut ServerConnection,
) -> Result<(), rustls::Error> {
    let mut wire = Vec::new();
    client.write_tls(&mut wire).unwrap();
    for fragment in wire.chunks(37) {
        server.read_tls(&mut &fragment[..]).unwrap();
        server.process_new_packets()?;
    }
    wire.clear();
    server.write_tls(&mut wire).unwrap();
    for fragment in wire.chunks(37) {
        client.read_tls(&mut &fragment[..]).unwrap();
        client.process_new_packets()?;
    }
    Ok(())
}
fn assert_group(client: &ClientConnection, server: &ServerConnection, group: NamedGroup) {
    assert_eq!(
        client.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    assert_eq!(
        server.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    assert_eq!(
        client.negotiated_key_exchange_group().unwrap().name(),
        group
    );
    assert_eq!(
        server.negotiated_key_exchange_group().unwrap().name(),
        group
    );
    assert_eq!(client.alpn_protocol(), Some(b"hybrid-test".as_slice()));
}

#[test]
fn native_hybrids_exchange_data_and_resume_with_fresh_hybrid_keys() {
    for (name, group) in [
        ("X25519MLKEM768", NamedGroup::X25519MLKEM768),
        ("SecP256r1MLKEM768", NamedGroup::secp256r1MLKEM768),
    ] {
        let (client_config, server_config) = configs(name, name);
        assert!(!client_config.enable_early_data);
        assert_eq!(server_config.max_early_data_size, 0);
        assert!(!server_config.send_half_rtt_data);
        let client_config = Arc::new(client_config);
        let server_config = Arc::new(server_config);
        for kind in [HandshakeKind::Full, HandshakeKind::Resumed] {
            let (client, server) = handshake(client_config.clone(), server_config.clone()).unwrap();
            check_session(client, server, group, kind);
        }
    }
}
fn check_session(
    mut client: ClientConnection,
    mut server: ServerConnection,
    group: NamedGroup,
    kind: HandshakeKind,
) {
    assert_group(&client, &server, group);
    assert_eq!(client.handshake_kind(), Some(kind));
    assert_eq!(server.handshake_kind(), Some(kind));
    assert!(client.early_data().is_none());
    assert!(server.early_data().is_none());
    payload(client, server);
}
fn payload(mut client: ClientConnection, mut server: ServerConnection) {
    client.writer().write_all(b"client payload").unwrap();
    let mut wire = Vec::new();
    client.write_tls(&mut wire).unwrap();
    server.read_tls(&mut wire.as_slice()).unwrap();
    server.process_new_packets().unwrap();
    let mut payload = [0; 14];
    server.reader().read_exact(&mut payload).unwrap();
    assert_eq!(&payload, b"client payload");
    server.writer().write_all(b"server payload").unwrap();
    wire.clear();
    server.write_tls(&mut wire).unwrap();
    client.read_tls(&mut wire.as_slice()).unwrap();
    client.process_new_packets().unwrap();
    client.reader().read_exact(&mut payload).unwrap();
    assert_eq!(&payload, b"server payload");
}
#[test]
fn hybrid_only_rejects_classical_peers_in_both_roles() {
    for hybrid in ["X25519MLKEM768", "SecP256r1MLKEM768"] {
        for classical in ["X25519", "SecP256r1", "SecP384r1"] {
            for (client, server) in [(hybrid, classical), (classical, hybrid)] {
                let (client, server) = configs(client, server);
                assert!(handshake(Arc::new(client), Arc::new(server)).is_err());
            }
        }
    }
    let (client, server) = configs("X25519MLKEM768", "SecP256r1MLKEM768");
    assert!(handshake(Arc::new(client), Arc::new(server)).is_err());
}

#[test]
fn hybrid_only_rejects_tls12_in_both_roles() {
    for hybrid in ["X25519MLKEM768", "SecP256r1MLKEM768"] {
        let (client, mut server) = configs(hybrid, "X25519");
        server = rustls::ServerConfig::builder_with_provider(server.crypto_provider().clone())
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(server.cert_resolver.clone());
        assert!(handshake(Arc::new(client), Arc::new(server)).is_err());

        let (client, server) = configs("X25519", hybrid);
        let client = rustls::ClientConfig::builder_with_provider(client.crypto_provider().clone())
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(get_disabled_verifier())
            .with_no_client_auth();
        assert!(handshake(Arc::new(client), Arc::new(server)).is_err());
    }
}

#[test]
fn explicit_order_hello_retry_and_classical_fallback() {
    let (client, server) = configs("X25519MLKEM768, SecP256r1MLKEM768", "SecP256r1MLKEM768");
    let (client, server) = handshake(Arc::new(client), Arc::new(server)).unwrap();
    assert_group(&client, &server, NamedGroup::secp256r1MLKEM768);
    assert_eq!(
        client.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
    for (client, server) in [
        ("X25519MLKEM768, X25519", "X25519"),
        ("X25519", "X25519MLKEM768, X25519"),
        ("", "X25519"),
        ("X25519", ""),
    ] {
        let (client, server) = configs(client, server);
        let (client, server) = handshake(Arc::new(client), Arc::new(server)).unwrap();
        assert_group(&client, &server, NamedGroup::X25519);
    }
}

#[test]
fn provider_selection_is_local_and_ordered() {
    let original = groups(&get_crypto_provider());
    let (client, server) = configs("SecP256r1MLKEM768, X25519MLKEM768", "SecP256r1MLKEM768");
    assert_eq!(
        groups(client.crypto_provider()),
        [NamedGroup::secp256r1MLKEM768, NamedGroup::X25519MLKEM768]
    );
    assert_eq!(server.crypto_provider().kx_groups.len(), 1);
    for provider in [
        get_crypto_provider(),
        create_dns_client_config().crypto_provider().clone(),
        tls13_provider(),
    ] {
        assert_eq!(groups(&provider), original);
    }
}
fn groups(provider: &rustls::crypto::CryptoProvider) -> Vec<NamedGroup> {
    provider.kx_groups.iter().map(|g| g.name()).collect()
}
fn tls13_provider() -> Arc<rustls::crypto::CryptoProvider> {
    try_create_client_config(ClientTlsSettings {
        verify_webpki: false,
        server_fingerprints: vec![],
        alpn_protocols: vec![],
        enable_sni: true,
        client_key_and_cert: None,
        tls13_only: true,
        key_exchange_groups: &Default::default(),
    })
    .unwrap()
    .crypto_provider()
    .clone()
}
#[test]
fn hybrid_exchange_preserves_mutual_authentication_and_pinning() {
    for group in ["X25519MLKEM768", "SecP256r1MLKEM768"] {
        let server_cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let client_cert = rcgen::generate_simple_self_signed(vec!["client".into()]).unwrap();
        for (client_auth, pin_matches, success) in [
            (true, true, true),
            (false, true, false),
            (true, false, false),
        ] {
            let pin = server_pin(&server_cert.cert, pin_matches);
            let client = authenticated(group, client_auth.then_some(&client_cert), pin);
            let server = server_config(&server_cert, group, &[], &[fingerprint(&client_cert.cert)]);
            assert_eq!(
                handshake(Arc::new(client), Arc::new(server)).is_ok(),
                success
            );
        }
    }
}
fn authenticated(
    group: &str,
    certificate: Option<&Certificate>,
    pin: String,
) -> rustls::ClientConfig {
    try_create_client_config(ClientTlsSettings {
        verify_webpki: false,
        server_fingerprints: vec![pin],
        alpn_protocols: vec![],
        enable_sni: true,
        client_key_and_cert: certificate.map(|client_cert| {
            (
                client_cert.signing_key.serialize_pem().into_bytes(),
                client_cert.cert.pem().into_bytes(),
            )
        }),
        tls13_only: false,
        key_exchange_groups: &configured_groups(group),
    })
    .unwrap()
}
#[test]
fn default_and_mixed_lists_preserve_tls12_compatibility() {
    for configured in ["", "X25519MLKEM768, X25519"] {
        let (client, server) = configs(configured, "X25519");
        assert_tls12(client, legacy_server(server));
        let (client, server) = configs("X25519", configured);
        let mut client =
            rustls::ClientConfig::builder_with_provider(client.crypto_provider().clone())
                .with_protocol_versions(&[&rustls::version::TLS12])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(get_disabled_verifier())
                .with_no_client_auth();
        client.alpn_protocols = vec![b"hybrid-test".to_vec()];
        assert_tls12(client, server);
    }
}
fn assert_tls12(client: rustls::ClientConfig, server: rustls::ServerConfig) {
    let (client, server) = handshake(Arc::new(client), Arc::new(server)).unwrap();
    assert_eq!(
        client.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_2)
    );
    assert_eq!(
        server.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_2)
    );
}

fn server_pin(cert: &rcgen::Certificate, matches: bool) -> String {
    if matches {
        fingerprint(cert)
    } else {
        "00".repeat(32)
    }
}
fn legacy_server(server: rustls::ServerConfig) -> rustls::ServerConfig {
    let mut server = rustls::ServerConfig::builder_with_provider(server.crypto_provider().clone())
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(server.cert_resolver.clone());
    server.alpn_protocols = vec![b"hybrid-test".to_vec()];
    server
}
