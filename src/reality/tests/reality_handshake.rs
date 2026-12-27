use std::io::{self, BufRead, Read, Write};
use std::sync::Arc;

use crate::crypto::TlsConnection;
use bytes::Bytes;
use parking_lot::Mutex;

use super::reality_fixtures::{
    configs, established_pair, handshake, separate_target_records, target_records,
    target_with_unknown_extension, write_record_header,
};
use crate::reality::reality_hello::{RealityGroup, extract_client_key_shares};
use crate::reality::{CipherSuite, DEFAULT_CIPHER_SUITES, reality_rustls_adapter};

mod metadata;
mod records;
use records::mutate_record;
#[derive(Debug, Default)]
struct Secrets(Mutex<std::collections::HashMap<String, Vec<u8>>>);

#[test]
fn provider_preserves_cipher_defaults_order_and_duplicates() {
    for suites in [
        Vec::new(),
        vec![
            CipherSuite::CHACHA20_POLY1305_SHA256,
            CipherSuite::AES_256_GCM_SHA384,
        ],
        vec![CipherSuite::AES_128_GCM_SHA256; 2],
    ] {
        check_suites(&suites);
    }
}

fn check_suites(suites: &[CipherSuite]) {
    let provider = reality_rustls_adapter::provider(suites);
    let expected = if suites.is_empty() {
        DEFAULT_CIPHER_SUITES
    } else {
        suites
    };
    assert_eq!(
        provider
            .cipher_suites
            .iter()
            .map(|suite| u16::from(suite.suite()))
            .collect::<Vec<_>>(),
        expected.iter().map(CipherSuite::id).collect::<Vec<_>>()
    );
}

#[test]
fn interleaved_connections_do_not_share_authentication_state() {
    let pending: Vec<_> = (0..4).map(|_| pending_pair(Arc::default(), true)).collect();
    for (mut client, mut server, flight) in pending {
        client.feed(&flight.concat()).unwrap();
        let mut wire = Vec::new();
        client.write_tls(&mut wire).unwrap();
        server.feed(&wire).unwrap();
        assert!(!client.is_handshaking() && !server.is_handshaking());
    }
}

#[test]
fn real_target_certificate_never_authenticates_reality() {
    let (cc, _) = configs(CipherSuite::AES_128_GCM_SHA256);
    let mut server = ordinary_server();
    let mut client = cc.create_connection().unwrap();
    let mut wire = Vec::new();
    client.write_tls(&mut wire).unwrap();
    let mut input = wire.as_slice();
    while !input.is_empty() {
        server.read_tls(&mut input).unwrap();
        server.process_new_packets().unwrap();
    }
    wire.clear();
    server.write_tls(&mut wire).unwrap();
    assert_eq!(
        client.feed(&wire).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert!(client.is_handshaking() && !client.wants_write());
}

fn ordinary_server() -> rustls::ServerConnection {
    let cert = rcgen::generate_simple_self_signed(vec!["cover.test".into()]).unwrap();
    let config = rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
    rustls::ServerConnection::new(Arc::new(config)).unwrap()
}

#[test]
fn authenticated_hellos_longer_than_one_record_reach_rustls() {
    metadata::padded();
}

#[test]
fn ordinary_tls_client_hello_is_denied() {
    let (_, sc) = configs(CipherSuite::AES_128_GCM_SHA256);
    let config = rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let mut client =
        rustls::ClientConnection::new(Arc::new(config), "cover.test".try_into().unwrap()).unwrap();
    let mut hello = Vec::new();
    client.write_tls(&mut hello).unwrap();
    assert_eq!(
        sc.authenticate_client_hello(&hello).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
}

impl rustls::KeyLog for Secrets {
    fn log(&self, label: &str, _: &[u8], secret: &[u8]) {
        self.0.lock().insert(label.into(), secret.to_vec());
    }
}

fn records(wire: &[u8]) -> Vec<Bytes> {
    let mut deframer = crate::crypto::tls_deframer::TlsDeframer::new();
    deframer.feed(wire);
    let records = deframer.next_records().unwrap();
    assert_eq!(deframer.pending_bytes(), 0);
    records
}

fn pending_pair(
    secrets: Arc<Secrets>,
    omit_ed25519: bool,
) -> (TlsConnection, TlsConnection, Vec<Bytes>) {
    let (cc, sc) = configs(CipherSuite::AES_128_GCM_SHA256);
    let mut client = logged_client(cc, secrets, omit_ed25519);
    let mut hello = Vec::new();
    client.write_tls(&mut hello).unwrap();
    let authenticated = sc.authenticate_client_hello(&hello).unwrap();
    let target = separate_target_records(
        RealityGroup::X25519MlKem768,
        CipherSuite::AES_128_GCM_SHA256,
        &hello[44..76],
    );
    let mut server = authenticated.into_connection(&target).unwrap();
    let mut wire = Vec::new();
    server.write_tls(&mut wire).unwrap();
    (client, server, records(&wire))
}

fn logged_client(
    cc: crate::reality::RealityClientConfig,
    secrets: Arc<Secrets>,
    omit_ed25519: bool,
) -> TlsConnection {
    let crypto = reality_rustls_adapter::provider(&cc.cipher_suites);
    let mut schemes = crypto.signature_verification_algorithms.supported_schemes();
    if omit_ed25519 {
        schemes.retain(|scheme| *scheme != rustls::SignatureScheme::ED25519);
    }
    cc.create_connection_with_options(crypto, schemes, secrets)
        .unwrap()
}

#[test]
fn minimal_encrypted_extensions_are_empty_and_complete_handshake() {
    let secrets = Arc::new(Secrets::default());
    let (mut client, mut server, flight) = pending_pair(secrets.clone(), false);
    client.feed(&flight[..2].concat()).unwrap();
    assert_eq!(flight[2].len(), 28);
    let secret = secrets.0.lock()["SERVER_HANDSHAKE_TRAFFIC_SECRET"].clone();
    let unchanged = mutate_record(&flight[2], &secret, 0, |plaintext| {
        assert_eq!(plaintext.as_slice(), &[8, 0, 0, 2, 0, 0, 22]);
    });
    assert_eq!(unchanged, flight[2]);
    client.feed(&flight[2..].concat()).unwrap();
    let mut finished = Vec::new();
    client.write_tls(&mut finished).unwrap();
    server.feed(&finished).unwrap();
    assert!(!client.is_handshaking() && !server.is_handshaking());
}

#[test]
fn authenticated_unadvertised_ed25519_and_key_updates() {
    let (mut client, mut server, flight) = pending_pair(Arc::default(), true);
    client.feed(&flight.concat()).unwrap();
    let mut wire = Vec::new();
    client.write_tls(&mut wire).unwrap();
    server.feed(&wire).unwrap();
    assert!(!client.is_handshaking() && !server.is_handshaking());
    for _ in 0..3 {
        key_update(&mut client, &mut server, &mut wire);
    }
}

fn key_update(client: &mut TlsConnection, server: &mut TlsConnection, wire: &mut Vec<u8>) {
    client.refresh_traffic_keys().unwrap();
    client.writer().write_all(b"updated client").unwrap();
    wire.clear();
    client.write_tls(wire).unwrap();
    server.feed(wire).unwrap();
    let mut data = [0; 14];
    server.reader().read_exact(&mut data).unwrap();
    assert_eq!(&data, b"updated client");
    server.refresh_traffic_keys().unwrap();
    server.writer().write_all(b"updated server").unwrap();
    wire.clear();
    server.write_tls(wire).unwrap();
    client.feed(wire).unwrap();
    client.reader().read_exact(&mut data).unwrap();
    assert_eq!(&data, b"updated server");
}

#[test]
fn certificate_verify_and_server_finished_must_verify() {
    // Re-encrypt corrupted plaintext with valid AEAD tags: this tests signature/Finished validation.
    for (index, kind) in [
        (3, io::ErrorKind::PermissionDenied),
        (4, io::ErrorKind::PermissionDenied),
        (5, io::ErrorKind::InvalidData),
    ] {
        records::check_corruption(index, kind);
    }
}

#[test]
fn firefox_fingerprint_authenticates_reality() {
    use crate::config::TlsFingerprint;

    for (profile, group) in [
        ("firefox-120", RealityGroup::X25519),
        ("firefox-148", RealityGroup::X25519MlKem768),
    ] {
        let (mut client, server) = configs(CipherSuite::AES_128_GCM_SHA256);
        client.fingerprint = Some(TlsFingerprint::parse(profile).unwrap());
        handshake(client, server, group, target_records, 37);
    }
}

#[test]
fn client_hello_carries_authenticated_reality_metadata() {
    metadata::wire();
}

#[test]
fn corrected_clock_reaches_authenticated_wire_timestamp_and_server_policy() {
    const CHILD: &str = "BLAZECORE_REALITY_CLOCK_CHILD";
    if std::env::var_os(CHILD).is_none() {
        blazecore_test_support::isolated::run_isolated(
            "reality::tests::reality_handshake::corrected_clock_reaches_authenticated_wire_timestamp_and_server_policy",
            CHILD,
            "1",
        );
        return;
    }
    metadata::corrected_clock();
}

#[test]
fn authentication_policy_and_client_share_variants() {
    for case in [
        "valid",
        "plain-only",
        "hybrid-only",
        "short-id",
        "static-key",
        "minimum",
        "maximum",
        "timestamp",
        "tampered-hello",
    ] {
        metadata::policy(case);
    }
}

#[test]
fn rejected_client_finished_never_completes_handshake() {
    let secrets = Arc::new(Secrets::default());
    let (mut client, mut server, flight) = pending_pair(secrets.clone(), false);
    client.feed(&flight.concat()).unwrap();
    let mut wire = Vec::new();
    client.write_tls(&mut wire).unwrap();
    let secret = secrets.0.lock()["CLIENT_HANDSHAKE_TRAFFIC_SECRET"].clone();
    for record in records(&wire) {
        if record[0] == 20 {
            server.feed(&record).unwrap();
            continue;
        }
        let bad = mutate_record(&record, &secret, 0, |plaintext| plaintext[4] ^= 1);
        let error = server.feed(&bad).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(server.is_handshaking());
        assert!(server.reader().fill_buf().is_err());
        assert!(server.writer().write(b"forbidden").is_err());
        assert!(!server.wants_write());
    }
}

#[test]
fn server_hello_must_echo_session_and_select_offered_cipher() {
    for offset in [44, 76] {
        let (mut client, _, flight) = pending_pair(Arc::default(), false);
        let mut hello = flight[0].to_vec();
        hello[offset] ^= 1;
        assert!(client.feed(&hello).is_err());
        assert!(client.is_handshaking());
        assert!(!client.wants_write());
    }
}

#[test]
fn target_selection_is_an_allowlist_not_local_preference() {
    for allowed in [false, true] {
        let (mut cc, mut sc) = configs(CipherSuite::AES_128_GCM_SHA256);
        cc.cipher_suites = DEFAULT_CIPHER_SUITES.to_vec();
        if allowed {
            sc.cipher_suites = cc.cipher_suites.clone();
        }
        let mut client = cc.create_connection().unwrap();
        let mut hello = Vec::new();
        client.write_tls(&mut hello).unwrap();
        let authenticated = sc.authenticate_client_hello(&hello).unwrap();
        let target = target_records(
            RealityGroup::X25519,
            CipherSuite::AES_256_GCM_SHA384,
            &hello[44..76],
        );
        let result = authenticated.into_connection(&target);
        check_selection(result, allowed, client, &target);
    }
}

fn check_selection(
    result: io::Result<TlsConnection>,
    allowed: bool,
    mut client: TlsConnection,
    target: &[Bytes],
) {
    if allowed {
        let mut server = result.unwrap();
        let mut wire = Vec::new();
        server.write_tls(&mut wire).unwrap();
        // This fixture has supported_versions before key_share; preserve every byte preceding the share.
        assert_eq!(&wire[..90], &target[0][..90]);
        client.feed(&wire).unwrap();
        assert!(!client.is_handshaking());
    } else {
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Unsupported);
    }
}

#[test]
fn rejected_templates_never_queue_synthetic_output() {
    for case in [
        "ccs",
        "version",
        "type",
        "length",
        "short",
        "short-extensions",
        "extra",
        "session",
        "unknown-extension",
    ] {
        records::check_template(case);
    }
}

#[test]
fn authenticated_invalid_tls_shares_forward_before_commit() {
    metadata::invalid_shares();
}

#[test]
fn tcp_eof_without_close_notify_is_not_clean_tls_eof() {
    let (mut client, mut server) = established_pair();
    client.writer().write_all(b"request").unwrap();
    server.writer().write_all(b"response").unwrap();
    let mut wire = Vec::new();
    client.write_tls(&mut wire).unwrap();
    server.feed(&wire).unwrap();
    wire.clear();
    server.write_tls(&mut wire).unwrap();
    client.feed(&wire).unwrap();
    assert_eq!(client.read_tls(&mut io::empty()).unwrap(), 0);
    assert_eq!(server.read_tls(&mut io::empty()).unwrap(), 0);
    let mut response = [0; 8];
    client.reader().read_exact(&mut response).unwrap();
    assert_eq!(&response, b"response");
    let mut request = [0; 7];
    server.reader().read_exact(&mut request).unwrap();
    assert_eq!(&request, b"request");
    unexpected_eof(client, &mut response);
    unexpected_eof(server, &mut request);
}

fn unexpected_eof(mut client: TlsConnection, response: &mut [u8]) {
    assert_eq!(
        client.reader().read(response).unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
}

#[test]
fn reality_separate_and_observed_trailing_record_without_mldsa() {
    for &cipher in DEFAULT_CIPHER_SUITES {
        for group in [RealityGroup::X25519, RealityGroup::X25519MlKem768] {
            let (cc, sc) = configs(cipher);
            handshake(cc, sc, group, separate_target_records, 1);
            let (cc, sc) = configs(cipher);
            handshake(
                cc,
                sc,
                group,
                |group, cipher, session| {
                    let mut records = separate_target_records(group, cipher, session);
                    let mut trailing = write_record_header(23, 59);
                    trailing.resize(64, 0);
                    records.push(trailing.into());
                    records
                },
                17,
            );
        }
    }
}
