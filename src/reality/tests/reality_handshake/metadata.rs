use super::*;
use crate::reality::reality_auth::{
    decrypt_session_id, derive_auth_key, encrypt_session_id, perform_ecdh,
};
use crate::reality::{RealityClientConfig, RealityServerConfig};
pub(super) fn padded() {
    let (cc, sc) = configs(CipherSuite::AES_128_GCM_SHA256);
    let mut client = cc.create_connection().unwrap();
    let mut records = Vec::new();
    client.write_tls(&mut records).unwrap();
    // Pad the hello past 16 KiB, as a client could after reassembly, and authenticate it again.
    let mut padding = vec![0xff, 0xa5, 0x45, 0x00];
    padding.resize(4 + 0x4500, 0);
    let records = crate::sniff::tests::extend_hello(records, &padding);
    // Rejoin the records into the single record that reassembly produces.
    let mut hello = crate::sniff::tests::records(&records, u16::MAX.into());
    let message_len = usize::from(u16::from_be_bytes([hello[3], hello[4]]));
    assert_eq!(hello.len(), 5 + message_len);
    assert!(message_len > 16384);
    authenticate(&mut hello, &sc);
    flight(&hello, sc);
}
fn flight(hello: &[u8], sc: RealityServerConfig) {
    let mut server = sc
        .authenticate_client_hello(hello)
        .unwrap()
        .into_connection(&target_records(
            RealityGroup::X25519MlKem768,
            CipherSuite::AES_128_GCM_SHA256,
            &hello[44..76],
        ))
        .unwrap();
    let mut flight = Vec::new();
    server.write_tls(&mut flight).unwrap();
    assert!(!flight.is_empty());
}
fn key(hello: &[u8], sc: &RealityServerConfig) -> [u8; 32] {
    let shares = extract_client_key_shares(hello).unwrap();
    let shared =
        perform_ecdh(&sc.private_key, shares.authentication_public_key().unwrap()).unwrap();
    derive_auth_key(&shared, &hello[11..31], b"REALITY").unwrap()
}
fn authenticate(hello: &mut [u8], sc: &RealityServerConfig) {
    let auth = key(hello, sc);
    sign(hello, &auth);
}
fn sign(hello: &mut [u8], auth: &[u8; 32]) -> [u8; 32] {
    let mut aad = hello[5..].to_vec();
    aad[39..71].fill(0);
    let mut payload = [0; 16];
    payload[..3].copy_from_slice(&[1, 8, 0]);
    payload[8..].fill(1);
    let session = encrypt_session_id(&payload, auth, &hello[31..43], &aad).unwrap();
    hello[44..76].copy_from_slice(&session);
    session
}
fn decode(hello: &[u8], sc: &RealityServerConfig) -> [u8; 16] {
    let auth = key(hello, sc);
    let session = hello[44..76].try_into().unwrap();
    let mut aad = hello[5..].to_vec();
    aad[39..71].fill(0);
    decrypt_session_id(session, &auth, &hello[31..43], &aad).unwrap()
}
pub(super) fn wire() {
    let (mut cc, mut sc) = configs(CipherSuite::AES_128_GCM_SHA256);
    let short_id = [1, 2, 3, 4, 5, 6, 7, 8];
    cc.short_id = short_id;
    sc.short_ids = vec![[0; 8], short_id, [255; 8]];
    sc.min_client_version = Some([1, 8, 0]);
    sc.max_client_version = Some([1, 8, 0]);
    sc.max_time_diff = Some(60_000);

    let mut client = cc.create_connection().unwrap();
    let mut hello = Vec::new();
    client.write_tls(&mut hello).unwrap();
    assert_eq!(hello[43], 32);
    let metadata = decode(&hello, &sc);
    check_metadata(&metadata, short_id);
    sc.authenticate_client_hello(&hello).unwrap();
}
fn check_metadata(metadata: &[u8; 16], short_id: [u8; 8]) {
    assert_eq!(metadata[..4], [1, 8, 0, 0]);
    let timestamp = u32::from_be_bytes(metadata[4..8].try_into().unwrap()) as u64;
    assert!(
        timestamp.abs_diff(
            crate::clock::RuntimeClock::default()
                .unix_seconds()
                .unwrap()
        ) <= 1
    );
    assert_eq!(metadata[8..], short_id);
}
pub(super) fn corrected_clock() {
    let clock = Arc::new(crate::clock::RuntimeClock::default());
    let raw = clock.unix_seconds().unwrap();
    let (cc, mut sc) = configs(CipherSuite::AES_128_GCM_SHA256);
    sc.max_time_diff = crate::config::common::default_reality_time_diff();
    assert_eq!(sc.max_time_diff, Some(60_000));
    let uncorrected = hello(cc.clone());
    let corrected = crate::clock::test_offset(&clock, 600_000_000);
    let mut hello = Vec::new();
    cc.create_connection_at(&clock)
        .unwrap()
        .write_tls(&mut hello)
        .unwrap();
    let metadata = decode(&hello, &sc);
    let timestamp = u32::from_be_bytes(metadata[4..8].try_into().unwrap()) as u64;
    assert!(timestamp.abs_diff(raw + 600) <= 1);
    check_clock(&sc, &hello, &uncorrected, &clock);
    drop(corrected);
    assert!(sc.authenticate_client_hello(&hello).is_err());
}
fn hello(cc: RealityClientConfig) -> Vec<u8> {
    let mut hello = Vec::new();
    cc.create_connection()
        .unwrap()
        .write_tls(&mut hello)
        .unwrap();
    hello
}
fn check_clock(
    sc: &RealityServerConfig,
    hello: &[u8],
    uncorrected: &[u8],
    clock: &Arc<crate::clock::RuntimeClock>,
) {
    sc.clone()
        .authenticate_client_hello_at(hello, clock)
        .unwrap();
    assert!(
        sc.clone()
            .authenticate_client_hello_at(uncorrected, clock)
            .is_err()
    );
}
pub(super) fn policy(case: &str) {
    let (mut client, mut sc) = policy_pair(case);
    let mut hello = Vec::new();
    client.write_tls(&mut hello).unwrap();
    if case == "tampered-hello" {
        hello[11] ^= 1;
    }
    if case == "timestamp" {
        authenticate(&mut hello, &sc);
        sc.max_time_diff = Some(60_000);
    }
    let result = sc.authenticate_client_hello(&hello);
    if matches!(case, "valid" | "plain-only" | "hybrid-only") {
        complete(client, result.unwrap(), case, &hello);
    } else {
        assert_eq!(
            result.unwrap_err().kind(),
            io::ErrorKind::PermissionDenied,
            "{case}"
        );
    }
}

fn policy_pair(case: &str) -> (TlsConnection, RealityServerConfig) {
    let (mut cc, mut sc) = configs(CipherSuite::AES_128_GCM_SHA256);
    match case {
        "short-id" => cc.short_id = [2; 8],
        "static-key" => sc.private_key = [43; 32],
        "minimum" => sc.min_client_version = Some([1, 8, 1]),
        "maximum" => sc.max_client_version = Some([1, 7, 9]),
        _ => {}
    }
    (client(cc, case), sc)
}
fn client(cc: RealityClientConfig, case: &str) -> TlsConnection {
    let mut crypto = reality_rustls_adapter::provider(&cc.cipher_suites);
    if case == "plain-only" {
        crypto.kx_groups.remove(0);
    }
    if case == "hybrid-only" {
        crypto.kx_groups.pop();
    }
    let schemes = crypto.signature_verification_algorithms.supported_schemes();
    cc.create_connection_with_options(crypto, schemes, Arc::new(rustls::NoKeyLog {}))
        .unwrap()
}
fn complete(
    mut client: TlsConnection,
    authenticated: crate::reality::reality_server::AuthenticatedClientHello,
    case: &str,
    hello: &[u8],
) {
    let group = if case == "plain-only" {
        RealityGroup::X25519
    } else {
        RealityGroup::X25519MlKem768
    };
    let mut server = authenticated
        .into_connection(&target_records(
            group,
            CipherSuite::AES_128_GCM_SHA256,
            &hello[44..76],
        ))
        .unwrap();
    let mut flight = Vec::new();
    server.write_tls(&mut flight).unwrap();
    client.feed(&flight).unwrap();
    flight.clear();
    client.write_tls(&mut flight).unwrap();
    server.feed(&flight).unwrap();
    assert!(!server.is_handshaking());
}
pub(super) fn invalid_shares() {
    let (cc, sc) = configs(CipherSuite::AES_128_GCM_SHA256);
    let mut client = cc.create_connection().unwrap();
    let mut hello = Vec::new();
    client.write_tls(&mut hello).unwrap();
    let shares = extract_client_key_shares(&hello).unwrap();
    let auth = key(&hello, &sc);
    let hybrid = shares.hybrid.unwrap();
    let position = hello
        .windows(hybrid.len())
        .position(|bytes| bytes == hybrid.as_slice())
        .unwrap();
    for invalid_mlkem in [false, true] {
        invalid_share(hello.clone(), position, invalid_mlkem, &auth, sc.clone());
    }
}
fn invalid_share(
    mut hello: Vec<u8>,
    position: usize,
    invalid_mlkem: bool,
    auth: &[u8; 32],
    sc: RealityServerConfig,
) {
    if invalid_mlkem {
        hello[position..position + 1184].fill(255);
    } else {
        hello[position + 1184..position + 1216].fill(0);
    }
    let session = sign(&mut hello, auth);
    let authenticated = sc.authenticate_client_hello(&hello).unwrap();
    let result = authenticated.into_connection(&target_records(
        RealityGroup::X25519MlKem768,
        CipherSuite::AES_128_GCM_SHA256,
        &session,
    ));
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Unsupported);
}
