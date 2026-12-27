use super::*;
use crate::reality::mldsa65_signing_key;
use crate::reality::reality_hello::RealityGroup;
use crate::reality::tests::reality_fixtures::{
    separate_target_records, target_with_unknown_extension, write_record_header,
};
fn offsets(data: &[u8], start: usize) -> Vec<usize> {
    use crate::buf_reader::BufReader;
    let mut shares = BufReader::new(data);
    let len = shares.read_u16_be().unwrap() as usize;
    assert_eq!(len, shares.remaining());
    let mut offsets = Vec::new();
    while !shares.is_consumed() {
        offsets.push(start + shares.position());
        shares.skip(2).unwrap();
        let len = shares.read_u16_be().unwrap() as usize;
        shares.skip(len).unwrap();
    }
    offsets
}
fn client_key_share_offsets(hello: &[u8]) -> Vec<usize> {
    let mut reader = extensions_reader(hello);
    while !reader.is_consumed() {
        let id = reader.read_u16_be().unwrap();
        let len = reader.read_u16_be().unwrap() as usize;
        let start = reader.position();
        let data = reader.read_slice(len).unwrap();
        if id == 51 {
            return offsets(data, start);
        }
    }
    panic!("missing key_share extension");
}

fn extensions_reader(hello: &[u8]) -> crate::buf_reader::BufReader<'_> {
    use crate::buf_reader::BufReader;

    let mut reader = BufReader::new(hello);
    reader.skip(43).unwrap();
    let session_len = reader.read_u8().unwrap() as usize;
    reader.skip(session_len).unwrap();
    let cipher_len = reader.read_u16_be().unwrap() as usize;
    reader.skip(cipher_len).unwrap();
    let compression_len = reader.read_u8().unwrap() as usize;
    reader.skip(compression_len).unwrap();
    let extensions_len = reader.read_u16_be().unwrap() as usize;
    assert_eq!(extensions_len, reader.remaining());
    reader
}
fn change_hello(case: &str, hello: &mut [u8], offsets: Vec<usize>) -> io::ErrorKind {
    match case {
        "client-unknown-shares" => {
            for (offset, group) in offsets.into_iter().zip([0xfe30u16, 0xfe31]) {
                hello[offset..offset + 2].copy_from_slice(&group.to_be_bytes());
            }
            io::ErrorKind::InvalidData
        }
        "client-truncated-share" => {
            // Keeps the TLS framing valid while overstating the last share's length.
            let offset = offsets[1] + 2;
            assert_eq!(&hello[offset..offset + 2], &[0, 32]);
            hello[offset..offset + 2].copy_from_slice(&33u16.to_be_bytes());
            io::ErrorKind::UnexpectedEof
        }
        _ => {
            hello[44] ^= 1;
            io::ErrorKind::PermissionDenied
        }
    }
}
fn denied(case: &str, hello: &mut [u8], sc: &RealityServerConfig) -> Vec<u8> {
    let offsets = client_key_share_offsets(hello);
    assert_eq!(offsets.len(), 2);
    let expected_error = change_hello(case, hello, offsets);
    let check = sc.clone();
    assert_eq!(
        check.authenticate_client_hello(hello).unwrap_err().kind(),
        expected_error
    );
    // A valid target flight reaches the admission-error branch, not hello fallback.
    crate::reality::default_target_records(&hello[44..76]).concat()
}
fn small(case: &str, hello: &[u8], sc: &RealityServerConfig) -> Vec<u8> {
    let (mut records, small_record) = small_records(case, hello);
    let mut encrypted = write_record_header(23, 600);
    encrypted.resize(605, 0);
    records[small_record] = encrypted.into();
    let check = sc.clone();
    let authenticated = check.authenticate_client_hello(hello).unwrap();
    assert_eq!(
        authenticated
            .into_connection(&records)
            .unwrap_err()
            .to_string(),
        "Unsupported REALITY target or insufficient capacity"
    );
    records.concat()
}
fn small_records(case: &str, hello: &[u8]) -> (Vec<Bytes>, usize) {
    if case == "small" {
        (crate::reality::default_target_records(&hello[44..76]), 2)
    } else {
        (
            separate_target_records(
                RealityGroup::X25519MlKem768,
                CipherSuite::AES_128_GCM_SHA256,
                &hello[44..76],
            ),
            3,
        )
    }
}
fn altered(case: &str, hello: &[u8]) -> Vec<u8> {
    let mut records = crate::reality::default_target_records(&hello[44..76]);
    match case {
        "bad-ccs" => records[1] = Bytes::from_static(&[20, 3, 3, 0, 1, 0]),
        "wrong-session" => {
            let mut sh = records[0].to_vec();
            sh[44] ^= 1;
            records[0] = sh.into();
        }
        "unknown-extension" => records[0] = target_with_unknown_extension(&records[0]),
        "combined-trailing" => {}
        "bad-late-record" => records.push(Bytes::from_static(&[255, 3, 3, 0, 0])),
        _ => unreachable!(),
    }
    records.concat()
}
fn retry(case: &str, hello: &[u8]) -> Vec<u8> {
    let mut message = vec![2, 0, 0, 0, 3, 3];
    if case == "retry" {
        let retry_random =
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b"HelloRetryRequest");
        message.extend_from_slice(retry_random.as_ref());
    } else {
        message.extend_from_slice(&[3; 32]);
    }
    message.push(32);
    message.extend_from_slice(&hello[44..76]);
    message.extend_from_slice(&[0x13, 1, 0]);
    let extensions = extensions(case);
    message.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    message.extend_from_slice(&extensions);
    let len = (message.len() - 4) as u32;
    message[1..4].copy_from_slice(&len.to_be_bytes()[1..]);
    let mut record = write_record_header(22, message.len() as u16);
    record.extend_from_slice(&message);
    record
}
fn extensions(case: &str) -> Vec<u8> {
    let mut extensions = vec![0, 43, 0, 2, 3, 4];
    if case == "retry" {
        extensions.extend_from_slice(&[0, 51, 0, 2, 0, 23]);
    } else {
        extensions.extend_from_slice(&[0, 51, 0, 5, 0xfe, 0x30, 0, 1, 1]);
    }
    extensions
}
fn response(case: &str, hello: &mut [u8], sc: &RealityServerConfig) -> Vec<u8> {
    let mut response = match case {
        "client-unknown-shares" | "client-truncated-share" | "client-bad-auth" => {
            denied(case, hello, sc)
        }
        "small" | "small-separate" => small(case, hello, sc),
        "bad-late-record" | "bad-ccs" | "wrong-session" | "unknown-extension"
        | "combined-trailing" => altered(case, hello),
        _ => retry(case, hello),
    };
    // A partial trailing record exercises the deframer's retained bytes.
    if matches!(case, "retry" | "unsupported" | "combined-trailing") {
        response.extend_from_slice(&[23, 3, 3]);
    }
    response
}
async fn decoy(listener: tokio::net::TcpListener, hello: &[u8], response: &[u8]) {
    let mut socket = reply(&listener, hello, response).await;
    let mut upstream = Vec::new();
    socket.read_to_end(&mut upstream).await.unwrap();
    assert_eq!(upstream, b"pending-live");
    socket.write_all(b"-reply").await.unwrap();
    socket.shutdown().await.unwrap();
}
async fn handshake(io: Stream, target: RealityServerTarget, parsed: ParsedClientHello, case: &str) {
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let result = setup_reality_server_stream(io, &target, parsed, &resolver)
        .await
        .unwrap();
    let TcpServerSetupResult::Session(session) = result else {
        panic!("expected transparent fallback for {case}");
    };
    session.await;
}
async fn peer_io(mut peer: DuplexStream, response: &[u8], case: &str) {
    let mut actual = vec![0; response.len()];
    peer.read_exact(&mut actual).await.unwrap();
    assert_eq!(actual, response, "{case}");
    peer.write_all(b"-live").await.unwrap();
    peer.shutdown().await.unwrap();
    let mut reply = Vec::new();
    peer.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, b"-reply");
}
async fn replay(case: &str, sc: RealityServerConfig, hello: Vec<u8>, response: Vec<u8>) {
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let target = forwarding_target(sc, &listener);
    let (io, parsed, peer) = preread(&hello).await;
    let handler = handshake(io, target, parsed, case);
    let decoy_io = decoy(listener, &hello, &response);
    let peer_io = peer_io(peer, &response, case);
    tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(handler, decoy_io, peer_io);
    })
    .await
    .unwrap_or_else(|_| panic!("transparent forwarding stalled for {case}"));
}
async fn preread(hello: &[u8]) -> (Stream, ParsedClientHello, DuplexStream) {
    let (io, mut peer) = tokio::io::duplex(65536);
    let mut flight = hello.to_vec();
    flight.extend_from_slice(b"pending");
    peer.write_all(&flight).await.unwrap();
    let mut io: Box<dyn AsyncStream> = Box::new(io);
    let parsed = crate::shadow_tls::read_client_hello(&mut io).await.unwrap();
    assert!(parsed.supports_tls13);
    assert_eq!(parsed.client_reader.unparsed_data(), b"pending");
    (io, parsed, peer)
}
pub(super) async fn check(case: &str) {
    let capture = crate::logging::test_capture::Capture::new();
    let (cc, mut sc) = configs(CipherSuite::AES_128_GCM_SHA256);
    let (seed, _) = crate::reality::generate_mldsa65_keypair().unwrap();
    sc.mldsa65_key = Some(mldsa65_signing_key(&seed).unwrap());
    let mut client = cc.create_connection().unwrap();
    let mut hello = Vec::new();
    client.write_tls(&mut hello).unwrap();
    let response = response(case, &mut hello, &sc);
    replay(case, sc, hello, response).await;
    assert_logs(case, &capture.finish());
}
fn assert_logs(case: &str, logs: &str) {
    let auth_failure = matches!(
        case,
        "client-unknown-shares" | "client-truncated-share" | "client-bad-auth"
    );
    if auth_failure {
        assert!(logs.contains("REALITY: Auth failed"), "{case}: {logs}");
    }
    assert_synthesis(case, logs);
    if case == "combined-trailing" {
        assert!(
            logs.contains("REALITY: Dest handshake failed"),
            "{case}: {logs}"
        );
    }
}

fn assert_synthesis(case: &str, logs: &str) {
    if matches!(case, "small" | "small-separate" | "unknown-extension") {
        assert!(
            logs.contains("Auth succeeded, building response"),
            "{case}: {logs}"
        );
        assert!(
            logs.contains("REALITY: Cannot synthesize"),
            "{case}: {logs}"
        );
    }
}
