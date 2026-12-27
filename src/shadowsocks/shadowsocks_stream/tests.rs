use super::super::blake3_key::Blake3Key;
use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn assert_message_capacity(
    writer: &mut ShadowsocksStream,
    reader: &mut ShadowsocksStream,
    capacity: usize,
    payload_byte: u8,
) {
    let oversized = vec![1; capacity + 1];
    let error =
        futures::future::poll_fn(|cx| Pin::new(&mut *writer).poll_write_message(cx, &oversized))
            .await
            .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);

    let payload = vec![payload_byte; capacity];
    futures::future::poll_fn(|cx| Pin::new(&mut *writer).poll_write_message(cx, &payload))
        .await
        .unwrap();
    writer.flush().await.unwrap();
    let mut received = vec![0; capacity];
    reader.read_exact(&mut received).await.unwrap();
    assert_eq!(received, payload);
}

#[tokio::test]
async fn aead2022_message_limits_include_initial_headers() {
    let key: Arc<Box<dyn ShadowsocksKey>> = Arc::new(Box::new(Blake3Key::new(
        vec![42; 16].into_boxed_slice(),
        16,
    )));
    let (mut client, mut server) = pair(key);
    let cap = ShadowsocksStreamType::AEAD2022Client.max_payload_len();
    let first_cap = cap + METADATA_SIZE - 16 - 11 - 2 * TAG_LEN;
    assert_message_capacity(&mut client, &mut server, first_cap, 2).await;
    for _ in 0..2 {
        assert_message_capacity(&mut server, &mut client, cap, 3).await;
    }
}
fn pair(key: Arc<Box<dyn ShadowsocksKey>>) -> (ShadowsocksStream, ShadowsocksStream) {
    let (left, right) = tokio::io::duplex(150000);
    let make = |io, role| {
        ShadowsocksStream::new(
            Box::new(io),
            role,
            &aws_lc_rs::aead::AES_128_GCM,
            16,
            key.clone(),
            None,
        )
    };
    let client = make(left, ShadowsocksStreamType::AEAD2022Client);
    let server = make(right, ShadowsocksStreamType::AEAD2022Server);
    (client, server)
}
#[tokio::test]
async fn message_limits_preserve_initial_and_subsequent_frames() {
    let key: Arc<Box<dyn ShadowsocksKey>> = Arc::new(Box::new(
        super::super::default_key::DefaultKey::new("test", 16),
    ));
    let (left, right) = tokio::io::duplex(65536);
    let make = |io| {
        ShadowsocksStream::new(
            Box::new(io),
            ShadowsocksStreamType::Aead,
            &aws_lc_rs::aead::AES_128_GCM,
            16,
            key.clone(),
            None,
        )
    };
    let mut writer = make(left);
    let mut reader = make(right);
    let cap = ShadowsocksStreamType::Aead.max_payload_len();
    for _ in 0..2 {
        assert_message_capacity(&mut writer, &mut reader, cap, 2).await;
    }
}

#[tokio::test]
async fn client_identity_headers_survive_backpressure_and_preserve_responses() {
    for algorithm in [&aws_lc_rs::aead::AES_128_GCM, &aws_lc_rs::aead::AES_256_GCM] {
        for count in [0, 1, 2] {
            for capacity in [7, 1024] {
                exchange(algorithm, count, capacity).await;
            }
        }
    }
}
async fn exchange(algorithm: &'static Algorithm, count: u8, capacity: usize) {
    let len = algorithm.key_len();
    let user_key = vec![0x33; len].into_boxed_slice();
    let client_key = identity(&user_key, count);
    let (client_io, peer_io) = tokio::io::duplex(capacity);
    let client = client_stream(client_io, algorithm, client_key.clone());
    let payload = vec![0x5a; 80_000];
    let send = send(client, &payload);
    let receive = receive(algorithm, user_key, client_key, peer_io, count, &payload);
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
                        tokio::join!(send, receive)
                    })
                    .await
                    .unwrap_or_else(|_| {
                        panic!("Shadowsocks exchange timed out with {len}-byte key, {count} identities and {capacity}-byte buffer")
                    });
}
fn client_stream(
    io: tokio::io::DuplexStream,
    algorithm: &'static Algorithm,
    key: Arc<Box<dyn ShadowsocksKey>>,
) -> ShadowsocksStream {
    ShadowsocksStream::new(
        Box::new(io),
        ShadowsocksStreamType::AEAD2022Client,
        algorithm,
        algorithm.key_len(),
        key,
        None,
    )
}
fn identity(user_key: &[u8], count: u8) -> Arc<Box<dyn ShadowsocksKey>> {
    let len = user_key.len();
    let client_key: Arc<Box<dyn ShadowsocksKey>> = Arc::new(Box::new(
        Blake3Key::new(user_key.into(), len).with_identity_keys(
            (0..count)
                .map(|i| vec![i + 1; len].into_boxed_slice())
                .collect(),
        ),
    ));
    client_key
}
async fn send(mut client: ShadowsocksStream, payload: &[u8]) {
    client.write_all(b"request").await.unwrap();
    client.write_all(payload).await.unwrap();
    client.flush().await.unwrap();
    client.shutdown().await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    assert_eq!(response, b"response");
}
async fn receive(
    algorithm: &'static Algorithm,
    user_key: Box<[u8]>,
    client_key: Arc<Box<dyn ShadowsocksKey>>,
    mut peer_io: tokio::io::DuplexStream,
    count: u8,
    payload: &[u8],
) {
    let len = algorithm.key_len();
    let mut salt = vec![0; len];
    peer_io.read_exact(&mut salt).await.unwrap();
    let mut headers = vec![0; usize::from(count) * 16];
    peer_io.read_exact(&mut headers).await.unwrap();
    assert_eq!(headers, client_key.create_identity_headers(&salt).unwrap());
    let transport =
        crate::prepend_stream::PrependStream::new(peer_io, Some(salt.into_boxed_slice()));
    let server = ShadowsocksStream::new(
        Box::new(transport),
        ShadowsocksStreamType::AEAD2022Server,
        algorithm,
        len,
        Arc::new(Box::new(Blake3Key::new(user_key, len))),
        None,
    );
    respond(server, payload).await;
}
async fn respond(mut server: ShadowsocksStream, payload: &[u8]) {
    let mut request = Vec::new();
    server.read_to_end(&mut request).await.unwrap();
    assert_eq!(&request[..7], b"request");
    assert_eq!(&request[7..], payload);
    server.write_all(b"response").await.unwrap();
    server.flush().await.unwrap();
    server.shutdown().await.unwrap();
}
#[test]
fn client_identity_responses_require_user_key_and_matching_request_salt() {
    for algorithm in [&aws_lc_rs::aead::AES_128_GCM, &aws_lc_rs::aead::AES_256_GCM] {
        for (response_key, matching_salt) in
            [(0x33, true), (0x11, true), (0x22, true), (0x33, false)]
        {
            response_case(algorithm, response_key, matching_salt);
        }
    }
}
fn response_case(algorithm: &'static Algorithm, response_key: u8, matching_salt: bool) {
    let mut client = response_client(algorithm);
    let mut server = response_server(algorithm, response_key);
    server.is_initial_read = false;
    let mut request_salt = client.encrypt_iv.clone();
    if !matching_salt {
        request_salt[0] ^= 1;
    }
    server.decrypt_iv = Some(request_salt);
    server.process_write_header(b"response").unwrap();
    let wire = &server.tx.write_cache[..server.tx.write_cache_end_offset];
    client.rx.unprocessed_buf[..wire.len()].copy_from_slice(wire);
    client.rx.unprocessed_end_offset = wire.len();
    verify_response(&mut client, response_key, matching_salt);
}
fn response_client(algorithm: &'static Algorithm) -> ShadowsocksStream {
    let len = algorithm.key_len();
    let (transport, _peer) = tokio::io::duplex(1);
    ShadowsocksStream::new(
        Box::new(transport),
        ShadowsocksStreamType::AEAD2022Client,
        algorithm,
        len,
        Arc::new(Box::new(
            Blake3Key::new(vec![0x33; len].into_boxed_slice(), len).with_identity_keys(vec![
                vec![0x11; len].into_boxed_slice(),
                vec![0x22; len].into_boxed_slice(),
            ]),
        )),
        None,
    )
}
fn response_server(algorithm: &'static Algorithm, response_key: u8) -> ShadowsocksStream {
    let len = algorithm.key_len();
    let (transport, _peer) = tokio::io::duplex(1);
    ShadowsocksStream::new(
        Box::new(transport),
        ShadowsocksStreamType::AEAD2022Server,
        algorithm,
        len,
        Arc::new(Box::new(Blake3Key::new(
            vec![response_key; len].into_boxed_slice(),
            len,
        ))),
        None,
    )
}
fn verify_response(client: &mut ShadowsocksStream, response_key: u8, matching_salt: bool) {
    if response_key != 0x33 || !matching_salt {
        let error = client.process_read_header().unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        if !matching_salt {
            assert_eq!(
                error.to_string(),
                "server returned request salt does not match"
            );
        }
    } else {
        client.process_read_header().unwrap();
        assert!(matches!(
            client.try_decrypt().unwrap(),
            DecryptState::Success
        ));
        assert_eq!(
            &client.rx.processed_buf[..client.rx.processed_end_offset],
            b"response"
        );
    }
}
#[test]
fn client_identity_initial_write_limits_leave_rejected_requests_unqueued() {
    for algorithm in [&aws_lc_rs::aead::AES_128_GCM, &aws_lc_rs::aead::AES_256_GCM] {
        for count in [0, 1, 2, 64] {
            write_limit(algorithm, count);
        }
    }
}
fn write_limit(algorithm: &'static Algorithm, count: usize) {
    let len = algorithm.key_len();
    let user_key = vec![0x33; len].into_boxed_slice();
    let client_key = Blake3Key::new(user_key.clone(), len).with_identity_keys(
        (0..count)
            .map(|i| vec![i as u8; len].into_boxed_slice())
            .collect(),
    );
    let (transport, _peer) = tokio::io::duplex(1);
    let mut client = client_stream(transport, algorithm, Arc::new(Box::new(client_key)));
    let oversized = check_rejection(&mut client, len, count);
    let max_initial = oversized.len() - 1;
    let payload = &oversized[..max_initial];
    assert_eq!(client.process_write_header(payload).unwrap(), payload.len());
    assert_eq!(
        client.tx.write_cache_end_offset,
        client.tx.write_cache.len()
    );
    read_limit(algorithm, user_key, count, &client, payload)
}
fn check_rejection(client: &mut ShadowsocksStream, len: usize, count: usize) -> Vec<u8> {
    let max_initial = client.tx.write_cache.len() - len - 11 - 2 * TAG_LEN;
    let oversized = vec![0x5a; max_initial + 1];
    assert_eq!(
        client.process_write_header(&oversized).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
    assert_eq!(
        client.tx.write_cache_end_offset, 0,
        "{len}-byte key, {count} identities"
    );
    assert_eq!(client.tx.write_cache_start_offset, 0);
    oversized
}
fn read_limit(
    algorithm: &'static Algorithm,
    user_key: Box<[u8]>,
    count: usize,
    client: &ShadowsocksStream,
    payload: &[u8],
) {
    let len = algorithm.key_len();
    let (transport, _peer) = tokio::io::duplex(1);
    let mut server = ShadowsocksStream::new(
        Box::new(transport),
        ShadowsocksStreamType::AEAD2022Server,
        algorithm,
        len,
        Arc::new(Box::new(Blake3Key::new(user_key, len))),
        None,
    );
    server.rx.unprocessed_buf[..len].copy_from_slice(&client.tx.write_cache[..len]);
    let chunks = &client.tx.write_cache[len + count * 16..client.tx.write_cache_end_offset];
    server.rx.unprocessed_buf[len..len + chunks.len()].copy_from_slice(chunks);
    server.rx.unprocessed_end_offset = len + chunks.len();
    read_payload(&mut server, payload);
}
fn read_payload(server: &mut ShadowsocksStream, payload: &[u8]) {
    server.process_read_header().unwrap();
    assert!(matches!(
        server.try_decrypt().unwrap(),
        DecryptState::Success
    ));
    assert_eq!(
        &server.rx.processed_buf[..server.rx.processed_end_offset],
        payload
    );
}
#[test]
fn timestamp_window_is_symmetric_and_inclusive() {
    for timestamp in [970, 1000, 1030] {
        assert!(validate_timestamp(timestamp, 1000).is_ok());
    }
    for timestamp in [969, 1031, u64::MAX] {
        assert!(validate_timestamp(timestamp, 1000).is_err());
    }
    assert!(validate_timestamp(0, 0).is_ok());
}

#[test]
fn corrected_clock_reaches_encrypted_request_and_response_headers() {
    const CHILD: &str = "BLAZECORE_SS2022_CLOCK_CHILD";
    if std::env::var_os(CHILD).is_none() {
        blazecore_test_support::isolated::run_isolated(
            "shadowsocks::shadowsocks_stream::tests::corrected_clock_reaches_encrypted_request_and_response_headers",
            CHILD,
            "1",
        );
        return;
    }
    let clock = Arc::new(crate::clock::RuntimeClock::default());
    let make = |kind| clock_stream(kind, &clock);
    let raw = clock.unix_seconds().unwrap();
    let guard = crate::clock::test_offset(&clock, 600_000_000);
    let mut client = make(ShadowsocksStreamType::AEAD2022Client);
    let mut server = make(ShadowsocksStreamType::AEAD2022Server);
    let wire = corrected_request(&mut client, &mut server, raw);
    let response = corrected_response(&mut client, &mut server, raw);
    drop(guard);
    check_uncorrected(&clock, client, &wire, response);
}
fn clock_stream(
    kind: ShadowsocksStreamType,
    clock: &Arc<crate::clock::RuntimeClock>,
) -> ShadowsocksStream {
    let (transport, _) = tokio::io::duplex(1);
    ShadowsocksStream::new(
        Box::new(transport),
        kind,
        &aws_lc_rs::aead::AES_128_GCM,
        16,
        Arc::new(Box::new(Blake3Key::new(
            vec![0x33; 16].into_boxed_slice(),
            16,
        ))),
        None,
    )
    .with_clock(Some(clock.clone()))
}
fn corrected_request(
    client: &mut ShadowsocksStream,
    server: &mut ShadowsocksStream,
    raw: u64,
) -> Vec<u8> {
    client.process_write_header(b"request").unwrap();
    let wire = client.tx.write_cache[..client.tx.write_cache_end_offset].to_vec();
    server.rx.unprocessed_buf[..wire.len()].copy_from_slice(&wire);
    server.rx.unprocessed_end_offset = wire.len();
    server.process_read_header().unwrap();
    let timestamp = u64::from_be_bytes(server.rx.unprocessed_buf[17..25].try_into().unwrap());
    assert!(timestamp.abs_diff(raw + 600) <= 1);
    wire
}
fn corrected_response<'a>(
    client: &mut ShadowsocksStream,
    server: &'a mut ShadowsocksStream,
    raw: u64,
) -> &'a [u8] {
    server.is_initial_read = false;
    server.process_write_header(b"response").unwrap();
    let response = &server.tx.write_cache[..server.tx.write_cache_end_offset];
    client.rx.unprocessed_buf[..response.len()].copy_from_slice(response);
    client.rx.unprocessed_end_offset = response.len();
    client.process_read_header().unwrap();
    let timestamp = u64::from_be_bytes(client.rx.unprocessed_buf[17..25].try_into().unwrap());
    assert!(timestamp.abs_diff(raw + 600) <= 1);
    response
}
fn check_uncorrected(
    clock: &Arc<crate::clock::RuntimeClock>,
    client: ShadowsocksStream,
    wire: &[u8],
    response: &[u8],
) {
    let make = |kind| clock_stream(kind, clock);
    let mut uncorrected_client = make(ShadowsocksStreamType::AEAD2022Client);
    // Reuses the request salt with a fresh response decryptor.
    uncorrected_client.encrypt_iv = client.encrypt_iv.clone();
    uncorrected_client.rx.unprocessed_buf[..response.len()].copy_from_slice(response);
    uncorrected_client.rx.unprocessed_end_offset = response.len();
    let error = uncorrected_client.process_read_header().unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("30-second window"), "{error}");
    let mut uncorrected = make(ShadowsocksStreamType::AEAD2022Server);
    uncorrected.rx.unprocessed_buf[..wire.len()].copy_from_slice(wire);
    uncorrected.rx.unprocessed_end_offset = wire.len();
    assert!(
        uncorrected
            .process_read_header()
            .unwrap_err()
            .to_string()
            .contains("30-second window")
    );
}
#[tokio::test]
async fn full_output_buffer_preserves_the_decrypted_length_and_nonce() {
    let algorithm = &aws_lc_rs::aead::AES_128_GCM;
    let mut stream = full_stream(algorithm);
    let packet = length_packet(algorithm);
    stream.rx.unprocessed_buf[..packet.len()].copy_from_slice(&packet);
    stream.rx.unprocessed_end_offset = packet.len();
    stream.rx.processed_end_offset = stream.rx.processed_buf.len();
    assert!(matches!(
        stream.try_decrypt().unwrap(),
        DecryptState::BufferFull
    ));
    assert_eq!(stream.rx.unprocessed_pending_len, Some(3));
    stream.rx.processed_end_offset = 0;
    assert!(matches!(
        stream.try_decrypt().unwrap(),
        DecryptState::Success
    ));
    assert_eq!(&stream.rx.processed_buf[..3], b"abc");
    assert_eq!(stream.rx.unprocessed_pending_len, None);
}
fn full_stream(algorithm: &'static Algorithm) -> ShadowsocksStream {
    let (transport, _) = tokio::io::duplex(1);
    let mut stream = ShadowsocksStream::new(
        Box::new(transport),
        ShadowsocksStreamType::Aead,
        algorithm,
        16,
        Arc::new(Box::new(super::super::default_key::DefaultKey::new(
            "test", 16,
        ))),
        None,
    );
    stream.opening_key = Some(OpeningKey::new(
        UnboundKey::new(algorithm, &[7; 16]).unwrap(),
        IncreasingSequence::new(),
    ));
    stream
}
fn length_packet(algorithm: &'static Algorithm) -> Vec<u8> {
    let mut seal = SealingKey::new(
        UnboundKey::new(algorithm, &[7; 16]).unwrap(),
        IncreasingSequence::new(),
    );
    let mut packet = Vec::new();
    for plaintext in [&[0, 3][..], b"abc"] {
        let mut chunk = plaintext.to_vec();
        seal.seal_in_place_append_tag(Aad::empty(), &mut chunk)
            .unwrap();
        packet.extend(chunk);
    }
    packet
}
