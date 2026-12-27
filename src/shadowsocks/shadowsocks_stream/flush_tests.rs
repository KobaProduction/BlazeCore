use super::*;
use crate::copy_bidirectional::tests::{
    Capture, copy_response_with_flush_pressure, quota_test_payload,
};
use crate::prepend_stream::PrependStream;
use aws_lc_rs::aead::{AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn check_response_flushes(payload: &[u8]) {
    for (algorithm, aead2022) in [
        (&AES_128_GCM, false),
        (&AES_256_GCM, false),
        (&CHACHA20_POLY1305, false),
        (&AES_128_GCM, true),
        (&AES_256_GCM, true),
    ] {
        check_case(payload, algorithm, aead2022).await;
    }
}
const REQUEST: &[u8; 9] = b"\x01\x7f\x00\x00\x01\x00\x50\x00\x00";
type Key = Arc<Box<dyn ShadowsocksKey>>;
async fn check_case(payload: &[u8], algorithm: &'static Algorithm, aead2022: bool) {
    let salt_len = algorithm.key_len();
    let key = key(salt_len, aead2022);
    let (client, request_wire) = request(algorithm, key.clone(), aead2022).await;
    let capture = copy_response_with_flush_pressure(
        |stream| async move {
            let io = PrependStream::new(stream, Some(request_wire.into_boxed_slice()));
            server(Box::new(io), algorithm, key, aead2022).await
        },
        payload,
    )
    .await;
    assert_response_framing(&capture, payload.len(), salt_len, aead2022);

    decode(client, capture, payload).await;
}

async fn decode(mut client: ShadowsocksStream, capture: Capture, payload: &[u8]) {
    let (transport, _) = tokio::io::duplex(1);
    client.stream = Box::new(PrependStream::new(
        transport,
        Some(capture.data.into_boxed_slice()),
    ));
    let mut decoded = Vec::new();
    client.read_to_end(&mut decoded).await.unwrap();
    assert_eq!(decoded, payload);
}
fn key(salt_len: usize, aead2022: bool) -> Key {
    let key: Arc<Box<dyn ShadowsocksKey>> = Arc::new(if aead2022 {
        Box::new(super::super::blake3_key::Blake3Key::new(
            vec![42; salt_len].into_boxed_slice(),
            salt_len,
        ))
    } else {
        Box::new(super::super::DefaultKey::new("secret", salt_len))
    });
    key
}
async fn request(
    algorithm: &'static Algorithm,
    key: Key,
    aead2022: bool,
) -> (ShadowsocksStream, Vec<u8>) {
    let salt_len = algorithm.key_len();
    let (transport, mut peer) = tokio::io::duplex(4096);
    let mut client = ShadowsocksStream::new(
        Box::new(transport),
        if aead2022 {
            ShadowsocksStreamType::AEAD2022Client
        } else {
            ShadowsocksStreamType::Aead
        },
        algorithm,
        salt_len,
        key.clone(),
        None,
    );
    let wire = request_wire(&mut client, &mut peer, salt_len, aead2022).await;
    (client, wire)
}
async fn request_wire(
    client: &mut ShadowsocksStream,
    peer: &mut tokio::io::DuplexStream,
    salt_len: usize,
    aead2022: bool,
) -> Vec<u8> {
    let request = b"\x01\x7f\x00\x00\x01\x00\x50\x00\x00";
    client.write_all(request).await.unwrap();
    client.flush().await.unwrap();
    let metadata_len = if aead2022 {
        11 + 2 * TAG_LEN
    } else {
        METADATA_SIZE
    };
    let mut request_wire = vec![0; salt_len + metadata_len + request.len()];
    peer.read_exact(&mut request_wire).await.unwrap();
    request_wire
}
async fn server(
    stream: Box<dyn AsyncStream>,
    algorithm: &'static Algorithm,
    key: Key,
    aead2022: bool,
) -> ShadowsocksStream {
    let salt_len = algorithm.key_len();
    let mut server = ShadowsocksStream::new(
        stream,
        if aead2022 {
            ShadowsocksStreamType::AEAD2022Server
        } else {
            ShadowsocksStreamType::Aead
        },
        algorithm,
        salt_len,
        key,
        None,
    );
    let mut received_request = [0; 9];
    server.read_exact(&mut received_request).await.unwrap();
    assert_eq!(&received_request, REQUEST);
    server
}
fn assert_response_framing(capture: &Capture, payload_len: usize, salt_len: usize, aead2022: bool) {
    if payload_len == 0 {
        assert!(capture.data.is_empty());
        assert!(capture.first_write_offer.is_empty());
        return;
    }
    let overhead = if aead2022 {
        salt_len + 11 + salt_len + 2 * TAG_LEN
    } else {
        salt_len + METADATA_SIZE
    };
    assert!(capture.first_write_offer.len() > overhead);
    if payload_len < 1024 {
        assert_eq!(capture.first_write_offer.len(), overhead + payload_len);
    }
}

#[tokio::test]
async fn response_salt_waits_for_content_across_copier_flushes() {
    check_response_flushes(b"first response").await;
}

#[tokio::test]
async fn response_survives_copier_quota_flushes_and_eof() {
    let payload = quota_test_payload();
    check_response_flushes(&payload).await;
}

#[tokio::test]
async fn empty_response_never_emits_a_salt() {
    check_response_flushes(b"").await;
}

fn aead_over_duplex(stream: tokio::io::DuplexStream) -> ShadowsocksStream {
    let algorithm = &AES_128_GCM;
    let salt_len = algorithm.key_len();
    ShadowsocksStream::new(
        Box::new(stream),
        ShadowsocksStreamType::Aead,
        algorithm,
        salt_len,
        Arc::new(Box::new(super::super::DefaultKey::new("secret", salt_len))),
        None,
    )
}

#[tokio::test]
async fn shutdown_drains_accepted_ciphertext_before_transport_eof() {
    let (transport, peer) = tokio::io::duplex(1);
    let mut writer = aead_over_duplex(transport);
    let mut reader = aead_over_duplex(peer);
    let payload = b"final payload";
    writer.write_all(payload).await.unwrap();

    let mut shutdown = std::pin::pin!(writer.shutdown());
    assert!(futures::poll!(&mut shutdown).is_pending());
    let mut received = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(1), async {
        tokio::try_join!(shutdown, reader.read_to_end(&mut received)).unwrap();
    })
    .await
    .unwrap();
    assert_eq!(received, payload);
}

#[tokio::test]
async fn shutdown_drains_accepted_ciphertext_and_reports_write_failure() {
    let (transport, peer) = tokio::io::duplex(1);
    let mut writer = aead_over_duplex(transport);
    writer.write_all(b"final payload").await.unwrap();
    drop(peer);

    let error = writer.shutdown().await.unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
}
