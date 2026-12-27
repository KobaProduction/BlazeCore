use super::*;
use crate::crypto::CryptoTlsStream;
use crate::crypto::tls_deframer::TlsDeframer;
use futures::task::noop_waker_ref;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn empty_write_returns_zero_without_emitting_a_frame() {
    for masked in [false, true] {
        let (io, mut peer) = tokio::io::duplex(1024);
        let mut stream =
            WebsocketStream::new(Box::new(io), masked, WebsocketPingType::Disabled, &[]);
        let mut cx = Context::from_waker(noop_waker_ref());
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, &[]),
            Poll::Ready(Ok(0))
        ));
        stream.flush().await.unwrap();
        let mut bytes = [0; 1];
        let mut buf = ReadBuf::new(&mut bytes);
        assert!(
            Pin::new(&mut peer)
                .poll_read(&mut cx, &mut buf)
                .is_pending()
        );
        assert!(buf.filled().is_empty());
    }
}

mod heartbeat;
#[tokio::test]
async fn nonempty_ping_preserves_following_payload_and_pong() {
    heartbeat::payload().await;
}
#[tokio::test]
async fn idle_tls_transport_flushes_websocket_ping_and_pong() {
    heartbeat::tls().await;
}
fn frame(first: u8, masked: bool, payload: &[u8]) -> Vec<u8> {
    let mut output = vec![0; payload.len() + 14];
    let len = pack_frame(first & 0x0f, masked, payload, &mut output);
    output.truncate(len);
    output[0] = first;
    output
}

fn assert_close_reply(wire: &[u8], masked: bool, expected: &[u8]) {
    assert_eq!(wire[0], 0x88);
    assert_eq!(wire[1], (u8::from(masked) << 7) | expected.len() as u8);
    if masked {
        let mask: [u8; 4] = wire[2..6].try_into().unwrap();
        let mut payload = wire[6..].to_vec();
        apply_mask(&mut payload, &mask, 0);
        assert_eq!(payload, expected);
    } else {
        assert_eq!(&wire[2..], expected);
    }
}

#[tokio::test]
async fn websocket_close_responds_once_and_preserves_prior_data() {
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        for (is_client, close_payload, reply_payload) in [
            (
                false,
                b"\x03\xe8finished".as_slice(),
                b"\x03\xe8".as_slice(),
            ),
            (true, b"".as_slice(), b"".as_slice()),
        ] {
            check_close(is_client, close_payload, reply_payload).await;
        }
    })
    .await
    .unwrap();
}
async fn check_close(is_client: bool, close_payload: &[u8], reply_payload: &[u8]) {
    let (io, mut peer) = tokio::io::duplex(128);
    let mut stream =
        WebsocketStream::new(Box::new(io), is_client, WebsocketPingType::Disabled, &[]);
    let mut inbound = frame(0x82, !is_client, b"before");
    inbound.extend(frame(0x88, !is_client, close_payload));
    inbound.extend(frame(0x88, !is_client, close_payload));
    inbound.extend(frame(0x82, !is_client, b"after"));
    peer.write_all(&inbound).await.unwrap();

    let mut received = Vec::new();
    stream.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, b"before");
    assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
    let mut reply = Vec::new();
    peer.read_to_end(&mut reply).await.unwrap();
    assert_close_reply(&reply, is_client, reply_payload);
}
#[derive(Default)]
struct WriterWake(tokio::sync::Notify);

impl ArcWake for WriterWake {
    fn wake_by_ref(this: &Arc<Self>) {
        this.0.notify_one();
    }
}

#[tokio::test]
async fn websocket_close_waits_for_backpressure_with_split_reader_and_writer() {
    let (io, mut peer) = tokio::io::duplex(1);
    let close = frame(0x88, false, b"\x03\xe8");
    let mut stream = WebsocketStream::new(Box::new(io), true, WebsocketPingType::Disabled, &close);
    stream.write_all(b"pending").await.unwrap();
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut received = Vec::new();
    let mut reply = Vec::new();
    let finish = finish_close(
        &mut reader,
        &mut writer,
        &mut peer,
        &mut received,
        &mut reply,
    );
    tokio::time::timeout(std::time::Duration::from_secs(2), finish)
        .await
        .unwrap();
    assert!(received.is_empty());
    assert_pending_reply(&reply);
}
fn assert_pending_reply(reply: &[u8]) {
    assert_eq!(&reply[..2], &[0x82, 0x87]);
    let mask: [u8; 4] = reply[2..6].try_into().unwrap();
    let mut payload = reply[6..13].to_vec();
    apply_mask(&mut payload, &mask, 0);
    assert_eq!(payload, b"pending");
    assert_close_reply(&reply[13..], true, b"\x03\xe8");
}
async fn finish_close(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    peer: &mut tokio::io::DuplexStream,
    received: &mut Vec<u8>,
    reply: &mut Vec<u8>,
) {
    let writer_wake = Arc::<WriterWake>::default();
    let waker = waker_ref(&writer_wake);
    assert!(
        Pin::new(&mut *writer)
            .poll_flush(&mut Context::from_waker(&waker))
            .is_pending()
    );
    let mut read = std::pin::pin!(reader.read_to_end(received));
    assert!(futures::poll!(&mut read).is_pending());
    tokio::try_join!(read, peer.read_to_end(reply)).unwrap();
    // First poll the pending writer again only after it has been woken.
    writer_wake.0.notified().await;
    writer.flush().await.unwrap();
}
#[tokio::test(start_paused = true)]
async fn websocket_close_reaches_eof_when_reply_times_out() {
    let (io, _peer) = tokio::io::duplex(1);
    let close = frame(0x88, false, b"\x03\xe8");
    let mut stream = WebsocketStream::new(Box::new(io), true, WebsocketPingType::Disabled, &close);
    let started = tokio::time::Instant::now();
    assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
    assert_eq!(started.elapsed(), crate::util::SHUTDOWN_TIMEOUT);
    assert_eq!(
        stream.flush().await.unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
}

#[tokio::test]
async fn websocket_close_after_local_half_close_reaches_eof() {
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        let (io, mut peer) = tokio::io::duplex(128);
        let mut stream =
            WebsocketStream::new(Box::new(io), false, WebsocketPingType::Disabled, &[]);
        stream.shutdown().await.unwrap();
        let mut wire = Vec::new();
        peer.read_to_end(&mut wire).await.unwrap();
        assert!(wire.is_empty());
        peer.write_all(&frame(0x82, true, b"still receiving"))
            .await
            .unwrap();
        peer.write_all(&frame(0x88, true, b"\x03\xe8"))
            .await
            .unwrap();
        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"still receiving");
    })
    .await
    .unwrap();
}

fn invalid_close_frames() -> [Vec<u8>; 7] {
    [
        frame(0x88, false, b"\x03\xe8"),    // unmasked client frame
        frame(0x08, true, b"\x03\xe8"),     // fragmented
        frame(0xc8, true, b"\x03\xe8"),     // RSV bit
        frame(0x88, true, &[0; 126]),       // too long
        frame(0x88, true, b"\x03"),         // incomplete status field
        frame(0x88, true, b"\x03\xed"),     // reserved code 1005
        frame(0x88, true, b"\x03\xe8\xff"), // invalid UTF-8
    ]
}
#[tokio::test]
async fn websocket_close_rejects_malformed_frames() {
    for wire in invalid_close_frames() {
        assert_eq!(
            read_all(wire, 1).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
    let (io, _peer) = tokio::io::duplex(1);
    let frame = frame(0x88, true, b"\x03\xe8");
    let mut client = WebsocketStream::new(Box::new(io), true, WebsocketPingType::Disabled, &frame);
    assert_eq!(
        client.read(&mut [0]).await.unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

/// Delivers `frames` through a pipe that holds at most `chunk` bytes, so every read
/// sees at most `chunk` bytes.
async fn read_all(frames: Vec<u8>, chunk: usize) -> std::io::Result<Vec<u8>> {
    let (io, mut peer) = tokio::io::duplex(chunk);
    // Rejected frames leave the writer blocked until `stream` drops, so it isn't awaited.
    tokio::spawn(async move {
        if peer.write_all(&frames).await.is_ok() {
            let _ = peer.shutdown().await;
        }
    });
    let mut stream = WebsocketStream::new(Box::new(io), false, WebsocketPingType::PingFrame, &[]);
    let mut received = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        stream.read_to_end(&mut received),
    )
    .await
    .expect("WebSocket reads must finish at EOF or on a protocol error")
    .map(|_| received)
}

#[tokio::test]
async fn every_length_encoding_survives_split_delivery() {
    for len in [1, 125, 126, 127, 65535, 65536, 70_000] {
        let payload: Vec<u8> = (0..len).map(|i| (i * 7 % 251) as u8).collect();
        for masked in [false, true] {
            check_split(&payload, masked).await;
        }
    }
}
fn assert_header_length(len: usize, total: usize, masked: bool) {
    let length_header_len = match len {
        0..=125 => 2,
        126..=65535 => 4,
        _ => 10,
    };
    let mask_len = if masked { 4 } else { 0 };
    assert_eq!(total - len, length_header_len + mask_len);
}
async fn check_split(payload: &[u8], masked: bool) {
    let len = payload.len();
    let frames = frame(0x82, masked, payload);
    assert_header_length(len, frames.len(), masked);
    for chunk in [1, 3, 4096] {
        // Byte-at-a-time delivery of large frames adds runtime without new states.
        if chunk == 1 && len > 4096 {
            continue;
        }
        assert_eq!(
            read_all(frames.clone(), chunk).await.unwrap(),
            payload,
            "len={len} masked={masked} chunk={chunk}"
        );
    }
}
/// Later headers arrive in reads that add no payload while `read_to_end`'s buffer already
/// holds data, which must not look like EOF.
#[tokio::test]
async fn fragmented_binary_frames_concatenate() {
    let mut frames = frame(0x02, true, b"first ");
    frames.extend(frame(0x00, true, b"second "));
    frames.extend(frame(0x80, true, b"third"));
    assert_eq!(read_all(frames, 2).await.unwrap(), b"first second third");
}

#[tokio::test]
async fn written_frames_are_readable_in_the_opposite_role() {
    let payload: Vec<u8> = (0..100_000).map(|i| (i % 253) as u8).collect();
    for writer_is_client in [true, false] {
        check_role(writer_is_client, &payload).await;
    }
}
fn pair(writer_is_client: bool) -> (WebsocketStream, WebsocketStream) {
    let (writer_io, reader_io) = tokio::io::duplex(8192);
    let writer = WebsocketStream::new(
        Box::new(writer_io),
        writer_is_client,
        WebsocketPingType::PingFrame,
        &[],
    );
    let reader = WebsocketStream::new(
        Box::new(reader_io),
        !writer_is_client,
        WebsocketPingType::PingFrame,
        &[],
    );
    (writer, reader)
}
async fn check_role(writer_is_client: bool, payload: &[u8]) {
    let (mut writer, mut reader) = pair(writer_is_client);
    let expected = payload.to_vec();
    let write = tokio::spawn(async move {
        writer.write_all(&expected).await.unwrap();
        writer.flush().await.unwrap();
        writer.shutdown().await.unwrap();
    });
    let mut received = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        reader.read_to_end(&mut received),
    )
    .await
    .unwrap()
    .unwrap();
    write.await.unwrap();
    assert_eq!(received, payload, "writer_is_client={writer_is_client}");
}
#[tokio::test]
async fn control_frames_at_the_size_limit_are_accepted() {
    heartbeat::limit().await;
}
#[tokio::test]
async fn full_read_buffers_keep_pending_payload() {
    let (io, mut peer) = tokio::io::duplex(64);
    peer.write_all(&frame(0x82, false, b"abc")).await.unwrap();
    let mut stream = WebsocketStream::new(Box::new(io), false, WebsocketPingType::PingFrame, &[]);
    let mut storage = [0; 1];
    let mut buf = ReadBuf::new(&mut storage);
    for _ in 0..2 {
        futures::future::poll_fn(|cx| Pin::new(&mut stream).poll_read(cx, &mut buf))
            .await
            .unwrap();
        assert_eq!(buf.filled(), b"a");
    }
    let mut rest = [0; 2];
    stream.read_exact(&mut rest).await.unwrap();
    assert_eq!(&rest, b"bc");
}

#[tokio::test]
async fn unknown_and_text_frames_are_skipped() {
    let mut frames = frame(0x81, true, b"text is not tunnel data");
    frames.extend(frame(0x83, false, &[1; 300]));
    frames.extend(frame(0x8a, true, b"unsolicited heartbeat"));
    frames.extend(frame(0x82, true, b"binary"));
    assert_eq!(read_all(frames, 5).await.unwrap(), b"binary");
}

#[tokio::test]
async fn invalid_frames_are_rejected() {
    let mut oversized_length = frame(0x82, false, &[]);
    oversized_length[1] = 127;
    oversized_length.extend_from_slice(&[0x80, 0, 0, 0, 0, 0, 0, 0]);
    for (name, frames) in [
        ("oversized ping", frame(0x89, false, &[0; 126])),
        ("oversized pong", frame(0x8a, true, &[0; 126])),
        ("oversized close", frame(0x88, false, &[0; 126])),
        (
            "oversized reserved control frame",
            frame(0x8b, false, &[0; 126]),
        ),
        ("fragmented ping", frame(0x09, false, b"ping")),
        ("fragmented text", frame(0x01, false, b"text")),
        ("fragmented close", frame(0x08, false, &[])),
        ("64-bit length with the high bit set", oversized_length),
    ] {
        assert!(read_all(frames, 1).await.is_err(), "{name} was accepted");
    }
}

#[tokio::test]
async fn shutdown_sends_buffered_frames_and_keeps_reading() {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let (io, mut peer) = tokio::io::duplex(64);
        let mut stream =
            WebsocketStream::new(Box::new(io), false, WebsocketPingType::PingFrame, &[]);
        // The pipe holds 64 bytes, so most of this frame is still buffered at shutdown.
        let payload = [0x42; 1000];
        stream.write_all(&payload).await.unwrap();
        check_half_close(&mut stream, &mut peer, &payload).await;
    })
    .await
    .unwrap();
}
async fn check_half_close(
    stream: &mut WebsocketStream,
    peer: &mut tokio::io::DuplexStream,
    payload: &[u8],
) {
    let (shutdown, sent) = tokio::join!(stream.shutdown(), async {
        let mut sent = Vec::new();
        peer.read_to_end(&mut sent).await.unwrap();
        sent
    });
    shutdown.unwrap();
    assert_eq!(sent, frame(0x82, false, payload));

    // The shutdown is a half-close, so replies are still read.
    peer.write_all(&frame(0x82, true, b"reply")).await.unwrap();
    peer.shutdown().await.unwrap();
    let mut received = Vec::new();
    stream.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, b"reply");
}
