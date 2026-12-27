use super::*;
pub(super) async fn creation() {
    let (client, _server) = duplex(8192);
    let padding = PaddingFactory::default_factory();
    let session = framing_session(client, padding);

    assert!(!session.is_closed());
    assert!(!session.is_client);
}

pub(super) async fn encoding() {
    let frame = Frame::data(123, Bytes::from("test data"));
    let encoded = frame.encode();

    assert_eq!(encoded[0], Command::Psh as u8);
    assert_eq!(
        u32::from_be_bytes([encoded[1], encoded[2], encoded[3], encoded[4]]),
        123
    );
    assert_eq!(u16::from_be_bytes([encoded[5], encoded[6]]), 9);
    assert_eq!(&encoded[7..], b"test data");
}

pub(super) async fn close() {
    let (client, _server) = duplex(8192);
    let padding = PaddingFactory::default_factory();
    let session = framing_session(client, padding);

    assert!(!session.is_closed());
    session.close().await;
    assert!(session.is_closed());
}

pub(super) async fn settings() {
    let mut settings = StringMap::new();
    settings.insert("v", "2");
    settings.insert("client", "test");
    settings.insert("padding-md5", "abc123");

    let bytes = settings.to_bytes();
    let parsed = StringMap::from_bytes(&bytes);

    assert_eq!(parsed.get("v"), Some(&"2".to_string()));
    assert_eq!(parsed.get("client"), Some(&"test".to_string()));
    assert_eq!(parsed.get("padding-md5"), Some(&"abc123".to_string()));
}

pub(super) async fn control() {
    // Test all control frame types
    for (cmd, expected_byte) in [
        (Command::Waste, 0),
        (Command::Syn, 1),
        (Command::Psh, 2),
        (Command::Fin, 3),
        (Command::Settings, 4),
        (Command::Alert, 5),
        (Command::UpdatePaddingScheme, 6),
        (Command::SynAck, 7),
        (Command::HeartRequest, 8),
        (Command::HeartResponse, 9),
        (Command::ServerSettings, 10),
    ] {
        let frame = Frame::control(cmd, 42);
        let encoded = frame.encode();
        assert_eq!(encoded[0], expected_byte);
    }
}

pub(super) async fn heartbeat() {
    let request = Frame::control(Command::HeartRequest, 0);
    let encoded = request.encode();

    let mut buf = BytesMut::from(&encoded[..]);
    let decoded = FrameCodec::decode(&mut buf).unwrap().unwrap();

    assert_eq!(decoded.cmd, Command::HeartRequest);
    assert_eq!(decoded.stream_id, 0);
    assert!(decoded.data.is_empty());
}

pub(super) async fn interleaving() {
    // Simulate multiple streams sending data - verify framing isolation
    let stream1_data = Frame::data(1, Bytes::from("stream1-data"));
    let stream2_data = Frame::data(2, Bytes::from("stream2-data"));
    let stream3_data = Frame::data(3, Bytes::from("stream3-data"));

    let mut combined = BytesMut::new();
    combined.extend_from_slice(&stream1_data.encode());
    combined.extend_from_slice(&stream2_data.encode());
    combined.extend_from_slice(&stream3_data.encode());

    // Decode all frames
    let f1 = FrameCodec::decode(&mut combined).unwrap().unwrap();
    let f2 = FrameCodec::decode(&mut combined).unwrap().unwrap();
    let f3 = FrameCodec::decode(&mut combined).unwrap().unwrap();

    assert_eq!(f1.stream_id, 1);
    assert_eq!(f1.data.as_ref(), b"stream1-data");
    assert_eq!(f2.stream_id, 2);
    assert_eq!(f2.data.as_ref(), b"stream2-data");
    assert_eq!(f3.stream_id, 3);
    assert_eq!(f3.data.as_ref(), b"stream3-data");
}

pub(super) async fn fin() {
    // Test SYN -> PSH -> FIN sequence
    let syn = Frame::control(Command::Syn, 1);
    let data = Frame::data(1, Bytes::from("payload"));
    let fin = Frame::control(Command::Fin, 1);

    let mut combined = BytesMut::new();
    combined.extend_from_slice(&syn.encode());
    combined.extend_from_slice(&data.encode());
    combined.extend_from_slice(&fin.encode());

    let f1 = FrameCodec::decode(&mut combined).unwrap().unwrap();
    let f2 = FrameCodec::decode(&mut combined).unwrap().unwrap();
    let f3 = FrameCodec::decode(&mut combined).unwrap().unwrap();

    assert_eq!(f1.cmd, Command::Syn);
    assert_eq!(f2.cmd, Command::Psh);
    assert_eq!(f3.cmd, Command::Fin);
    assert!(f1.data.is_empty());
    assert_eq!(f2.data.as_ref(), b"payload");
    assert!(f3.data.is_empty());
}

pub(super) async fn alert() {
    let alert = Frame::with_data(Command::Alert, 0, Bytes::from("connection refused"));
    let encoded = alert.encode();

    let mut buf = BytesMut::from(&encoded[..]);
    let decoded = FrameCodec::decode(&mut buf).unwrap().unwrap();

    assert_eq!(decoded.cmd, Command::Alert);
    assert_eq!(decoded.data.as_ref(), b"connection refused");
}

pub(super) async fn large() {
    // Test frame with max-ish size (16KB)
    let large_data = vec![0xABu8; 16384];
    let frame = Frame::data(99, Bytes::from(large_data.clone()));
    let encoded = frame.encode();

    let mut buf = BytesMut::from(&encoded[..]);
    let decoded = FrameCodec::decode(&mut buf).unwrap().unwrap();

    assert_eq!(decoded.stream_id, 99);
    assert_eq!(decoded.data.len(), 16384);
    assert_eq!(decoded.data.as_ref(), large_data.as_slice());
}

pub(super) async fn partial() {
    // Test that partial frames don't decode until complete
    let frame = Frame::data(1, Bytes::from("complete"));
    let encoded = frame.encode();

    // Only provide partial data
    let mut partial = BytesMut::from(&encoded[..5]); // Only header partial
    let result = FrameCodec::decode(&mut partial).unwrap();
    assert!(result.is_none());

    // Add remaining data
    partial.extend_from_slice(&encoded[5..]);
    let decoded = FrameCodec::decode(&mut partial).unwrap().unwrap();
    assert_eq!(decoded.data.as_ref(), b"complete");
}

pub(super) async fn padding() {
    // Test padding frame
    let padding_data = vec![0u8; 100];
    let waste = Frame::with_data(Command::Waste, 0, Bytes::from(padding_data.clone()));
    let encoded = waste.encode();

    let mut buf = BytesMut::from(&encoded[..]);
    let decoded = FrameCodec::decode(&mut buf).unwrap().unwrap();

    assert_eq!(decoded.cmd, Command::Waste);
    assert_eq!(decoded.stream_id, 0);
    assert_eq!(decoded.data.len(), 100);
}
