use super::*;
use crate::shadowsocks::{DefaultKey, ShadowsocksKey, ShadowsocksStream, ShadowsocksStreamType};

pub(super) async fn records() {
    let encrypted = encryptor();
    let payload: Vec<u8> = (0..1024 * 1024).map(|i| (i ^ (i >> 8)) as u8).collect();
    let sink = MemoryStream::default();
    let capture = sink.output.clone();
    let mut writer: Box<dyn AsyncStream> = Box::new(encrypted(sink));
    write(&mut writer, &capture, &payload).await;
    let wire = captured_records(&capture);
    let mut reader = encrypted(MemoryStream {
        input: std::io::Cursor::new(wire),
        ..Default::default()
    });
    let mut decoded = Vec::new();
    reader.read_to_end(&mut decoded).await.unwrap();
    assert_eq!(&decoded[..4], b"warm");
    assert_eq!(&decoded[4..], payload);
}
fn encryptor() -> impl Fn(MemoryStream) -> ShadowsocksStream {
    let key: Arc<Box<dyn ShadowsocksKey>> = Arc::new(Box::new(DefaultKey::new("test", 32)));
    move |stream| {
        ShadowsocksStream::new(
            Box::new(stream),
            ShadowsocksStreamType::Aead,
            &aws_lc_rs::aead::AES_256_GCM,
            32,
            key.clone(),
            None,
        )
    }
}
async fn write(writer: &mut Box<dyn AsyncStream>, capture: &Mutex<Capture>, payload: &[u8]) {
    writer.write_all(b"warm").await.unwrap();
    writer.flush().await.unwrap();
    capture.lock().unwrap().writes.clear();
    let mut writer = crate::prepend_stream::PrependStream::new(writer, None);
    assert_eq!(copy_buffer_size(16384, &writer), 16383);
    assert_eq!(copy_buffer_size(1024, &writer), 1024);
    assert_eq!(copy_buffer_size(16384, &MemoryStream::default()), 16384);

    let mut source = MemoryStream {
        input: std::io::Cursor::new(payload.to_vec()),
        ..Default::default()
    };
    copy_bidirectional(&mut source, &mut writer, false, false)
        .await
        .unwrap();
}

fn captured_records(capture: &Mutex<Capture>) -> Vec<u8> {
    let captured = capture.lock().unwrap();
    assert_eq!(captured.writes.len(), 65);
    assert!(!captured.writes.contains(&35));
    captured.data.clone()
}
