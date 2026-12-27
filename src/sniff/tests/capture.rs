use super::*;
pub(super) async fn zero() {
    let bytes = hello(&rustls::version::TLS13, true);
    let prefix = bytes[..bytes.len() / 2].to_vec();
    let result = StreamProbe::from_prefix(prefix.clone())
        .finish(&mut NoRead, Duration::ZERO)
        .await
        .unwrap();
    assert_eq!(result.hostname, None);
    assert_eq!(result.prefix, prefix);
    let result = StreamProbe::from_prefix(prefix.clone())
        .finish(&mut tokio::io::empty(), SNIFF_TIMEOUT)
        .await
        .unwrap();
    assert_eq!(result.prefix, prefix);

    oversized(bytes).await;
}
async fn oversized(bytes: Vec<u8>) {
    let mut oversized = bytes;
    oversized.resize(MAX_INSPECTED_BYTES + 100, 0);
    let result = StreamProbe::from_prefix(oversized.clone())
        .finish(&mut NoRead, SNIFF_TIMEOUT)
        .await
        .unwrap();
    assert_eq!(result.hostname.as_deref(), Some("sniff.example"));
    assert_eq!(result.prefix, oversized);
}

pub(super) async fn deadline() {
    let bytes = hello(&rustls::version::TLS13, true);
    let (mut writer, mut reader) = tokio::io::duplex(4096);
    let started = Instant::now();
    let sender = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        writer.write_all(&bytes[1..8]).await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
    };
    let probe = StreamProbe::from_prefix(bytes[..1].to_vec());
    let capture = async {
        let result = probe.finish(&mut reader, SNIFF_TIMEOUT).await.unwrap();
        assert_eq!(Instant::now() - started, SNIFF_TIMEOUT);
        assert_eq!(result.hostname, None);
        assert_eq!(result.prefix, bytes[..8]);
    };
    tokio::join!(sender, capture);
}

struct Failed;
impl AsyncRead for Failed {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
    }
}
pub(super) async fn fatal() {
    let result = StreamProbe::from_prefix(Vec::new())
        .finish(&mut Failed, SNIFF_TIMEOUT)
        .await;
    assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::ConnectionReset));
    for bytes in [hello(&rustls::version::TLS13, true), http_request()] {
        let mut reader = (&bytes[..8]).chain(Failed);
        let result = StreamProbe::from_prefix(Vec::new())
            .finish(&mut reader, SNIFF_TIMEOUT)
            .await;
        assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::ConnectionReset));
    }
}

pub(super) async fn caps() {
    let base = hello(&rustls::version::TLS13, true);
    for wire_len in [
        MAX_INSPECTED_BYTES - 1,
        MAX_INSPECTED_BYTES,
        MAX_INSPECTED_BYTES + 1,
    ] {
        check_wire(&base, wire_len).await;
    }
}
async fn check_wire(base: &[u8], wire_len: usize) {
    let padding_size = wire_len - base.len() - 15 - 4;
    let mut extension = vec![0xff, 0xa5];
    extension.extend_from_slice(&(padding_size as u16).to_be_bytes());
    extension.resize(padding_size + 4, 0);
    let bytes = extend_hello(base.to_vec(), &extension);
    assert_eq!(bytes.len(), wire_len);
    let probe = StreamProbe::from_prefix(bytes.clone());
    assert!(!probe.needs_more());
    let result = probe.finish(&mut NoRead, SNIFF_TIMEOUT).await.unwrap();
    assert_eq!(
        result.hostname.as_deref(),
        // rustls's incomplete-handshake buffer itself is limited to 0xffff.
        (wire_len < MAX_INSPECTED_BYTES).then_some("sniff.example")
    );
    assert_eq!(result.prefix, bytes);
}
pub(super) async fn coalesced() {
    let mut bytes = hello(&rustls::version::TLS13, true);
    bytes.extend_from_slice(&vec![42; 8192]);
    let mut reader = bytes.as_slice();
    let mut result = StreamProbe::from_prefix(Vec::new())
        .finish(&mut reader, SNIFF_TIMEOUT)
        .await
        .unwrap();
    assert_eq!(result.hostname.as_deref(), Some("sniff.example"));
    assert!(!reader.is_empty());
    result.prefix.extend_from_slice(reader);
    assert_eq!(result.prefix, bytes);
}

pub(super) async fn rejected() {
    let bytes = hello(&rustls::version::TLS12, true);
    let (legacy, duplicate) = variants(&bytes);
    let mut invalid = bytes.clone();
    let name = invalid
        .windows(b"sniff.example".len())
        .position(|s| s == b"sniff.example")
        .unwrap();
    invalid[name] = b'/';
    for bytes in [legacy, duplicate, invalid] {
        let probe = StreamProbe::from_prefix(bytes.clone());
        assert!(!probe.needs_more());
        let result = probe.finish(&mut NoRead, SNIFF_TIMEOUT).await.unwrap();
        assert_eq!(result.hostname, None);
        assert_eq!(result.prefix, bytes);
    }
}
fn variants(bytes: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut offset = extensions(bytes);
    let mut legacy = bytes.to_vec();
    let mut duplicate = None;
    while offset < bytes.len() {
        let kind = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
        let end = offset + 4 + u16::from_be_bytes([bytes[offset + 2], bytes[offset + 3]]) as usize;
        if kind == 13 {
            legacy[offset..offset + 2].copy_from_slice(&[0xff, 0xa5]);
        }
        if kind == 0 {
            duplicate = Some(extend_hello(bytes.to_vec(), &bytes[offset..end]));
        }
        offset = end;
    }
    (legacy, duplicate.unwrap())
}
fn extensions(bytes: &[u8]) -> usize {
    let mut offset = 5 + 4 + 2 + 32;
    offset += 1 + bytes[offset] as usize;
    offset += 2 + u16::from_be_bytes([bytes[offset], bytes[offset + 1]]) as usize;
    offset += 1 + bytes[offset] as usize;
    offset + 2
}
pub(super) async fn cap() {
    let mut handshake = vec![0u8; 65534];
    handshake[..4].copy_from_slice(&[1, 0, 0xff, 0xfa]);
    let mut bytes = Vec::new();
    for fragment in handshake.chunks(16384) {
        bytes.extend_from_slice(&[0x16, 3, 1]);
        bytes.extend_from_slice(&(fragment.len() as u16).to_be_bytes());
        bytes.extend_from_slice(fragment);
    }
    let mut reader = bytes.as_slice();
    let result = StreamProbe::from_prefix(Vec::new())
        .finish(&mut reader, SNIFF_TIMEOUT)
        .await
        .unwrap();
    assert_eq!(result.hostname, None);
    assert_eq!(result.prefix.len(), MAX_INSPECTED_BYTES);
    assert_eq!(result.prefix, bytes[..MAX_INSPECTED_BYTES]);
    assert_eq!(reader, &bytes[MAX_INSPECTED_BYTES..]);
}

pub(super) async fn mutated() {
    let bytes = hello(&rustls::version::TLS13, true);
    for index in 0..bytes.len() {
        let mut changed = bytes.clone();
        changed[index] ^= 0xff;
        let result = StreamProbe::from_prefix(changed.clone())
            .finish(&mut NoRead, Duration::ZERO)
            .await
            .unwrap();
        assert_eq!(result.prefix, changed);
    }
    let mut not_hello = bytes;
    not_hello[5] = 2;
    let probe = StreamProbe::from_prefix(not_hello.clone());
    assert!(!probe.needs_more());
    let result = probe.finish(&mut NoRead, SNIFF_TIMEOUT).await.unwrap();
    assert_eq!(result.hostname, None);
    assert_eq!(result.prefix, not_hello);
}

struct OneByte<'a>(&'a [u8]);
impl AsyncRead for OneByte<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.0.is_empty() && buf.remaining() > 0 {
            buf.put_slice(&self.0[..1]);
            self.0 = &self.0[1..];
        }
        Poll::Ready(Ok(()))
    }
}
pub(super) async fn one_byte() {
    let mut http = http_request();
    http.truncate(http.len() - 4);
    for head in [hello(&rustls::version::TLS13, true), http] {
        let mut bytes = head.clone();
        bytes.extend_from_slice(b"later application data");
        let mut reader = OneByte(&bytes);
        let result = StreamProbe::from_prefix(Vec::new())
            .finish(&mut reader, SNIFF_TIMEOUT)
            .await
            .unwrap();
        assert_eq!(result.hostname.as_deref(), Some("sniff.example"));
        assert_eq!(result.prefix, head);
        assert_eq!(reader.0, b"later application data");
    }
}

pub(super) async fn padded() {
    let mut extensions = vec![0xff, 0xa5, 0x80, 0];
    extensions.resize(32768 + 4, 0);
    // A framed GREASE ECH outer payload is inspected without decrypting it.
    extensions.extend_from_slice(&[0x2a, 0x2a, 0, 0, 0xfe, 0x0d, 0, 74]);
    extensions.extend_from_slice(&[0, 0, 1, 0, 1, 0, 0, 32]);
    extensions.extend_from_slice(&[1; 32]);
    extensions.extend_from_slice(&[0, 32]);
    extensions.extend_from_slice(&[2; 32]);
    let bytes = extend_hello(hello(&rustls::version::TLS13, true), &extensions);
    assert!(bytes.len() > 32768);
    let result = StreamProbe::from_prefix(Vec::new())
        .finish(&mut bytes.as_slice(), SNIFF_TIMEOUT)
        .await
        .unwrap();
    assert_eq!(result.hostname.as_deref(), Some("sniff.example"));
    assert_eq!(result.prefix, bytes);
}
