use super::*;
type ScriptedTls = CryptoTlsStream<ScriptedIo>;
const UUID: [u8; 16] = [7; 16];
pub(super) fn fragments(backend: Backend) {
    let (mut sender, session) = connection_pair(backend);
    let uuid = [7; 16];
    let plaintext = initial(COMMAND_DIRECT);
    let ciphertext = encrypt(&mut sender, &plaintext);
    let (io, mut peer) = tokio::io::duplex(4096);
    let mut cx = Context::from_waker(noop_waker_ref());
    assert!(matches!(
        Pin::new(&mut peer).poll_write(&mut cx, &ciphertext[..3]),
        Poll::Ready(Ok(3))
    ));
    let tls = CryptoTlsStream::new(io, session, Some(TlsDeframer::new()));
    let mut vision = VisionStream::new_server(tls, uuid, b"").unwrap();
    pending(&mut vision, &mut cx);
    let tail = [&ciphertext[3..], b"-raw"].concat();
    assert!(matches!(
        Pin::new(&mut peer).poll_write(&mut cx, &tail),
        Poll::Ready(Ok(n)) if n == tail.len()
    ));
    assert_buffered_reads(&mut vision, b"one-raw");
}
fn pending(vision: &mut (impl AsyncRead + Unpin), cx: &mut Context<'_>) {
    let mut bytes = [0; 16];
    let mut buf = ReadBuf::new(&mut bytes);
    assert!(Pin::new(vision).poll_read(cx, &mut buf).is_pending());
    assert!(buf.filled().is_empty());
}
pub(super) fn close_notify(backend: Backend) {
    let (mut client, server) = connection_pair(backend);
    let uuid = [7; 16];
    let plaintext = initial(COMMAND_CONTINUE);
    let mut ciphertext = encrypt(&mut client, &plaintext);
    client.send_close_notify();
    client.write_tls(&mut ciphertext).unwrap();
    let io = ScriptedIo {
        reads: VecDeque::from([ciphertext.into()]),
    };
    let mut stream = VisionStream::new_server(
        CryptoTlsStream::new(io, server, Some(TlsDeframer::new())),
        uuid,
        b"",
    )
    .unwrap();
    closed(&mut stream);
}
fn closed(stream: &mut (impl AsyncRead + Unpin)) {
    let mut cx = Context::from_waker(noop_waker_ref());
    let mut bytes = [0; 8];
    let mut buf = ReadBuf::new(&mut bytes);
    assert!(matches!(
        Pin::new(&mut *stream).poll_read(&mut cx, &mut buf),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(buf.filled(), b"one");
    buf.clear();
    let result = Pin::new(&mut *stream).poll_read(&mut cx, &mut buf);
    assert!(matches!(result, Poll::Ready(Ok(()))), "{result:?}");
    assert!(buf.filled().is_empty());
}
fn version(tls: &mut (impl AsyncRead + Unpin)) {
    let mut cx = Context::from_waker(noop_waker_ref());
    let mut header = [255];
    let mut buf = ReadBuf::new(&mut header);
    assert!(matches!(
        Pin::new(tls).poll_read(&mut cx, &mut buf),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(header, [0]);
}
pub(super) fn partial(backend: Backend, split: usize) {
    let mut tls = partial_record(backend, split);
    version(&mut tls);
    let uuid = UUID;
    let mut vision = VisionStream::new_server(tls, uuid, b"").unwrap();
    let mut expected = b"one".to_vec();
    expected.resize(10_003, b'Z');
    assert_buffered_reads(&mut vision, &expected);
}
fn partial_record(backend: Backend, split: usize) -> ScriptedTls {
    let (mut client, server) = connection_pair(backend);
    let uuid = [7; 16];
    let mut first = vec![0];
    first.extend_from_slice(&uuid);
    first.extend_from_slice(&[COMMAND_CONTINUE, 0, 3, 0, 0]);
    first.extend_from_slice(b"one");
    let mut ciphertext = encrypt(&mut client, &first);
    let mut second = vec![COMMAND_CONTINUE];
    second.extend_from_slice(&10_000u16.to_be_bytes());
    second.extend_from_slice(&[0, 0]);
    second.resize(10_005, b'Z');
    let next_record = encrypt(&mut client, &second);
    let split = split.min(next_record.len() - 1);
    ciphertext.extend_from_slice(&next_record[..split]);
    let io = ScriptedIo {
        reads: VecDeque::from([ciphertext.into(), next_record[split..].to_vec().into()]),
    };
    CryptoTlsStream::new(io, server, Some(TlsDeframer::new()))
}
pub(super) fn oversized(backend: Backend, is_server: bool) {
    let (client, server) = connection_pair(backend);
    let (session, mut peer) = if is_server {
        (server, client)
    } else {
        (client, server)
    };
    let uuid = [7; 16];
    let tls = oversized_record(session, &mut peer, is_server);
    let mut vision = if is_server {
        VisionStream::new_server(tls, uuid, b"").unwrap()
    } else {
        VisionStream::new_client(tls, uuid).unwrap()
    };
    let mut expected = b"one".to_vec();
    expected.extend_from_slice(&[b'Z'; 10_000]);
    expected.extend_from_slice(b"\x17\x03\x03\x00\x03raw");
    assert_buffered_reads(&mut vision, &expected);
}
fn oversized_record(
    session: TlsConnection,
    peer: &mut TlsConnection,
    is_server: bool,
) -> ScriptedTls {
    let uuid = UUID;
    let mut plaintext = if is_server { Vec::new() } else { vec![0, 0] };
    plaintext.extend_from_slice(&uuid);
    plaintext.extend_from_slice(&[COMMAND_DIRECT, 0, 3, 0, 0]);
    plaintext.extend_from_slice(b"one");
    plaintext.extend_from_slice(&[b'Z'; 10_000]);
    let mut ciphertext = encrypt(peer, &plaintext);
    ciphertext.extend_from_slice(b"\x17\x03\x03\x00\x03raw");
    let io = ScriptedIo {
        reads: VecDeque::from([ciphertext.into()]),
    };
    CryptoTlsStream::new(io, session, Some(TlsDeframer::new()))
}
pub(super) fn coalesced(backend: Backend, raw_tail: &[u8]) {
    let (mut client, server) = connection_pair(backend);
    let uuid = [7; 16];
    let mut first = vec![0];
    first.extend_from_slice(&uuid);
    first.extend_from_slice(&[COMMAND_DIRECT, 0, 3, 0, 0]);
    first.extend_from_slice(b"one-two");
    let mut ciphertext = encrypt(&mut client, &first);
    ciphertext.extend_from_slice(raw_tail);
    let io = ScriptedIo {
        reads: VecDeque::from([ciphertext.into()]),
    };
    let mut tls = CryptoTlsStream::new(io, server, Some(TlsDeframer::new()));
    version(&mut tls);
    let mut vision = VisionStream::new_server(tls, uuid, b"").unwrap();
    let mut expected = b"one-two".to_vec();
    expected.extend_from_slice(raw_tail);
    assert_buffered_reads(&mut vision, &expected);
    assert_eq!(vision.read_mode, VisionMode::Direct);
}
pub(super) fn client_response(backend: Backend, header_split: usize) {
    let (client, mut server) = connection_pair(backend);
    let io = response_record(&mut server, header_split);
    let uuid = UUID;
    let mut vision = VisionStream::new_client(
        CryptoTlsStream::new(io, client, Some(TlsDeframer::new())),
        uuid,
    )
    .unwrap();
    assert_buffered_reads(&mut vision, b"one-two\x17\x03\x03\x00\x03raw");
    assert_eq!(vision.read_mode, VisionMode::Direct);
}
fn response_record(server: &mut TlsConnection, header_split: usize) -> ScriptedIo {
    let uuid = [7; 16];
    let mut ciphertext = Vec::new();
    let mut response = vec![0, 3, 1, 2, 3];
    if header_split != 0 {
        ciphertext.extend(encrypt(server, &response[..header_split]));
        response.drain(..header_split);
    }
    response.extend_from_slice(&uuid);
    response.extend_from_slice(&[COMMAND_DIRECT, 0, 3, 0, 0]);
    response.extend_from_slice(b"one-two");
    ciphertext.extend(encrypt(server, &response));
    ciphertext.extend_from_slice(b"\x17\x03\x03\x00\x03raw");
    ScriptedIo {
        reads: VecDeque::from([ciphertext.into()]),
    }
}
pub(super) async fn handshake(backend: Backend) {
    let (mut client, mut server) = new_connections(backend);
    transfer_tls(&mut client, &mut server);
    transfer_tls(&mut server, &mut client);
    assert!(!client.is_handshaking());
    assert!(server.is_handshaking());
    let (io, flight) = client_flight(&mut client);
    let uuid = UUID;
    let mut tls = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        CryptoTlsStream::handshake(io, server, TlsReadMode::PreserveRecords, &flight[..3]),
    )
    .await
    .unwrap()
    .unwrap();
    version(&mut tls);
    let mut vision = VisionStream::new_server(tls, uuid, b"").unwrap();
    assert_buffered_reads(&mut vision, b"one-two");
}
fn client_flight(client: &mut TlsConnection) -> (Box<dyn AsyncStream>, Vec<u8>) {
    let mut flight = Vec::new();
    client.write_tls(&mut flight).unwrap();
    let uuid = [7; 16];
    let mut first = vec![0];
    first.extend_from_slice(&uuid);
    first.extend_from_slice(&[COMMAND_CONTINUE, 0, 3, 0, 0]);
    first.extend_from_slice(b"one");
    flight.extend(encrypt(client, &first));
    let next_record = encrypt(client, b"\x00\x00\x04\x00\x00-two");
    flight.extend_from_slice(&next_record[..10]);
    let io: Box<dyn AsyncStream> = Box::new(ScriptedIo {
        reads: VecDeque::from([
            flight[3..].to_vec().into(),
            next_record[10..].to_vec().into(),
        ]),
    });
    (io, flight)
}
pub(super) fn server_flight(server: &mut TlsConnection) -> Box<dyn AsyncStream> {
    let mut flight = Vec::new();
    server.write_tls(&mut flight).unwrap();
    let uuid = [7; 16];
    let mut response = vec![0, 0];
    response.extend_from_slice(&uuid);
    response.extend_from_slice(&[COMMAND_DIRECT, 0, 3, 0, 0]);
    response.extend_from_slice(b"one");
    let application_record = encrypt(server, &response);
    assert!(!application_record.is_empty());
    flight.extend(application_record);
    flight.extend_from_slice(b"-two");
    Box::new(ScriptedIo {
        reads: VecDeque::from([flight.into()]),
    })
}
pub(super) fn queued(backend: Backend) {
    let (mut client, mut server) = connection_pair(backend);
    let initial = initial(COMMAND_END);
    let uuid = UUID;
    server.feed(&encrypt(&mut client, b"-two")).unwrap();
    let mut deframer = TlsDeframer::new();
    deframer.feed(&encrypt(&mut client, b"-three"));
    let last = encrypt(&mut client, b"-four");
    deframer.feed(&last[..10]);
    let io = ScriptedIo {
        reads: VecDeque::from([last[10..].to_vec().into()]),
    };
    let mut vision = VisionStream::new_server(
        CryptoTlsStream::new(io, server, Some(deframer)),
        uuid,
        &initial,
    )
    .unwrap();
    assert_buffered_reads(&mut vision, b"one-two-three-four");
}
fn initial(command: u8) -> Vec<u8> {
    let mut data = UUID.to_vec();
    data.extend_from_slice(&[command, 0, 3, 0, 0]);
    data.extend_from_slice(b"one");
    data
}
pub(super) fn framed(session: TlsConnection, ciphertext: Vec<u8>, expected: &[u8]) {
    let mut deframer = TlsDeframer::new();
    deframer.feed(&ciphertext[..8]);
    let io = ScriptedIo {
        reads: VecDeque::from([ciphertext[8..].to_vec().into()]),
    };
    let mut stream = CryptoTlsStream::new(io, session, Some(deframer));
    assert_buffered_reads(&mut stream, expected);
}
fn prepared(session_plaintext: &[u8]) -> TlsConnection {
    let (mut peer, mut session) = crate::reality::established_pair();
    if !session_plaintext.is_empty() {
        peer.writer().write_all(session_plaintext).unwrap();
        let mut ciphertext = Vec::new();
        peer.write_tls(&mut ciphertext).unwrap();
        session.feed(&ciphertext).unwrap();
    }
    session
}
pub(super) fn assert_initial_mode_transition(command: UnpadCommand, session_plaintext: &[u8]) {
    let session = prepared(session_plaintext);
    let uuid = [7; 16];
    let mut initial = uuid.to_vec();
    initial.extend_from_slice(&[command as u8, 0, 3, 0, 2]);
    initial.extend_from_slice(b"one\0\0-two");
    let (io, _peer) = tokio::io::duplex(64);
    let mut stream = VisionStream::new_server(
        CryptoTlsStream::new(io, session, Some(TlsDeframer::new())),
        uuid,
        &initial,
    )
    .unwrap();
    mode(&stream, command);
    let mut expected = b"one-two".to_vec();
    expected.extend_from_slice(session_plaintext);
    assert_buffered_reads(&mut stream, &expected);
    assert!(stream.pending_read.is_empty());
}
fn mode(stream: &VisionStream<CryptoTlsStream<tokio::io::DuplexStream>>, command: UnpadCommand) {
    let expected_mode = match command {
        UnpadCommand::End => VisionMode::Tls,
        UnpadCommand::Direct => VisionMode::Direct,
        UnpadCommand::Continue => panic!("expected a final padding command"),
    };
    assert_eq!(stream.read_mode, expected_mode);
}
