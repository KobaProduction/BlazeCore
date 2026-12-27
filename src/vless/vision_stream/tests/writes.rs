use super::*;
type Stream = VisionStream<CryptoTlsStream<GatedIo>>;
type Gate = Arc<std::sync::Mutex<WriteGate>>;
pub(super) fn check_pending(backend: Backend) {
    let (mut peer, session) = connection_pair(backend);
    let (gate, mut vision) = pending_write(session);
    let mut cx = Context::from_waker(noop_waker_ref());
    assert!(
        Pin::new(&mut vision)
            .poll_write(&mut cx, b"raw")
            .is_pending()
    );
    assert!(gate.lock().unwrap().output.is_empty());

    gate.lock().unwrap().blocked = false;
    assert!(
        Pin::new(&mut vision)
            .poll_write(&mut cx, b"raw")
            .is_pending()
    );
    finish_pending(&mut vision, &mut peer, &gate, &mut cx);
}
fn pending_write(session: TlsConnection) -> (Gate, Stream) {
    let gate = blocked_gate();
    let io = GatedIo {
        input: ScriptedIo {
            reads: VecDeque::new(),
        },
        gate: gate.clone(),
    };
    let mut tls = CryptoTlsStream::new(io, session, Some(TlsDeframer::new()));
    let mut cx = Context::from_waker(noop_waker_ref());
    assert!(matches!(
        Pin::new(&mut tls).poll_write(&mut cx, b"before handoff"),
        Poll::Ready(Ok(14))
    ));
    let mut vision = VisionStream::new_server(tls, [7; 16], b"").unwrap();
    vision.vless_response_to_send = false;
    vision.queue_padded_write(b"-final padded record");
    vision.switch_write_to_direct_mode().unwrap();
    (gate, vision)
}

fn blocked_gate() -> Gate {
    Arc::new(std::sync::Mutex::new(WriteGate {
        blocked: true,
        flush_blocked: true,
        output: Vec::new(),
    }))
}
fn finish_pending(
    vision: &mut Stream,
    peer: &mut TlsConnection,
    gate: &Gate,
    cx: &mut Context<'_>,
) {
    use std::io::Read;
    let ciphertext = gate.lock().unwrap().output.clone();
    peer.feed(&ciphertext).unwrap();
    let mut plaintext = [0; 34];
    peer.reader().read_exact(&mut plaintext).unwrap();
    assert_eq!(&plaintext, b"before handoff-final padded record");

    gate.lock().unwrap().flush_blocked = false;
    assert!(matches!(
        Pin::new(&mut *vision).poll_write(cx, b"raw"),
        Poll::Ready(Ok(3))
    ));
    assert!(matches!(
        Pin::new(&mut *vision).poll_shutdown(cx),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(
        gate.lock().unwrap().output,
        [ciphertext.as_slice(), b"raw"].concat()
    );
}
#[derive(Clone, Copy)]
pub(super) struct WriteState {
    pub(super) flush_first: bool,
    pub(super) blocked: bool,
}
fn gated(session: TlsConnection, reads: VecDeque<bytes::Bytes>) -> (Gate, Stream) {
    let uuid = [7; 16];
    let gate = Arc::new(std::sync::Mutex::new(WriteGate::default()));
    let io = GatedIo {
        input: ScriptedIo { reads },
        gate: gate.clone(),
    };
    let tls = CryptoTlsStream::new(io, session, Some(TlsDeframer::new()));
    let vision = VisionStream::new_server(tls, uuid, b"").unwrap();
    (gate, vision)
}
pub(super) fn no_alert(backend: Backend, state: WriteState) {
    let hello = inner_server_hello();
    let application = b"\x17\x03\x03\x00\x03app";
    let uuid = [7; 16];
    let (mut peer, session) = connection_pair(backend);
    let (gate, mut vision) = gated(
        session,
        VecDeque::from([bytes::Bytes::from_static(b"\x17\x03\x03\x00\x03bad")]),
    );
    let mut cx = Context::from_waker(noop_waker_ref());
    begin_direct_write(&mut vision, &mut cx, &gate, &hello, application, state);
    check_alert(&mut vision, &mut cx, &gate);
    let ciphertext = gate.lock().unwrap().output.clone();
    assert_direct_payload_without_alert(
        &mut peer,
        &ciphertext,
        uuid,
        &[hello.as_ref(), application].concat(),
    );
}
fn check_alert(vision: &mut Stream, cx: &mut Context<'_>, gate: &Gate) {
    let sent_before_read = gate.lock().unwrap().output.clone();
    let mut bytes = [0; 8];
    assert!(matches!(
        Pin::new(&mut *vision).poll_read(cx, &mut ReadBuf::new(&mut bytes)),
        Poll::Ready(Err(_))
    ));
    assert_eq!(gate.lock().unwrap().output, sent_before_read);

    gate.lock().unwrap().blocked = false;
    assert!(matches!(
        Pin::new(&mut *vision).poll_flush(cx),
        Poll::Ready(Ok(()))
    ));
    assert!(matches!(
        Pin::new(&mut *vision).poll_shutdown(cx),
        Poll::Ready(Ok(()))
    ));
}
fn begin_direct_write(
    vision: &mut VisionStream<CryptoTlsStream<GatedIo>>,
    cx: &mut Context<'_>,
    gate: &std::sync::Mutex<WriteGate>,
    hello: &[u8],
    application: &[u8],
    WriteState {
        flush_first,
        blocked,
    }: WriteState,
) {
    assert!(matches!(
        Pin::new(&mut *vision).poll_write(cx, hello),
        Poll::Ready(Ok(n)) if n == hello.len()
    ));
    gate.lock().unwrap().blocked = blocked;
    assert!(matches!(
        Pin::new(&mut *vision).poll_write(cx, application),
        Poll::Ready(Ok(n)) if n == application.len()
    ));
    if flush_first {
        let result = Pin::new(&mut *vision).poll_flush(cx);
        if blocked {
            assert!(result.is_pending());
        } else {
            assert!(matches!(result, Poll::Ready(Ok(()))));
        }
    }
}

fn assert_direct_payload_without_alert(
    peer: &mut TlsConnection,
    ciphertext: &[u8],
    uuid: [u8; 16],
    expected: &[u8],
) {
    use std::io::{BufRead, Read};

    peer.feed(ciphertext).unwrap();
    let mut plaintext = Vec::new();
    if let Err(error) = peer.reader().read_to_end(&mut plaintext) {
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    }
    assert!(matches!(peer.reader().fill_buf(),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock));
    assert_eq!(&plaintext[..2], &[0, 0]);
    let result = VisionUnpadder::new(uuid).unpad(&plaintext[2..]).unwrap();
    assert_eq!(result.command, Some(UnpadCommand::Direct));
    assert_eq!(result.content, expected);
}
pub(super) fn backpressure(backend: Backend) {
    let hello = inner_server_hello();
    let application = b"\x17\x03\x03\x00\x03app";
    let uuid = [7; 16];
    let (mut peer, session) = connection_pair(backend);
    let mut reply = uuid.to_vec();
    reply.extend_from_slice(&[COMMAND_CONTINUE, 0, 5, 0, 0]);
    reply.extend_from_slice(b"reply");
    let (gate, mut vision) = gated(session, VecDeque::from([encrypt(&mut peer, &reply).into()]));
    let mut cx = Context::from_waker(noop_waker_ref());
    block_output(&mut vision, &mut cx, &gate, &hello, application);
    let mut bytes = [0; 8];
    let mut buf = ReadBuf::new(&mut bytes);
    assert!(matches!(
        Pin::new(&mut vision).poll_read(&mut cx, &mut buf),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(buf.filled(), b"reply");
    resume_output(&mut vision, &mut cx, &gate);
}
fn block_output(
    vision: &mut Stream,
    cx: &mut Context<'_>,
    gate: &Gate,
    hello: &[u8],
    application: &[u8],
) {
    assert!(matches!(
        Pin::new(&mut *vision).poll_write(cx, hello),
        Poll::Ready(Ok(n)) if n == hello.len()
    ));
    gate.lock().unwrap().blocked = true;
    gate.lock().unwrap().flush_blocked = true;
    assert!(matches!(
        Pin::new(&mut *vision).poll_write(cx, application),
        Poll::Ready(Ok(n)) if n == application.len()
    ));
    assert!(Pin::new(&mut *vision).poll_write(cx, b"raw").is_pending());
}
fn resume_output(vision: &mut Stream, cx: &mut Context<'_>, gate: &Gate) {
    gate.lock().unwrap().blocked = false;
    assert!(Pin::new(&mut *vision).poll_write(cx, b"raw").is_pending());
    let ciphertext = gate.lock().unwrap().output.clone();
    gate.lock().unwrap().flush_blocked = false;
    assert!(matches!(
        Pin::new(&mut *vision).poll_write(cx, b"raw"),
        Poll::Ready(Ok(3))
    ));
    assert_eq!(
        gate.lock().unwrap().output,
        [ciphertext.as_slice(), b"raw"].concat()
    );
}
