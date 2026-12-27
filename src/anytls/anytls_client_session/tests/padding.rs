use super::*;
pub(super) async fn budget() {
    let payload = Frame::data(1, Bytes::from_static(b"payload")).encode();
    let frame_limit = u16::MAX as usize + FRAME_HEADER_SIZE;
    for budget in [
        8,
        frame_limit,
        frame_limit + 7,
        frame_limit + 8,
        70000,
        (1 << 20) - payload.len(),
    ] {
        let size = payload.len() + budget;
        let mut bytes = padded(&payload, &format!("stop=2\n1={size}-{size}")).await;
        check_budget(&mut bytes, size, budget, frame_limit);
    }
}
async fn padded(payload: &[u8], scheme: &str) -> BytesMut {
    let (state, _rx) = writer_state();
    *state.padding.write() = Arc::new(PaddingFactory::new(scheme.as_bytes()).unwrap());
    state.send_padding.store(true, Ordering::Relaxed);
    let log = Arc::new(Mutex::new(WriteLog::default()));
    ClientSessionState::write_with_padding(
        &state,
        &mut RecordingWriter(log.clone()),
        payload,
        &mut BytesMut::new(),
    )
    .await
    .unwrap();
    BytesMut::from(log.lock().pending.as_slice())
}
fn check_budget(bytes: &mut BytesMut, size: usize, budget: usize, frame_limit: usize) {
    let remainder = budget % frame_limit;
    let unused = if remainder <= FRAME_HEADER_SIZE {
        remainder
    } else {
        0
    };
    assert_eq!(bytes.len(), size - unused, "budget={budget}");
    assert_eq!(
        FrameCodec::decode(bytes).unwrap().unwrap().cmd,
        Command::Psh
    );
    while !bytes.is_empty() {
        let waste = FrameCodec::decode(bytes)
            .unwrap()
            .expect("complete WASTE frame");
        assert_eq!(waste.cmd, Command::Waste);
        assert!(waste.data.iter().all(|byte| *byte == 0));
    }
}
pub(super) async fn watchdog() {
    for (version, id, command, armed) in [
        (1, 2, Command::Syn, false),
        (2, 1, Command::Syn, false),
        (2, 2, Command::Syn, true),
        (2, 2, Command::HeartRequest, false),
    ] {
        check_watchdog(version, id, command, armed);
    }
}
fn check_watchdog(version: u8, id: u32, command: Command, armed: bool) {
    let (state, rx) = writer_state();
    state.peer_version.store(version, Ordering::Relaxed);
    enqueue(&state, command, id);
    let log = Arc::new(Mutex::new(WriteLog::default()));
    let mut writer = start(&state, rx, &log);
    poll_pending(writer.as_mut());
    assert_eq!(log.lock().flushed.len(), 1);
    assert_eq!(
        state.open_deadline.lock().is_some(),
        armed,
        "v{version} stream {id} {command:?}"
    );
}

fn enqueue(state: &ClientSessionState, command: Command, id: u32) {
    state
        .outgoing_tx
        .try_send(OutgoingMessage::Control {
            cmd: command,
            stream_id: id,
            data: Bytes::new(),
        })
        .unwrap();
}
fn start(
    state: &Arc<ClientSessionState>,
    rx: mpsc::Receiver<OutgoingMessage>,
    log: &Arc<Mutex<WriteLog>>,
) -> Pin<Box<impl Future<Output = io::Result<()>> + use<>>> {
    Box::pin(ClientSessionState::writer_loop(
        Arc::downgrade(state),
        RecordingWriter(log.clone()),
        rx,
        state.close_notify.clone(),
    ))
}
fn poll_pending(mut writer: Pin<&mut impl Future>) {
    assert!(
        writer
            .as_mut()
            .poll(&mut Context::from_waker(std::task::Waker::noop()))
            .is_pending()
    );
}
pub(super) async fn pure() {
    let payload = Frame::data(1, Bytes::from_static(b"payload")).encode();
    let size = payload.len();
    let mut bytes = padded(&payload, &format!("stop=2\n1={size}-{size},70000-70000")).await;
    assert_eq!(bytes.len(), payload.len() + 70000 + 2 * FRAME_HEADER_SIZE);
    let data = FrameCodec::decode(&mut bytes).unwrap().unwrap();
    assert_eq!(
        (data.cmd, data.data.as_ref()),
        (Command::Psh, &b"payload"[..])
    );
    for size in [65535, 4465] {
        let waste = FrameCodec::decode(&mut bytes).unwrap().unwrap();
        assert_eq!((waste.cmd, waste.stream_id), (Command::Waste, 0));
        assert_eq!(waste.data.len(), size);
        assert!(waste.data.iter().all(|byte| *byte == 0));
    }
    assert!(bytes.is_empty());
}

pub(super) async fn auth() {
    tokio::time::timeout(Duration::from_secs(2), async {
        let (io, mut peer) = tokio::io::duplex(4096);
        let mut transport: Box<dyn AsyncStream> = Box::new(io);
        let padding = PaddingFactory::new(b"stop=2\n0=1048576-1048576").unwrap();
        let sending = async {
            ClientSessionState::send_auth(&mut transport, &[42; 32], &padding)
                .await
                .unwrap();
            transport.shutdown().await.unwrap();
        };
        let receiving = receive(&mut peer);
        tokio::join!(sending, receiving);
    })
    .await
    .unwrap();
}
async fn receive(peer: &mut tokio::io::DuplexStream) {
    let mut auth = Vec::new();
    peer.read_to_end(&mut auth).await.unwrap();
    assert_eq!(&auth[..32], &[42; 32]);
    let length = u16::from_be_bytes([auth[32], auth[33]]);
    assert_eq!(length, u16::MAX);
    assert_eq!(auth.len(), 34 + usize::from(length));
    assert!(auth[34..].iter().all(|byte| *byte == 0));
}
