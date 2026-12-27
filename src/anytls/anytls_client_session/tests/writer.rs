use super::*;
pub(super) async fn batch() {
    for (count, size, expected_flushes) in [(3, 64, 2), (5, 65535, 3)] {
        let (state, rx) = writer_state();
        enqueue(&state, count, size);
        let mut barrier = add_barrier(&state);
        let log = Arc::new(Mutex::new(WriteLog::default()));
        let mut writer = start(&state, rx, &log);
        poll_barrier(writer.as_mut(), &mut barrier);
        check_batch(&log.lock(), count, size, expected_flushes);
    }
}
fn enqueue(state: &ClientSessionState, count: usize, size: usize) {
    for i in 0..count {
        state
            .outgoing_tx
            .try_send(OutgoingMessage::Data {
                stream_id: 1,
                data: Bytes::from(vec![i as u8; size]),
            })
            .unwrap();
    }
}
fn add_barrier(state: &ClientSessionState) -> oneshot::Receiver<()> {
    let (done, barrier) = oneshot::channel();
    state
        .outgoing_tx
        .try_send(OutgoingMessage::Flush { done })
        .unwrap();
    state
        .outgoing_tx
        .try_send(OutgoingMessage::Fin { stream_id: 1 })
        .unwrap();
    barrier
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
fn poll_barrier(mut writer: Pin<&mut impl Future>, barrier: &mut oneshot::Receiver<()>) {
    // A quota can yield before the barrier; repeated polls must eventually reach it.
    let mut acknowledged = false;
    for _ in 0..4 {
        assert!(
            writer
                .as_mut()
                .poll(&mut Context::from_waker(futures::task::noop_waker_ref()))
                .is_pending()
        );
        if barrier.try_recv().is_ok() {
            acknowledged = true;
            break;
        }
    }
    assert!(acknowledged, "flush barrier was not acknowledged");
}
fn check_batch(log: &WriteLog, count: usize, size: usize, expected_flushes: usize) {
    assert!(log.pending.is_empty());
    assert_eq!(log.flushed.len(), expected_flushes);
    let mut bytes = BytesMut::from(log.flushed.concat().as_slice());
    for i in 0..count {
        let frame = FrameCodec::decode(&mut bytes).unwrap().unwrap();
        assert_eq!(frame.cmd, Command::Psh);
        assert_eq!(frame.data.as_ref(), vec![i as u8; size]);
    }
    assert_eq!(
        FrameCodec::decode(&mut bytes).unwrap().unwrap().cmd,
        Command::Fin
    );
    assert!(bytes.is_empty());
}
pub(super) async fn sparse() {
    let (state, rx) = writer_state();
    state
        .outgoing_tx
        .try_send(OutgoingMessage::Data {
            stream_id: 1,
            data: Bytes::from_static(b"request"),
        })
        .unwrap();
    let log = Arc::new(Mutex::new(WriteLog::default()));
    let mut writer = start(&state, rx, &log);
    assert!(
        writer
            .as_mut()
            .poll(&mut Context::from_waker(futures::task::noop_waker_ref()))
            .is_pending()
    );
    assert!(log.lock().pending.is_empty());
    assert_eq!(log.lock().flushed.len(), 1);
}

pub(super) async fn transition() {
    tokio::time::timeout(Duration::from_secs(5), exercise())
        .await
        .unwrap();
}
async fn exercise() {
    let (state, rx) = writer_state();
    *state.padding.write() =
        Arc::new(PaddingFactory::new(b"stop=3\n0=0-0\n1=128-128\n2=128-128").unwrap());
    state.send_padding.store(true, Ordering::Relaxed);
    let barrier = enqueue_transition(&state);
    let (writer, reader) = tokio::io::duplex(7);
    let writing = tokio::spawn(ClientSessionState::writer_loop(
        Arc::downgrade(&state),
        writer,
        rx,
        state.close_notify.clone(),
    ));
    let reading = tokio::spawn(read(reader));
    barrier.await.unwrap();
    assert!(!state.send_padding.load(Ordering::Relaxed));
    state.close();
    writing.await.unwrap().unwrap();
    check_transition(reading.await.unwrap());
}
async fn read(mut reader: tokio::io::DuplexStream) -> BytesMut {
    let mut received = Vec::new();
    reader.read_to_end(&mut received).await.unwrap();
    BytesMut::from(received.as_slice())
}
fn enqueue_transition(state: &ClientSessionState) -> oneshot::Receiver<()> {
    enqueue(state, 5, 64);
    state
        .outgoing_tx
        .try_send(OutgoingMessage::Fin { stream_id: 1 })
        .unwrap();
    let (done, barrier) = oneshot::channel();
    state
        .outgoing_tx
        .try_send(OutgoingMessage::Flush { done })
        .unwrap();
    barrier
}
fn check_transition(mut received: BytesMut) {
    for index in 0..5 {
        let frame = FrameCodec::decode(&mut received).unwrap().unwrap();
        assert_eq!(frame.cmd, Command::Psh);
        assert_eq!(frame.data.as_ref(), [index; 64]);
        if index < 2 {
            let padding = FrameCodec::decode(&mut received).unwrap().unwrap();
            assert_eq!(padding.cmd, Command::Waste);
        }
    }
    assert_eq!(
        FrameCodec::decode(&mut received).unwrap().unwrap().cmd,
        Command::Fin
    );
    assert!(received.is_empty());
}
