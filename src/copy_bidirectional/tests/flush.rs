use super::*;
pub(super) async fn quota() {
    let payload = vec![42; MAX_COPY_BYTES_PER_POLL * 4];
    let mut reader = MemoryStream {
        input: std::io::Cursor::new(payload.clone()),
        ..Default::default()
    };
    let mut writer = MemoryStream {
        write_limit: Some(1023),
        ..Default::default()
    };
    let mut buffer = CopyBuffer::new(DEFAULT_BUF_SIZE, false);
    check_quota(&mut reader, &mut writer, &mut buffer);
    std::future::poll_fn(|cx| buffer.poll_copy(cx, Pin::new(&mut reader), Pin::new(&mut writer)))
        .await
        .unwrap();
    let output = writer.output.lock().unwrap();
    assert_eq!(output.data, payload);
    assert_eq!(output.flushes, 4);
}
fn check_quota(reader: &mut MemoryStream, writer: &mut MemoryStream, buffer: &mut CopyBuffer) {
    let wakes = Arc::new(WakeCount(AtomicUsize::new(0)));
    let waker = std::task::Waker::from(wakes.clone());
    let mut cx = Context::from_waker(&waker);
    assert!(
        buffer
            .poll_copy(&mut cx, Pin::new(reader), Pin::new(&mut *writer))
            .is_pending()
    );
    assert_eq!(
        writer.output.lock().unwrap().data.len(),
        MAX_COPY_BYTES_PER_POLL
    );
    assert_eq!(writer.output.lock().unwrap().flushes, 1);
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
}
pub(super) async fn pressure() {
    let payload: Vec<u8> = (0..128).collect();
    let mut reader = MemoryStream {
        input: std::io::Cursor::new(payload.clone()),
        ..Default::default()
    };
    let (release, blocked) = tokio::sync::oneshot::channel();
    let mut writer = MemoryStream {
        write_limit: Some(7),
        write_flush_release: Some(blocked),
        ..Default::default()
    };
    let mut buffer = CopyBuffer::new(32, false);
    check_release(&mut reader, &mut writer, &mut buffer, release, &payload);
    std::future::poll_fn(|cx| buffer.poll_copy(cx, Pin::new(&mut reader), Pin::new(&mut writer)))
        .await
        .unwrap();
    check_flushed(&writer, &buffer, &payload);
}
fn check_release(
    reader: &mut MemoryStream,
    writer: &mut MemoryStream,
    buffer: &mut CopyBuffer,
    release: tokio::sync::oneshot::Sender<()>,
    payload: &[u8],
) {
    let wakes = Arc::new(WakeCount(AtomicUsize::new(0)));
    let waker = std::task::Waker::from(wakes.clone());
    let mut cx = Context::from_waker(&waker);
    for _ in 0..2 {
        assert!(
            buffer
                .poll_copy(&mut cx, Pin::new(&mut *reader), Pin::new(&mut *writer))
                .is_pending()
        );
        assert_eq!(reader.input.position(), 32);
        assert_eq!(writer.output.lock().unwrap().data, payload[..7]);
        assert!(buffer.need_flush);
    }
    assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
    release.send(()).unwrap();
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
}
pub(super) fn barriers() {
    let mut reader = MemoryStream {
        input: std::io::Cursor::new(vec![1; MAX_COPY_BYTES_PER_POLL * 2]),
        ..Default::default()
    };
    let mut writer = MemoryStream {
        block_flush: true,
        ..Default::default()
    };
    let mut buffer = CopyBuffer::new(DEFAULT_BUF_SIZE, true);
    let mut cx = Context::from_waker(futures::task::noop_waker_ref());
    check_barriers(&mut reader, &mut writer, &mut buffer, &mut cx);
    assert!(matches!(
        buffer.poll_copy(&mut cx, Pin::new(&mut reader), Pin::new(&mut writer)),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(
        writer.output.lock().unwrap().data.len(),
        MAX_COPY_BYTES_PER_POLL * 2
    );
}
fn check_barriers(
    reader: &mut MemoryStream,
    writer: &mut MemoryStream,
    buffer: &mut CopyBuffer,
    cx: &mut Context<'_>,
) {
    let mut pending = |reader: &mut MemoryStream, writer: &mut MemoryStream| {
        assert!(
            buffer
                .poll_copy(cx, Pin::new(reader), Pin::new(writer))
                .is_pending()
        );
    };
    pending(reader, writer);
    assert_eq!(reader.input.position(), 0);
    writer.block_flush = false;
    pending(reader, writer);
    assert_eq!(reader.input.position() as usize, MAX_COPY_BYTES_PER_POLL);
    writer.block_flush = true;
    pending(reader, writer);
    let position = reader.input.position();
    pending(reader, writer);
    assert_eq!(reader.input.position(), position);
    writer.block_flush = false;
}

fn check_flushed(writer: &MemoryStream, buffer: &CopyBuffer, payload: &[u8]) {
    let output = writer.output.lock().unwrap();
    assert_eq!(output.data, payload);
    assert_eq!(output.flushes, 2);
    assert!(!buffer.need_flush);
}
