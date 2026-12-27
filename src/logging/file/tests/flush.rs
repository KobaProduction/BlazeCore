use super::*;
struct GatedBufferedWriter {
    entered: mpsc::Sender<()>,
    release: mpsc::Receiver<()>,
    buffered: Vec<u8>,
    output: Output,
}

impl Write for GatedBufferedWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let _ = self.entered.send(());
        // Disconnection releases every gate during failed-test cleanup.
        let _ = self.release.recv_timeout(Duration::from_secs(5));
        self.buffered.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.output.write_all(&self.buffered)?;
        self.buffered.clear();
        Ok(())
    }
}
struct Gate {
    writer: Arc<FileLogWriter>,
    entered: mpsc::Receiver<()>,
    release: mpsc::Sender<()>,
    output: Output,
}
fn gate() -> Gate {
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let output = Output::default();
    let writer = Arc::new(
        FileLogWriter::with_writer(GatedBufferedWriter {
            entered: entered_tx,
            release: release_rx,
            buffered: Vec::new(),
            output: output.clone(),
        })
        .unwrap(),
    );
    Gate {
        writer,
        entered: entered_rx,
        release: release_tx,
        output,
    }
}
struct Request {
    task: JoinHandle<()>,
    result: mpsc::Receiver<io::Result<()>>,
}
fn request(writer: &Arc<FileLogWriter>, shutdown: bool) -> Request {
    let second_writer = writer.clone();
    let (second_tx, second_rx) = mpsc::channel();
    let second = std::thread::spawn(move || {
        let result = if shutdown {
            second_writer.shutdown_timeout(Duration::from_secs(2))
        } else {
            second_writer.flush_timeout(Duration::from_secs(2))
        };
        let _ = second_tx.send(result);
    });
    Request {
        task: second,
        result: second_rx,
    }
}
pub(super) fn exercise(shutdown: bool) {
    let gate = gate();
    emit(&gate.writer, "A");
    gate.entered.recv_timeout(Duration::from_secs(2)).unwrap();
    let first = request(&gate.writer, false);
    wait_for_first(&gate.writer);
    let second = wait_for_second(&gate.writer, shutdown);
    assert!(matches!(
        first.result.try_recv(),
        Err(mpsc::TryRecvError::Empty)
    ));
    check_barriers(gate, first, second);
}
fn wait_for_first(writer: &Arc<FileLogWriter>) {
    let request_deadline = Instant::now() + Duration::from_secs(1);
    let mut state = writer.shared.state.lock();
    while state.flush_target != Some(1) {
        assert!(Instant::now() < request_deadline);
        writer
            .shared
            .changed
            .wait_until(&mut state, request_deadline);
    }
    drop(state);
    emit(writer, "B");
}
fn wait_for_second(writer: &Arc<FileLogWriter>, shutdown: bool) -> Request {
    // Hold the state lock until parked: only the second lifecycle request
    // can notify us while A is gated and the first flusher is waiting.
    let mut state = writer.shared.state.lock();
    let second = request(writer, shutdown);
    let notified = writer
        .shared
        .changed
        .wait_for(&mut state, Duration::from_secs(1));
    assert!(!notified.timed_out());
    assert_eq!(state.flush_target, Some(2));
    drop(state);
    second
}
fn check_barriers(gate: Gate, first: Request, second: Request) {
    gate.release.send(()).unwrap();
    gate.entered.recv_timeout(Duration::from_secs(1)).unwrap();
    let first_result = first.result.recv_timeout(Duration::from_secs(1));
    let first_output = gate.output.0.lock().clone();
    let second_pending = matches!(second.result.try_recv(), Err(mpsc::TryRecvError::Empty));
    // Release before inspecting results so assertion failures cannot strand B.
    drop(gate.release);
    first.task.join().unwrap();
    let second_result = second.result.recv_timeout(Duration::from_secs(2));
    second.task.join().unwrap();
    stop(&gate.writer);
    first_result.unwrap().unwrap();
    assert_eq!(first_output, b"A\n");
    assert!(second_pending);
    second_result.unwrap().unwrap();
    assert_eq!(*gate.output.0.lock(), b"A\nB\n");
}
fn stop(writer: &FileLogWriter) {
    writer.shutdown_timeout(Duration::from_secs(2)).unwrap();
    if let Some(worker) = writer.worker.lock().take() {
        worker.join().unwrap();
    }
}
