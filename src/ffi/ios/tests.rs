use super::*;
use crate::tun::SocketProtector;

#[test]
fn configuration_scan_checks_the_terminator_at_the_byte_limit() {
    let limit = MAX_CONFIG_FILE_BYTES as usize;
    let mut json = vec![b'x'; limit + 2];
    json[limit] = 0;
    json[limit + 1] = 0;
    // SAFETY: The byte buffer contains a NUL and lives through both calls.
    let config = unsafe { copy_config_json(json.as_ptr().cast()) }.unwrap();
    assert_eq!(config.len(), limit);
    drop(config);
    json[limit] = b'x';
    let error = unsafe { copy_config_json(json.as_ptr().cast()) }.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert!(error.to_string().contains("exceeds 8 MiB"));
}

// Logger installation is process-global, so these cases need isolated children.
fn run_in_subprocess(test_name: &str, marker: &str) -> bool {
    if std::env::var_os(marker).is_some() {
        return false;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test_name, "--nocapture"])
        .env(marker, "1")
        .output()
        .unwrap();
    check_output(test_name, output);
    true
}
fn check_output(test_name: &str, output: std::process::Output) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "subprocess {test_name} failed:\n{stdout}\n{stderr}"
    );
    assert!(
        stdout
            .lines()
            .any(|line| line.starts_with("test result: ok. 1 passed; 0 failed;")),
        "subprocess did not execute exactly one test: {test_name}\n{stdout}\n{stderr}"
    );
}
#[test]
#[should_panic(expected = "subprocess did not execute exactly one test")]
fn subprocess_rejects_missing_test() {
    run_in_subprocess(
        "ffi::ios::tests::__missing_subprocess_case__",
        "BLAZECORE_FILE_LOG_MISSING_CHILD",
    );
}
struct BufferedOutput {
    pending: Vec<u8>,
    visible: Arc<Mutex<Vec<u8>>>,
}
impl std::io::Write for BufferedOutput {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.pending.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.visible.lock().append(&mut self.pending);
        Ok(())
    }
}

type Writer = Arc<crate::logging::FileLogWriter>;
#[test]
fn file_logging_stop_flushes_buffered_records_without_closing_sink() {
    if run_in_subprocess(
        "ffi::ios::tests::file_logging_stop_flushes_buffered_records_without_closing_sink",
        "BLAZECORE_FILE_LOG_BUFFERED_CHILD",
    ) {
        return;
    }
    assert_eq!(unsafe { blazecore_init(std::ptr::null()) }, 0);
    let visible = Arc::new(Mutex::new(Vec::new()));
    let writer = buffered(&visible);
    info!("buffered before stop");
    assert!(visible.lock().is_empty());

    blazecore_stop(0);
    check_flush(&visible, &writer);
    LOG_FILE.get().unwrap().lock().take();
    writer
        .shutdown_timeout(crate::logging::FILE_LOG_FLUSH_TIMEOUT)
        .unwrap();
}
fn buffered(visible: &Arc<Mutex<Vec<u8>>>) -> Writer {
    let writer = Arc::new(
        crate::logging::FileLogWriter::with_test_writer(BufferedOutput {
            pending: Vec::new(),
            visible: visible.clone(),
        })
        .unwrap(),
    );
    *LOG_FILE.get().unwrap().lock() = Some(writer.clone());
    writer
}
fn check_flush(visible: &Mutex<Vec<u8>>, writer: &Writer) {
    let contents = String::from_utf8(visible.lock().clone()).unwrap();
    assert!(
        contents.contains("buffered before stop"),
        "stop must flush pending file records"
    );
    assert!(contents.contains("TUN service stop completed"));
    assert!(!writer.is_finished());
    assert!(Arc::ptr_eq(
        writer,
        LOG_FILE.get().unwrap().lock().as_ref().unwrap()
    ));
    let stats = writer.stats();
    assert_eq!(stats.written_records, stats.accepted_records);
    assert_eq!(stats.pending_records, 0);
}
use std::sync::mpsc;
use std::time::{Duration, Instant};
struct Gate {
    entered: mpsc::Sender<()>,
    release: mpsc::Receiver<()>,
}
impl std::io::Write for Gate {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.entered.send(()).unwrap();
        self.release.recv().unwrap();
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
#[test]
fn file_logging_stalled_replacement_retains_one_worker() {
    if run_in_subprocess(
        "ffi::ios::tests::file_logging_stalled_replacement_retains_one_worker",
        "BLAZECORE_FILE_LOG_STALL_CHILD",
    ) {
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("replacement.log");
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    assert_eq!(unsafe { blazecore_init(std::ptr::null()) }, 0);
    let writer = blocked(entered_tx, release_rx);
    info!("blocked write");
    entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    check_replacement(&path, &writer);
    release_tx.send(()).unwrap();
    replace(&path, writer);
}
fn blocked(entered_tx: mpsc::Sender<()>, release_rx: mpsc::Receiver<()>) -> Writer {
    let writer = Arc::new(
        crate::logging::FileLogWriter::with_test_writer(Gate {
            entered: entered_tx,
            release: release_rx,
        })
        .unwrap(),
    );
    *LOG_FILE.get().unwrap().lock() = Some(writer.clone());
    writer
}
fn check_replacement(path: &std::path::Path, writer: &Writer) {
    for _ in 0..2 {
        let started = Instant::now();
        assert_eq!(setup_log_file(path.to_str().unwrap()), -1);
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(Arc::ptr_eq(
            writer,
            LOG_FILE.get().unwrap().lock().as_ref().unwrap()
        ));
    }
    info!("dropped after failed replacement");
    assert_eq!(writer.stats().dropped_records, 1);
}
fn replace(path: &std::path::Path, writer: Writer) {
    writer.shutdown_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(setup_log_file(path.to_str().unwrap()), 0);
    let current = LOG_FILE.get().unwrap().lock().take().unwrap();
    assert_ne!(current.stats().sink_id, writer.stats().sink_id);
    current.shutdown_timeout(Duration::from_secs(2)).unwrap();
}

fn assert_logged(path: &std::path::Path, message: &str) {
    assert!(std::fs::read_to_string(path).unwrap().contains(message));
}

#[test]
fn file_logging_repeated_init_replacement_and_stop() {
    if run_in_subprocess(
        "ffi::ios::tests::file_logging_repeated_init_replacement_and_stop",
        "BLAZECORE_FILE_LOG_TEST_CHILD",
    ) {
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let first = directory.path().join("first.log");
    let second = directory.path().join("second.log");
    let writer = reuse(directory.path(), &first);
    assert_eq!(setup_log_file(second.to_str().unwrap()), 0);
    assert!(writer.is_finished());
    assert_logged(&first, "after repeated init");
    common::write_to_log_file(log::Level::Info, "test", "new\n\u{1b}[31m record");
    blazecore_stop(0);
    assert_logged(&second, "new\\n\\u{1b}[31m record");
    let writer = LOG_FILE.get().unwrap().lock().take().unwrap();
    writer
        .shutdown_timeout(crate::logging::FILE_LOG_FLUSH_TIMEOUT)
        .unwrap();
}
fn reuse(directory: &std::path::Path, first: &std::path::Path) -> Writer {
    assert_eq!(unsafe { blazecore_init(std::ptr::null()) }, 0);
    assert_eq!(setup_log_file(first.to_str().unwrap()), 0);
    let writer = LOG_FILE.get().unwrap().lock().clone().unwrap();
    info!("before stop");
    blazecore_stop(0);
    assert_logged(first, "before stop");
    assert!(!writer.is_finished());
    assert_eq!(unsafe { blazecore_init(std::ptr::null()) }, 0);
    assert!(Arc::ptr_eq(
        &writer,
        LOG_FILE.get().unwrap().lock().as_ref().unwrap()
    ));
    info!("after repeated init");
    assert_eq!(setup_log_file(directory.to_str().unwrap()), -1);
    assert!(Arc::ptr_eq(
        &writer,
        LOG_FILE.get().unwrap().lock().as_ref().unwrap()
    ));
    writer
}
#[test]
fn file_logging_init_failure_does_not_mark_initialized() {
    if run_in_subprocess(
        "ffi::ios::tests::file_logging_init_failure_does_not_mark_initialized",
        "BLAZECORE_FILE_LOG_FAILURE_CHILD",
    ) {
        return;
    }
    let _capture = crate::logging::test_capture::Capture::new();
    assert_eq!(unsafe { blazecore_init(std::ptr::null()) }, -1);
    assert_eq!(unsafe { blazecore_init(std::ptr::null()) }, -1);
    assert!(!INITIALIZED.load(Ordering::SeqCst));
    assert!(!LOGGER_INITIALIZED.load(Ordering::SeqCst));
}

#[test]
fn protectors_keep_their_own_callback_across_replacement() {
    extern "C" fn old(fd: c_int) -> bool {
        fd == 1
    }
    extern "C" fn new(fd: c_int) -> bool {
        fd == 2
    }
    let old = Arc::new(AppleSocketProtector(old));
    let new = AppleSocketProtector(new);
    old.protect(1).unwrap();
    assert!(old.protect(2).is_err());
    drop(old);
    new.protect(2).unwrap();
    assert!(new.protect(1).is_err());
}
