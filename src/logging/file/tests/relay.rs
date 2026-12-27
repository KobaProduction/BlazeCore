use super::*;
pub(super) fn exercise(writer: &Arc<FileLogWriter>, release: Release) -> FileLogStats {
    let producer = writer.clone();
    let (done_tx, done_rx) = mpsc::channel();
    let relay = spawn(producer, done_tx);
    let completed = done_rx.recv_timeout(Duration::from_secs(2));
    if completed.is_err() {
        drop(release);
        relay.join().unwrap();
        panic!("logging blocked relay progress: {completed:?}");
    }
    let stats = writer.stats();
    drop(release);
    relay.join().unwrap();
    completed.unwrap();
    stats
}
fn spawn(producer: Arc<FileLogWriter>, done_tx: mpsc::Sender<()>) -> JoinHandle<()> {
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(relay(producer));
        done_tx.send(()).unwrap();
    })
}
async fn relay(producer: Arc<FileLogWriter>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (mut left, mut right) = tokio::io::duplex(16);
    tokio::join!(
        async {
            for n in 0..1000 {
                emit(&producer, &n.to_string());
            }
            left.write_all(b"relay").await.unwrap();
        },
        async {
            let mut bytes = [0; 5];
            right.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"relay");
        }
    );
}
pub(super) fn emit_concurrent_producers(writer: &Arc<FileLogWriter>, large: bool) {
    let start = Arc::new(std::sync::Barrier::new(4));
    let mut producers = Vec::new();
    for producer in 0..4 {
        let writer = writer.clone();
        let start = start.clone();
        producers.push(std::thread::spawn(move || {
            let payload = if large {
                "peer\u{1b}\n".repeat(1300)
            } else {
                String::new()
            };
            start.wait();
            for sequence in 0..128 {
                emit(&writer, &format!("{producer}:{sequence}:{payload}"));
            }
        }));
    }
    for producer in producers {
        producer.join().unwrap();
    }
}

pub(super) fn assert_output_matches_admissions(output: &Output, pending: FileLogStats) {
    let contents = String::from_utf8(output.0.lock().clone()).unwrap();
    assert_eq!(contents.len(), pending.pending_bytes);
    assert_eq!(contents.lines().count() as u64, pending.accepted_records);
    let mut previous = [None; 4];
    for line in contents.lines().skip(1) {
        let mut fields = line.splitn(3, ':');
        let producer: usize = fields.next().unwrap().parse().unwrap();
        let sequence: usize = fields.next().unwrap().parse().unwrap();
        assert!(sequence < 128);
        assert!(previous[producer].is_none_or(|last| last < sequence));
        previous[producer] = Some(sequence);
    }
}
pub(super) fn producers(
    writer: &Arc<FileLogWriter>,
    start: &Arc<std::sync::Barrier>,
) -> Vec<JoinHandle<()>> {
    let mut producers = Vec::new();
    for _ in 0..4 {
        let writer = writer.clone();
        let start = start.clone();
        producers.push(std::thread::spawn(move || {
            let text = "peer\u{1b}\n".repeat(1300);
            start.wait();
            for _ in 0..128 {
                emit(&writer, &text);
            }
        }));
    }
    producers
}
