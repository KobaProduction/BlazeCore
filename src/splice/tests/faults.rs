use super::*;
use crate::control::flows::{FlowGuard, test_guard};
struct Tracking {
    source: FlowGuard,
    destination: FlowGuard,
}
impl Tracking {
    fn new() -> Self {
        Self {
            source: test_guard(),
            destination: test_guard(),
        }
    }
    fn accounting(&self) -> Accounting<'_> {
        Accounting {
            source: Some(&self.source.entry),
            destination: Some(&self.destination.entry),
        }
    }
    fn check_transfer(&self, operations: &Faults, received: &[u8], data: &[u8]) {
        let at = operations.error_at;
        let error = operations.error;
        assert_eq!(received, data, "fault {error} at {at}");
        self.check(data.len() as u64, data.len() as u64);
    }
    fn check(&self, read: u64, written: u64) {
        assert_eq!(self.source.entry.counters.totals(), (0, read));
        assert_eq!(self.destination.entry.counters.totals(), (written, 0));
    }
}
const FAULTS: [(usize, i32); 17] = [
    (1, libc::EINTR),
    (2, libc::EINTR),
    (1, libc::EINVAL),
    (2, libc::EINVAL),
    (3, libc::EINVAL),
    (1, libc::EPERM),
    (2, libc::EPERM),
    (3, libc::EPERM),
    (1, libc::EACCES),
    (2, libc::EACCES),
    (3, libc::EACCES),
    (1, libc::ENOMEM),
    (2, libc::ENOMEM),
    (3, libc::ENOMEM),
    (5, libc::ENOSYS),
    (6, libc::EOPNOTSUPP),
    (0, 0),
];
pub(super) async fn interruption() {
    for (at, error) in FAULTS {
        let mut operations = Faults::new(at, error);
        operations.pipe_error = at == 0;
        run_transfer(&operations).await;
    }
}
async fn run_transfer(operations: &Faults) {
    let (mut left, a) = pair(false).await;
    let (b, mut right) = pair(false).await;
    let data = payload(256_123, 81);
    let tracking = Tracking::new();
    timeout(Duration::from_secs(5), async {
        let (result, (), received) = tokio::join!(
            copy_direction_tracked(&a, &b, operations, tracking.accounting()),
            send(&mut left, &data),
            receive(&mut right)
        );
        result.unwrap();
        tracking.check_transfer(operations, &received, &data);
    })
    .await
    .unwrap();
    check_fault(operations);
    assert_pipes_closed(operations);
}
async fn send(left: &mut TcpStream, data: &[u8]) {
    left.write_all(data).await.unwrap();
    left.shutdown().await.unwrap();
}
async fn receive(right: &mut TcpStream) -> Vec<u8> {
    let mut received = Vec::new();
    right.read_to_end(&mut received).await.unwrap();
    received
}
fn check_fault(operations: &Faults) {
    let at = operations.error_at;
    let error = operations.error;
    assert!(operations.calls.load(Ordering::Relaxed) >= at);
    if matches!(error, libc::EACCES | libc::ENOMEM) {
        let pending = operations.pending_at_fault.load(Ordering::Relaxed);
        match at {
            1 => assert_eq!(pending, 0),
            2 => assert_eq!(pending, operations.max_chunk),
            3 => assert_eq!(pending, operations.max_chunk - 101),
            _ => unreachable!(),
        }
    }
}
pub(super) async fn cancellation() {
    for error in [0, libc::ECONNRESET, libc::EPIPE] {
        destination_error(error).await;
    }
    cancel().await;
}
async fn destination_error(error: i32) {
    let operations = Faults::new(2, error);
    let (mut left, a) = pair(false).await;
    let (b, _right) = pair(false).await;
    left.write_all(&vec![7; BUFFER_SIZE + 128]).await.unwrap();
    let tracking = Tracking::new();
    let relay = copy_direction_tracked(&a, &b, &operations, tracking.accounting());
    let result = timeout(Duration::from_secs(2), relay)
        .await
        .unwrap()
        .unwrap_err();
    if error == 0 {
        assert_eq!(result.kind(), io::ErrorKind::WriteZero);
    } else {
        assert_eq!(result.raw_os_error(), Some(error));
    }
    tracking.check((BUFFER_SIZE + 128) as u64, BUFFER_SIZE as u64);
    assert_pipes_closed(&operations);
}
async fn cancel() {
    let operations = Faults::new(usize::MAX, 0);
    let (mut left, a) = pair(false).await;
    let (b, mut right) = pair(false).await;
    socket2::SockRef::from(&b)
        .set_send_buffer_size(4096)
        .unwrap();
    let sender = tokio::spawn(async move { left.write_all(&vec![7; 8 * 1024 * 1024]).await });
    check_cancel(&a, &b, &mut right, &operations).await;
    sender.abort();
    let _ = sender.await;
}
async fn check_cancel(a: &TcpStream, b: &TcpStream, right: &mut TcpStream, operations: &Faults) {
    let tracking = Tracking::new();
    let relay = copy_direction_tracked(a, b, operations, tracking.accounting());
    let (result, _) = tokio::join!(timeout(Duration::from_millis(100), relay), async {
        right.read_exact(&mut vec![0; BUFFER_SIZE]).await.unwrap()
    });
    assert!(result.is_err());
    assert!(!operations.pipes.lock().unwrap().is_empty());
    assert!(operations.pending.load(Ordering::Relaxed) > 0);
    let delivered = finish(b, right).await;
    let pending = operations.pending.load(Ordering::Relaxed) as u64;
    tracking.check(delivered + pending, delivered);
    assert_pipes_closed(operations);
}
async fn finish(b: &TcpStream, right: &mut TcpStream) -> u64 {
    shutdown_write(b).unwrap();
    let mut remaining = Vec::new();
    timeout(Duration::from_secs(2), right.read_to_end(&mut remaining))
        .await
        .unwrap()
        .unwrap();
    (BUFFER_SIZE + remaining.len()) as u64
}
