use super::*;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::timeout;

#[tokio::test]
async fn shutdown_tolerates_an_already_disconnected_socket() {
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
    socket.set_nonblocking(true).unwrap();
    let stream = TcpStream::from_std(socket.into()).unwrap();
    assert_eq!(
        socket2::SockRef::from(&stream)
            .shutdown(Shutdown::Write)
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotConnected
    );
    shutdown_write(&stream).unwrap();
}

async fn pair(ipv6: bool) -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind(if ipv6 { "[::1]:0" } else { "127.0.0.1:0" })
        .await
        .unwrap();
    let (client, server) = tokio::join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept()
    );
    let client = client.unwrap();
    let server = server.unwrap().0;
    client.set_nodelay(true).unwrap();
    server.set_nodelay(true).unwrap();
    (client, server)
}

fn payload(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i.wrapping_mul(31) ^ (i >> 8)) as u8 ^ seed)
        .collect()
}

async fn exchange(mut socket: TcpStream, send: &[u8], expected: &[u8]) {
    let (mut reader, mut writer) = socket.split();
    let ((), data) = tokio::join!(
        async {
            writer.write_all(send).await.unwrap();
            writer.shutdown().await.unwrap();
        },
        async {
            let mut data = Vec::new();
            reader.read_to_end(&mut data).await.unwrap();
            data
        }
    );
    assert_eq!(data, expected);
}

#[tokio::test]
async fn duplex_and_half_closes_ipv4_ipv6() {
    for ipv6 in [false, true] {
        for (left_size, right_size) in [(0, 400_003), (400_003, 0), (2_000_003, 3_000_007)] {
            let (left, a) = pair(ipv6).await;
            let (b, right) = pair(ipv6).await;
            let up = payload(left_size, 17);
            let down = payload(right_size, 239);
            timeout(Duration::from_secs(10), async {
                let (result, (), ()) = tokio::join!(
                    copy_bidirectional(&a, &b),
                    exchange(left, &up, &down),
                    exchange(right, &down, &up)
                );
                result.unwrap();
            })
            .await
            .unwrap();
        }
    }
}

#[tokio::test]
async fn response_after_request_eof() {
    let (mut left, a) = pair(false).await;
    let (b, mut right) = pair(false).await;
    timeout(Duration::from_secs(10), async {
        let (result, (), ()) = tokio::join!(
            copy_bidirectional(&a, &b),
            send_request(&mut left),
            reply_after_eof(&mut right)
        );
        result.unwrap();
    })
    .await
    .unwrap();
}

async fn send_request(left: &mut TcpStream) {
    left.write_all(b"request").await.unwrap();
    left.shutdown().await.unwrap();
    let mut reply = Vec::new();
    left.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, b"response");
}
async fn reply_after_eof(right: &mut TcpStream) {
    let mut request = Vec::new();
    right.read_to_end(&mut request).await.unwrap();
    assert_eq!(request, b"request");
    tokio::time::sleep(Duration::from_millis(30)).await;
    right.write_all(b"response").await.unwrap();
    right.shutdown().await.unwrap();
}
mod saturation;
#[test]
fn saturated_pipe_budget_falls_back_and_recovers() {
    saturation::check();
}

struct Faults {
    error_at: usize,
    error: i32,
    calls: AtomicUsize,
    pipe_error: bool,
    max_chunk: usize,
    pipe_reads: Mutex<Vec<RawFd>>,
    pending: AtomicUsize,
    pending_at_fault: AtomicUsize,
    pipes: Mutex<Vec<std::path::PathBuf>>,
}

impl Faults {
    fn new(error_at: usize, error: i32) -> Self {
        Self {
            error_at,
            error,
            calls: AtomicUsize::new(0),
            pipe_error: false,
            max_chunk: 997,
            pipe_reads: Mutex::new(Vec::new()),
            pending: AtomicUsize::new(0),
            pending_at_fault: AtomicUsize::new(0),
            pipes: Mutex::new(Vec::new()),
        }
    }
}

impl Operations for Faults {
    fn pipe(&self) -> io::Result<Pipe> {
        if self.pipe_error {
            return Err(io::Error::from_raw_os_error(libc::EMFILE));
        }
        let pipe = Pipe::new()?;
        self.pipe_reads.lock().unwrap().push(pipe.read.as_raw_fd());
        self.pipes
            .lock()
            .unwrap()
            .push(std::fs::read_link(format!("/proc/self/fd/{}", pipe.read.as_raw_fd())).unwrap());
        Ok(pipe)
    }

    fn splice(&self, from: RawFd, to: RawFd, len: usize) -> io::Result<usize> {
        if self.calls.fetch_add(1, Ordering::Relaxed) + 1 == self.error_at {
            self.pending_at_fault
                .store(self.pending.load(Ordering::Relaxed), Ordering::Relaxed);
            if self.error == 0 {
                return Ok(0);
            }
            return Err(io::Error::from_raw_os_error(self.error));
        }
        let draining = self.pipe_reads.lock().unwrap().contains(&from);
        let limit = if draining { 101 } else { self.max_chunk };
        let n = Native.splice(from, to, len.min(limit))?;
        if draining {
            self.pending.fetch_sub(n, Ordering::Relaxed);
        } else {
            self.pending.fetch_add(n, Ordering::Relaxed);
        }
        Ok(n)
    }
}

fn assert_pipes_closed(operations: &Faults) {
    let open: Vec<_> = std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|e| std::fs::read_link(e.ok()?.path()).ok())
        .collect();
    for pipe in operations.pipes.lock().unwrap().iter() {
        assert!(!open.contains(pipe), "pipe leaked: {pipe:?}");
    }
}

mod faults;
#[tokio::test]
async fn interrupted_partial_and_unsupported_io_preserves_bytes() {
    faults::interruption().await;
}
#[tokio::test]
async fn cancellation_and_destination_errors_release_occupied_pipes() {
    faults::cancellation().await;
}

#[tokio::test]
async fn capabilities_do_not_unwrap_buffered_streams() {
    use crate::async_stream::AsyncStream;
    let (socket, _peer) = pair(false).await;
    let mut boxed: Box<dyn AsyncStream> = Box::new(socket);
    assert!(boxed.plain_tcp().is_some());
    assert!(<&mut Box<dyn AsyncStream> as AsyncStream>::plain_tcp(&&mut boxed).is_some());
    let prepend = crate::prepend_stream::PrependStream::new(boxed, Some(Box::from(&b"prefix"[..])));
    assert!(prepend.plain_tcp().is_none());
    let empty = crate::prepend_stream::PrependStream::new(prepend, None);
    assert!(empty.plain_tcp().is_none());
}

#[tokio::test]
async fn idle_directions_release_their_pipes_before_waiting() {
    let operations = Faults::new(usize::MAX, 0);
    let (mut left, a) = pair(false).await;
    let (b, mut right) = pair(false).await;
    let burst = vec![7; BUFFER_SIZE + 128];
    left.write_all(&burst).await.unwrap();
    a.readable().await.unwrap();
    b.writable().await.unwrap();
    let direction = copy_direction(&a, &b, &operations);
    tokio::pin!(direction);
    assert!(futures::poll!(direction.as_mut()).is_pending());
    let mut data = vec![0; burst.len()];
    right.read_exact(&mut data).await.unwrap();
    assert_eq!(data, burst);
    assert!(!operations.pipes.lock().unwrap().is_empty());
    assert_pipes_closed(&operations);
}

struct Ready(AtomicUsize);
impl Operations for Ready {
    fn splice(&self, _: RawFd, _: RawFd, len: usize) -> io::Result<usize> {
        let n = len.min(700_001);
        self.0.fetch_add(n, Ordering::Relaxed);
        Ok(n)
    }
}
#[tokio::test]
async fn ready_splice_yields_at_the_byte_quota() {
    let (mut left, a) = pair(false).await;
    let (b, _right) = pair(false).await;
    left.write_all(&vec![7; BUFFER_SIZE]).await.unwrap();
    a.readable().await.unwrap();
    b.writable().await.unwrap();
    let operations = Ready(AtomicUsize::new(0));
    let direction = tokio::task::unconstrained(copy_direction(&a, &b, &operations));
    tokio::pin!(direction);
    assert!(futures::poll!(direction.as_mut()).is_pending());
    assert_eq!(
        operations.0.load(Ordering::Relaxed),
        2 * (MAX_COPY_BYTES_PER_POLL - BUFFER_SIZE)
    );
}

#[tokio::test]
async fn small_bursts_do_not_allocate_pipes() {
    let operations = Faults::new(usize::MAX, 0);
    let (mut left, a) = pair(false).await;
    let (b, mut right) = pair(false).await;
    left.write_all(b"small").await.unwrap();
    left.shutdown().await.unwrap();
    copy_direction(&a, &b, &operations).await.unwrap();
    let mut data = Vec::new();
    right.read_to_end(&mut data).await.unwrap();
    assert_eq!(data, b"small");
    assert!(operations.pipes.lock().unwrap().is_empty());
}

#[tokio::test]
async fn urgent_marks_do_not_stall_or_truncate_normal_data() {
    for fin in [false, true] {
        let (mut left, a) = pair(false).await;
        let (b, mut right) = pair(false).await;
        let prefix = write_urgent(&mut left, fin).await;
        let relay = tokio::spawn(async move { copy_direction(&a, &b, &Native).await });
        timeout(
            Duration::from_secs(2),
            read_urgent(&mut left, &mut right, &prefix, fin),
        )
        .await
        .unwrap();
        relay.await.unwrap().unwrap();
    }
}

async fn write_urgent(left: &mut TcpStream, fin: bool) -> Vec<u8> {
    let prefix = vec![7; 64 * 1024];
    left.write_all(&prefix).await.unwrap();
    assert_eq!(
        unsafe { libc::send(left.as_raw_fd(), b"!".as_ptr().cast(), 1, libc::MSG_OOB) },
        1
    );
    left.write_all(b"tail").await.unwrap();
    if fin {
        left.shutdown().await.unwrap();
    }
    prefix
}
async fn read_urgent(left: &mut TcpStream, right: &mut TcpStream, prefix: &[u8], fin: bool) {
    let mut received = vec![0; prefix.len() + 4];
    right.read_exact(&mut received).await.unwrap();
    assert_eq!(&received[..prefix.len()], prefix);
    assert_eq!(&received[prefix.len()..], b"tail");
    if !fin {
        left.shutdown().await.unwrap();
    }
    assert_eq!(right.read(&mut [0]).await.unwrap(), 0);
}
#[tokio::test]
async fn pipe_recovery_preserves_the_remaining_byte_budget() {
    let pipe = Pipe::new().unwrap();
    let data = [7u8; 120];
    assert_eq!(
        unsafe { libc::write(pipe.write.as_raw_fd(), data.as_ptr().cast(), data.len()) },
        120
    );
    let (destination, mut peer) = pair(false).await;
    destination.writable().await.unwrap();
    let mut copied = MAX_COPY_BYTES_PER_POLL - 100;
    let mut buffer = [0; 120];
    drain(&pipe, &destination, &mut peer, &mut copied, &mut buffer).await;
    assert_eq!(copied, 20);
    let mut tail = [0; 20];
    peer.read_exact(&mut tail).await.unwrap();
    assert_eq!(tail, [7; 20]);
}
async fn drain(
    pipe: &Pipe,
    destination: &TcpStream,
    peer: &mut TcpStream,
    copied: &mut usize,
    buffer: &mut [u8; 120],
) {
    let draining = drain_buffered(
        pipe,
        destination,
        buffer.len(),
        copied,
        buffer,
        Accounting::default(),
    );
    tokio::pin!(draining);
    assert!(futures::poll!(draining.as_mut()).is_pending());
    let mut received = [0; 100];
    peer.read_exact(&mut received).await.unwrap();
    assert_eq!(received, [7; 100]);
    draining.await.unwrap();
}

mod benchmarks;
#[tokio::test]
#[ignore = "alternating small-exchange latency benchmark; run alone in release mode"]
async fn benchmark_small_exchanges() {
    benchmarks::small().await;
}
#[tokio::test]
#[ignore = "alternating loopback A/B benchmark; run alone in release mode"]
async fn benchmark_copy_and_splice() {
    benchmarks::throughput().await;
}
