use super::*;
use futures::task::{ArcWake, waker};
use std::pin::Pin;
use std::task::Context;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

struct WakeFlag(AtomicBool);
impl ArcWake for WakeFlag {
    fn wake_by_ref(flag: &Arc<Self>) {
        flag.0.store(true, Ordering::Relaxed);
    }
}
pub(super) fn drop_owner() {
    let read_flag = Arc::new(WakeFlag(AtomicBool::new(false)));
    let write_flag = Arc::new(WakeFlag(AtomicBool::new(false)));
    let read_waker = waker(read_flag.clone());
    let write_waker = waker(write_flag.clone());
    let mut read_cx = Context::from_waker(&read_waker);
    let mut write_cx = Context::from_waker(&write_waker);
    let control = Arc::new(TcpConnectionControl::new(1, 1));
    let mut conn = TcpConnection::new(control.clone(), Wake::new().unwrap().0);
    let info = owner(&control);
    check_pending(&mut conn, &mut read_cx, &mut write_cx);
    drop(info);
    assert!(read_flag.0.load(Ordering::Relaxed));
    assert!(write_flag.0.load(Ordering::Relaxed));
    check_ready(&mut conn, &mut read_cx, &mut write_cx);
    drop(conn);
    assert!(control.orphan_deadline().is_some());
}
fn owner(control: &Arc<TcpConnectionControl>) -> SocketInfo {
    SocketInfo {
        _permit: None,
        control: control.clone(),
        src_addr: "127.0.0.1:1".parse().unwrap(),
        dst_addr: "127.0.0.1:2".parse().unwrap(),
        pending: None,
    }
}
fn check_pending(conn: &mut TcpConnection, read_cx: &mut Context<'_>, write_cx: &mut Context<'_>) {
    let mut buf = [0; 1];
    assert!(
        Pin::new(&mut *conn)
            .poll_read(read_cx, &mut ReadBuf::new(&mut buf))
            .is_pending()
    );
    assert!(Pin::new(&mut *conn).poll_write(write_cx, b"a").is_ready());
    assert!(Pin::new(&mut *conn).poll_write(write_cx, b"b").is_pending());
}
fn check_ready(conn: &mut TcpConnection, read_cx: &mut Context<'_>, write_cx: &mut Context<'_>) {
    let mut buf = [0; 1];
    assert!(
        Pin::new(&mut *conn)
            .poll_read(read_cx, &mut ReadBuf::new(&mut buf))
            .is_ready()
    );
    assert!(Pin::new(&mut *conn).poll_write(write_cx, b"b").is_ready());
}
pub(super) fn idle_stack(tun: OwnedFd) -> (TcpStackDirect, Sender<PacketBuffer>, GateControl) {
    let (wake, mut receiver) = Wake::new().unwrap();
    let (setup_gate, setup) = TestGate::new();
    let (wait_gate, waiting) = TestGate::new();
    receiver.before_clear = Some(setup_gate);
    receiver.before_wait = Some(wait_gate);
    wake.notify();
    let mut stack = stack_with_test_wake(tun, wake, receiver);
    setup.wait();
    let (tx, rx) = mpsc::channel(PACKET_QUEUE_CAPACITY);
    stack.set_udp_response_tx(rx);
    // Setup coalesces into the drained notification, leaving only the writer able to wake poll.
    drop(setup);
    waiting.wait();
    (stack, tx, waiting)
}
pub(super) fn receive_burst(peer: &UnixDatagram) {
    for index in 0..2 * MAX_PACKET_BATCH + 1 {
        let mut reply = [0; 2];
        let length = peer
            .recv(&mut reply)
            .unwrap_or_else(|error| panic!("response {index}: {error}"));
        assert_eq!(length, 1);
        assert_eq!(reply[0], index as u8);
    }
}
pub(super) fn fill_buffer(writer_fd: std::os::fd::RawFd) {
    // Fill the write buffer until WouldBlock
    let big_buf = vec![0u8; 65536];
    loop {
        let n = unsafe {
            libc::write(
                writer_fd,
                big_buf.as_ptr() as *const libc::c_void,
                big_buf.len(),
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            assert_eq!(
                err.kind(),
                io::ErrorKind::WouldBlock,
                "unexpected error: {}",
                err
            );
            break;
        }
    }
}
