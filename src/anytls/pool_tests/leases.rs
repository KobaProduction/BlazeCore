use super::super::{
    anytls_client_pool::SessionPool, anytls_client_session::AnyTlsClientSession,
    anytls_stream::AnyTlsStream,
};
use super::*;
use std::task::{Context, Poll, Waker};
use tokio::io::AsyncWrite;

struct StaleWaker {
    stream: parking_lot::Mutex<Option<AnyTlsStream>>,
    pool: Arc<SessionPool>,
    dialer: Arc<Dialer>,
    late_attach: bool,
}
impl std::task::Wake for StaleWaker {
    fn wake(self: Arc<Self>) {
        // Disposing the last reference runs the reentrant pool check below.
        drop(self);
    }
}
impl Drop for StaleWaker {
    fn drop(&mut self) {
        if self.late_attach {
            self.stream
                .get_mut()
                .as_ref()
                .unwrap()
                .attach_pool(&self.pool, self.dialer.clone());
        }
        assert!(
            self.pool.take(self.dialer.route_key()).is_none(),
            "published before disposal completed"
        );
    }
}
struct DropOnWake(parking_lot::Mutex<Option<Box<dyn AsyncStream>>>);
impl std::task::Wake for DropOnWake {
    fn wake(self: Arc<Self>) {
        let stream = self.0.lock().take();
        drop(stream);
    }
}

async fn session(dialer: &Arc<Dialer>) -> Arc<AnyTlsClientSession> {
    AnyTlsClientSession::new(
        dialer.open_stream().await.unwrap(),
        "test",
        Arc::new(parking_lot::RwLock::new(Arc::new(
            PaddingFactory::new(b"stop=1\n0=0-0").unwrap(),
        ))),
    )
    .await
    .unwrap()
}

pub(super) async fn attach() {
    tokio::time::timeout(Duration::from_secs(2), late_attach())
        .await
        .unwrap();
}
fn take_reused(
    pool: &SessionPool,
    dialer: &Arc<Dialer>,
    session: &Arc<AnyTlsClientSession>,
) -> Arc<AnyTlsClientSession> {
    let reused = pool
        .take(dialer.route_key())
        .expect("late attachment lost the session");
    assert!(Arc::ptr_eq(session, &reused));
    assert!(pool.take(dialer.route_key()).is_none());
    reused
}
async fn late_attach() {
    let pool = SessionPool::new(PoolOptions::default());
    let (dialer, mut peers) = dialer(1);
    let session = session(&dialer).await;
    let mut stream = session.open_stream(target().into_location()).await.unwrap();
    let mut peer = Peer::new(peers.recv().await.unwrap()).await;
    peer.opened(1).await;
    stream.shutdown().await.unwrap();
    assert_eq!(peer.frame().await.cmd, Command::Fin);
    assert!(pool.take(dialer.route_key()).is_none());
    stream.attach_pool(&pool, dialer.clone());
    let reused = take_reused(&pool, &dialer, &session);
    let next = reused.open_stream(target().into_location()).await.unwrap();
    peer.opened(2).await;
    drop(stream);
    assert!(pool.take(dialer.route_key()).is_none());
    expect_live(next, &mut peer).await;
}
async fn expect_live(mut next: AnyTlsStream, peer: &mut Peer) {
    next.write_all(b"live").await.unwrap();
    let frame = peer.frame().await;
    assert_eq!(
        (frame.cmd, frame.stream_id, frame.data.as_ref()),
        (Command::Psh, 2, &b"live"[..])
    );
}
pub(super) async fn retained() {
    let handler = handler(PoolOptions::default());
    let (dialer, mut peers) = dialer(1);
    let mut stream = connect(&handler, &dialer).await;
    let mut peer = Peer::new(peers.recv().await.unwrap()).await;
    let mut retained = Vec::new();
    for id in 1..=17 {
        let queued = queue_and_finish(&mut peer, &mut *stream, id).await;
        // Cancel the write and retain the handle for unread response bytes.
        // No terminal write-side poll or Drop may be needed to free its permit.
        retained.push(stream);
        for _ in 0..=queued {
            assert_eq!(peer.frame().await.cmd, Command::Psh);
        }
        stream = tokio::time::timeout(Duration::from_secs(1), connect(&handler, &dialer))
            .await
            .expect("completed handles exhausted the shared queue permits");
    }
    assert_eq!(dialer.calls.load(Ordering::Relaxed), 1);
    check_retained(retained).await;
}
async fn check_retained(retained: Vec<Box<dyn AsyncStream>>) {
    for mut old in retained {
        let mut response = Vec::new();
        old.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"buffered");
    }
}
async fn queue_and_finish(peer: &mut Peer, stream: &mut dyn AsyncStream, id: u32) -> usize {
    peer.opened(id).await;
    stream.write_all(&[7; 32000]).await.unwrap();
    settle().await;
    let queued = fill(stream);
    peer.send(Command::Psh, id, b"buffered").await;
    peer.send(Command::Fin, id, b"").await;
    settle().await;
    queued
}
fn fill(stream: &mut dyn AsyncStream) -> usize {
    let mut queued = 0;
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        match Pin::new(&mut *stream).poll_write(&mut cx, b"queued") {
            Poll::Ready(Ok(_)) => queued += 1,
            Poll::Pending => break,
            result => panic!("unexpected write result: {result:?}"),
        }
        assert!(queued <= super::super::anytls_stream::STREAM_CHANNEL_BUFFER);
    }
    queued
}
pub(super) async fn handoff() {
    let handler = handler(PoolOptions::default());
    let (dialer, mut peers) = dialer(1);
    let mut stream = connect(&handler, &dialer).await;
    let mut peer = Peer::new(peers.recv().await.unwrap()).await;
    peer.opened(1).await;
    stream.write_all(&[7; 32000]).await.unwrap();
    settle().await;
    let on_wake = drop_on_wake(stream);
    peer.send(Command::Fin, 1, b"").await;
    settle().await;
    assert!(on_wake.0.lock().is_none());
    let _next = connect(&handler, &dialer).await;
    assert_eq!(dialer.calls.load(Ordering::Relaxed), 1);
    assert_eq!(peer.frame().await.cmd, Command::Psh);
    peer.opened(2).await;
}

fn drop_on_wake(mut stream: Box<dyn AsyncStream>) -> Arc<DropOnWake> {
    let on_wake = Arc::new(DropOnWake(parking_lot::Mutex::new(None)));
    let waker = Waker::from(on_wake.clone());
    let mut cx = Context::from_waker(&waker);
    assert!(Pin::new(&mut *stream).poll_flush(&mut cx).is_pending());
    *on_wake.0.lock() = Some(stream);
    on_wake
}

pub(super) fn stale() {
    // A synchronous mutex deadlock cannot be bounded by a Tokio timer on the
    // same runtime. Keep the regression's wall-clock guard on another thread.
    let (done, completed) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        run_disposal();
        done.send(()).unwrap();
    });
    assert!(
        !matches!(
            completed.recv_timeout(Duration::from_secs(5)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ),
        "stale flush waker disposal re-entered the lifecycle lock"
    );
    worker.join().unwrap();
}

fn run_disposal() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            for late_attach in [false, true] {
                dispose(late_attach).await;
            }
        });
}
async fn dispose(late_attach: bool) {
    let pool = SessionPool::new(PoolOptions::default());
    let (dialer, mut peers) = dialer(1);
    let session = session(&dialer).await;
    let mut stream = session.open_stream(target().into_location()).await.unwrap();
    if !late_attach {
        stream.attach_pool(&pool, dialer.clone());
    }
    let session_id = Arc::downgrade(&session);
    drop(session);
    let mut peer = Peer::new(peers.recv().await.unwrap()).await;
    peer.opened(1).await;
    stream.write_all(&[7; 32000]).await.unwrap();
    settle().await;
    stale_owner(stream, &pool, &dialer, late_attach);
    // Only the obsolete flush waker now owns the stream. Dropping
    // that waker during completion synchronously drops the stream.
    peer.send(Command::Fin, 1, b"").await;
    settle().await;
    check_reuse(&pool, &dialer, session_id, &mut peer).await;
}
fn stale_owner(
    mut stream: AnyTlsStream,
    pool: &Arc<SessionPool>,
    dialer: &Arc<Dialer>,
    late_attach: bool,
) {
    let owner = Arc::new(StaleWaker {
        stream: parking_lot::Mutex::new(None),
        pool: pool.clone(),
        dialer: dialer.clone(),
        late_attach,
    });
    let waker = Waker::from(owner.clone());
    assert!(
        Pin::new(&mut stream)
            .poll_flush(&mut Context::from_waker(&waker))
            .is_pending()
    );
    assert!(matches!(
        Pin::new(&mut stream).poll_write(&mut Context::from_waker(Waker::noop()), b""),
        Poll::Ready(Ok(0))
    ));
    *owner.stream.lock() = Some(stream);
    drop(waker);
    drop(owner);
}
async fn check_reuse(
    pool: &SessionPool,
    dialer: &Dialer,
    session_id: std::sync::Weak<AnyTlsClientSession>,
    peer: &mut Peer,
) {
    let session = pool
        .take(dialer.route_key())
        .expect("carrier lost during disposal");
    assert!(session_id.ptr_eq(&Arc::downgrade(&session)));
    let _next = session.open_stream(target().into_location()).await.unwrap();
    assert_eq!(peer.frame().await.cmd, Command::Psh);
    peer.opened(2).await;
}
