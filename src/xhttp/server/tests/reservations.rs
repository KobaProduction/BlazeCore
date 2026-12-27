use super::*;
type Posts = tokio::task::JoinSet<StatusCode>;
type Post = tokio::task::JoinHandle<StatusCode>;
fn limited(size: usize) -> Arc<State> {
    let mut state = service();
    {
        let state = Arc::get_mut(&mut state).unwrap();
        state.config.sc_max_buffered_posts = 4;
        state.config.limits.max_session_buffered_bytes = Some(size);
    }
    state
}
fn make(sequence: i32, len: usize) -> Request<()> {
    Request::post(format!("http://localhost/t/a/{sequence}"))
        .header("referer", format!("/?x_padding={}", "X".repeat(100)))
        .header("content-length", len)
        .body(())
        .unwrap()
}
fn start(state: &Arc<State>, posts: &mut Posts, sequence: i32, len: usize) -> Writer {
    let post = make(sequence, len);
    let (writer, body) = pipe(Memory::new(state.memory.clone(), Some(1024)));
    let state = state.clone();
    posts.spawn(async move { state.handle(post, body).await.status() });
    writer
}
async fn flush(writer: &mut Writer) {
    tokio::time::timeout(Duration::from_secs(1), writer.flush())
        .await
        .unwrap()
        .unwrap();
}
async fn reserved_predecessors(attach_late: bool) {
    let state = limited(64);
    let session = state.session("a").unwrap();
    let reader = (!attach_late).then(|| session.claim_download().unwrap().0);
    let mut writers = Vec::new();
    let mut posts = tokio::task::JoinSet::new();
    for sequence in 0..4 {
        writers.push(start(&state, &mut posts, sequence, 16));
        tokio::task::yield_now().await;
    }
    let mut last = writers.pop().unwrap();
    last.write_all(&[3; 16]).await.unwrap();
    let download = admit(&state, &mut last, attach_late).await;
    for (sequence, writer) in writers.iter_mut().enumerate() {
        writer.write_all(&[sequence as u8; 16]).await.unwrap();
        writer.shutdown().await.unwrap();
    }
    last.shutdown().await.unwrap();
    assert_reserved_predecessor_delivery(reader, download, posts).await;
}
async fn admit(state: &Arc<State>, last: &mut Writer, attach_late: bool) -> Option<Response<Body>> {
    let mut admitted = Box::pin(last.flush());
    let download = if attach_late {
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut admitted)
                .await
                .is_err(),
            "detached sessions keep predecessor headroom"
        );
        Some(request(state, "GET", "a", b"").await)
    } else {
        None
    };
    tokio::time::timeout(Duration::from_secs(1), admitted)
        .await
        .expect("reserved predecessors must not hold back the successor body")
        .unwrap();
    download
}
async fn assert_reserved_predecessor_delivery(
    mut reader: Option<Reader>,
    download: Option<Response<Body>>,
    mut posts: tokio::task::JoinSet<StatusCode>,
) {
    let mut data = Vec::new();
    tokio::time::timeout(Duration::from_secs(1), async {
        if let Some(reader) = reader.as_mut() {
            data.resize(64, 0);
            reader.read_exact(&mut data).await.unwrap();
        } else {
            let mut body = download.unwrap().into_body();
            while data.len() < 64 {
                data.extend(body.frame().await.unwrap().unwrap().into_data().unwrap());
            }
        }
        while let Some(status) = posts.join_next().await {
            assert_eq!(status.unwrap(), StatusCode::OK);
        }
    })
    .await
    .unwrap();
    assert_eq!(data, [[0u8; 16], [1; 16], [2; 16], [3; 16]].concat());
}

pub(super) async fn successors() {
    reserved_predecessors(false).await;
}

pub(super) async fn attachment() {
    reserved_predecessors(true).await;
}

async fn assert_woken(writer: &mut Writer) {
    tokio::time::timeout(Duration::from_secs(1), writer.flush())
        .await
        .expect("reserving the missing predecessor must wake admission")
        .unwrap();
}
pub(super) async fn wake() {
    let state = limited(24);
    let session = state.session("a").unwrap();
    let (_reader, _permit) = session.claim_download().unwrap();
    let mut posts = tokio::task::JoinSet::new();
    let mut writers = Vec::new();
    for sequence in [1, 2, 0] {
        let mut writer = start(&state, &mut posts, sequence, 8);
        check_blocked(&mut writer, sequence).await;
        writers.push(writer);
    }
    assert_woken(&mut writers[1]).await;
    assert_eq!(session.state.lock().reserved.len(), 3);
    posts.abort_all();
    while posts.join_next().await.is_some() {}
    assert!(session.state.lock().reserved.is_empty());
    assert!(session.memory.reserve_packet(24, 0).is_some());
}
async fn check_blocked(writer: &mut Writer, sequence: i32) {
    if sequence == 2 {
        assert!(
            tokio::time::timeout(Duration::from_millis(10), writer.flush())
                .await
                .is_err()
        );
    } else {
        flush(writer).await;
    }
}
pub(super) async fn cancel() {
    for close_session in [false, true] {
        duplicate_case(close_session).await;
    }
}
async fn duplicate_case(close_session: bool) {
    let state = duplicate_service();
    let session = state.session("a").unwrap();
    let mut posts = Vec::new();
    let mut writers = Vec::new();
    for _ in 0..2 {
        let (mut writer, post) = spawn_post(state.clone());
        posts.push(post);
        flush(&mut writer).await;
        writers.push(writer);
    }
    assert_eq!(session.state.lock().reserved.get(&0), Some(&2));
    cancel_first(posts.pop().unwrap(), &session).await;
    cancel_second(posts.pop().unwrap(), &state, close_session).await;
    assert!(session.state.lock().reserved.is_empty());
    assert!(session.state.lock().receiving.is_empty());
    assert!(session.memory.reserve_packet(64, 0).is_some());
}
fn duplicate_service() -> Arc<State> {
    let mut state = service();
    Arc::get_mut(&mut state)
        .unwrap()
        .config
        .limits
        .max_session_buffered_bytes = Some(64);
    state
}
fn spawn_post(state: Arc<State>) -> (Writer, Post) {
    let post = make(0, 16);
    let (writer, body) = pipe(Memory::new(state.memory.clone(), Some(1024)));
    let post = tokio::spawn(async move { state.handle(post, body).await.status() });
    (writer, post)
}
async fn cancel_first(first: Post, session: &Session) {
    first.abort();
    assert!(first.await.is_err());
    assert_eq!(session.state.lock().reserved.get(&0), Some(&1));
    assert_eq!(session.state.lock().receiving.get(&0), Some(&1));
    assert!(session.memory.reserve_packet(48, 0).is_some());
}
async fn cancel_second(second: Post, state: &State, close_session: bool) {
    if close_session {
        state.close("a");
        assert_eq!(second.await.unwrap(), StatusCode::SERVICE_UNAVAILABLE);
    } else {
        second.abort();
        assert!(second.await.is_err());
    }
}
use std::{
    future::Future,
    sync::atomic::{AtomicUsize, Ordering},
    task::Context,
};

struct ReleaseObserver {
    session: Arc<Session>,
    reserved: AtomicUsize,
}
impl futures::task::ArcWake for ReleaseObserver {
    fn wake_by_ref(observer: &Arc<Self>) {
        observer.reserved.store(
            observer
                .session
                .state
                .lock()
                .reserved
                .get(&0)
                .copied()
                .unwrap_or(0),
            Ordering::SeqCst,
        );
    }
}
pub(super) async fn markers() {
    for buffered in [false, true] {
        let state = service();
        let session = state.session("a").unwrap();
        let (mut writer, post) = spawn_post(state);
        if buffered {
            writer.write_all(b"partial").await.unwrap();
        }
        flush(&mut writer).await;
        assert_eq!(session.state.lock().reserved.get(&0), Some(&1));
        observe(session, post).await;
    }
}
async fn observe(session: Arc<Session>, post: Post) {
    let observer = Arc::new(ReleaseObserver {
        session: session.clone(),
        reserved: AtomicUsize::new(usize::MAX),
    });
    let mut released = Box::pin(session.memory.packet_space_released());
    {
        // Inspect state synchronously inside the byte-release wakeup.
        let waker = futures::task::waker_ref(&observer);
        let mut cx = Context::from_waker(&waker);
        assert!(released.as_mut().poll(&mut cx).is_pending());
    }
    post.abort();
    assert!(post.await.is_err());
    assert_eq!(observer.reserved.load(Ordering::SeqCst), 0);
}
pub(super) async fn duplicate() {
    let state = service();
    let session = state.session("a").unwrap();
    let (mut reader, _permit) = session.claim_download().unwrap();
    for sequence in 0..4 {
        assert_eq!(
            request(&state, "POST", &format!("a/{sequence}"), b"12345678")
                .await
                .status(),
            StatusCode::OK
        );
    }
    join_duplicates(&state, &mut reader).await;
}
async fn join_duplicates(state: &Arc<State>, reader: &mut Reader) {
    let later = request(state, "POST", "a/5", b"BBBBBBBB");
    let duplicate_later = request(state, "POST", "a/5", b"BBBBBBBB");
    let next = request(state, "POST", "a/4", b"AAAAAAAA");
    tokio::task::yield_now().await;
    let duplicate_next = request(state, "POST", "a/4", b"AAAAAAAA");
    let mut bytes = [0; 48];
    tokio::time::timeout(Duration::from_secs(1), async {
        let read = reader.read_exact(&mut bytes);
        let responses = tokio::join!(later, duplicate_later, next, duplicate_next, read);
        let (later, duplicate_later, next, duplicate_next, read) = responses;
        read.unwrap();
        check_duplicates([later, duplicate_later, next, duplicate_next]);
    })
    .await
    .unwrap();
    assert_eq!(&bytes[32..], b"AAAAAAAABBBBBBBB");
}
fn check_duplicates(responses: [Response<Body>; 4]) {
    for response in responses {
        assert_eq!(response.status(), StatusCode::OK);
    }
}
pub(super) async fn idle() {
    let state = service();
    let (mut client, server) = tokio::io::duplex(8192);
    let task = tokio::spawn(state.clone().serve_h1(
        Box::new(server),
        tokio::time::Instant::now() + Duration::from_secs(4),
    ));
    get(&mut client).await;
    let mut header = [0; 4096];
    assert!(client.read(&mut header).await.unwrap() > 0);
    assert_eq!(state.admission.snapshot().active, 1);
    drop(client);
    let _ = tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(state.admission.snapshot().active, 0);
}
async fn get(client: &mut tokio::io::DuplexStream) {
    client
        .write_all(
            format!(
                "GET /t/a HTTP/1.1\r\nHost: localhost\r\nReferer: /?x_padding={}\r\n\r\n",
                "X".repeat(100),
            )
            .as_bytes(),
        )
        .await
        .unwrap();
}
pub(super) async fn drop_service() {
    let state = service();
    let first = request(&state, "POST", "", b"first").await;
    let second = request(&state, "POST", "", b"second").await;
    assert_eq!(first.status(), StatusCode::OK);
    assert_eq!(second.status(), StatusCode::OK);
    assert_eq!(
        request(&state, "POST", "", b"third").await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    drop(first);
    tokio::task::yield_now().await;
    assert_eq!(
        request(&state, "POST", "", b"third").await.status(),
        StatusCode::OK
    );
    drop(second);
    check_release(state).await;
}
async fn check_release(state: Arc<State>) {
    let memory = state.memory.clone();
    let weak = Arc::downgrade(&state);
    let upload = request(&state, "POST", "orphan", b"queued").await;
    drop(upload);
    drop(state);
    tokio::task::yield_now().await;
    assert!(weak.upgrade().is_none());
    assert_eq!(memory.snapshot().active, 0);
}

pub(super) async fn tokens() {
    let mut state = service();
    Arc::get_mut(&mut state).unwrap().config.matching_headers = [(
        "x-token".into(),
        crate::option_util::OneOrSome::Some(vec!["old".into(), "new".into()]),
    )]
    .into();
    for (value, status) in [
        ("old", StatusCode::OK),
        ("new", StatusCode::OK),
        ("other", StatusCode::NOT_FOUND),
    ] {
        let request = Request::options("http://localhost/t/")
            .header("x-token", value)
            .body(())
            .unwrap();
        let (_writer, body) = pipe(state.new_memory());
        assert_eq!(state.handle(request, body).await.status(), status);
    }
}
