use super::*;
use carrier::Carrier;
fn limited() -> Arc<State> {
    let mut state = service();
    Arc::get_mut(&mut state)
        .unwrap()
        .config
        .limits
        .max_requests_per_session = Some(4);
    state
}
fn check_refused(error: io::Error) {
    assert_eq!(
        error
            .get_ref()
            .and_then(|error| error.downcast_ref::<h2::Error>())
            .unwrap()
            .reason(),
        Some(h2::Reason::REFUSED_STREAM)
    );
}
pub(super) async fn fragmentation() {
    let size = crate::xhttp::stream::CHUNK + 7;
    let state = chunk_service(size);
    let session = state.session("a").unwrap();
    let (mut writer, post) = open_post(&state, "a/1");
    for index in 0..size {
        writer.write_all(&[(index % 251) as u8]).await.unwrap();
    }
    writer.shutdown().await.unwrap();
    assert_eq!(post.await.unwrap(), StatusCode::OK);
    check_fragments(&session, size);
    assert_eq!(state.memory.snapshot().active, size);
    state.close("a");
    assert_eq!(state.memory.snapshot().active, 0);
    assert_eq!(session.packet_requests.snapshot().active, 0);
}
fn chunk_service(size: usize) -> Arc<State> {
    let mut state = service();
    let inner = Arc::get_mut(&mut state).unwrap();
    inner.config.sc_max_each_post_bytes = crate::config::xhttp::XhttpRange::Number(size as i64);
    inner.config.limits.max_buffered_bytes = Some(size);
    inner.config.limits.max_session_buffered_bytes = Some(2 * size);
    inner.memory = Arc::new(Budget::new(Some(size)));
    inner.config.validate().unwrap();
    state
}
fn check_fragments(session: &Session, size: usize) {
    let inner = session.state.lock();
    let packet = inner.pending.get(&1).unwrap();
    assert_eq!(packet.len(), 2);
    assert!(
        packet
            .iter()
            .flat_map(|chunk| chunk.iter())
            .copied()
            .eq((0..size).map(|index| (index % 251) as u8))
    );
    assert!(inner.receiving.is_empty());
    assert!(inner.reserved.is_empty());
}
pub(super) async fn window() {
    let mut state = service();
    Arc::get_mut(&mut state)
        .unwrap()
        .config
        .sc_max_buffered_posts = 0;
    let mut reader = attached_reader(&state, "a");
    let posts = reversed(&state).await;
    let mut data = [0; 31];
    tokio::time::timeout(Duration::from_secs(1), reader.read_exact(&mut data))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(data, std::array::from_fn(|index| index as u8));
    for post in posts {
        assert_eq!(post.await.unwrap(), StatusCode::OK);
    }
}
async fn reversed(state: &Arc<State>) -> Vec<tokio::task::JoinHandle<StatusCode>> {
    let mut posts = Vec::new();
    for sequence in (0..=30).rev() {
        let state = state.clone();
        posts.push(tokio::spawn(async move {
            request(&state, "POST", &format!("a/{sequence}"), &[sequence])
                .await
                .status()
        }));
        tokio::task::yield_now().await;
        if sequence == 30 {
            assert!(!posts[0].is_finished());
        }
    }
    posts
}
pub(super) async fn expiry() {
    let state = inactivity_service(64);
    let _reader = attached_reader(&state, "a");
    let session = state.session("a").unwrap();
    let mut post = Box::pin(request(&state, "POST", "a/18446744073709551615", b""));
    assert!(futures::poll!(&mut post).is_pending());
    assert!(session.state.lock().reserved.is_empty());
    assert!(session.memory.reserve_packet(64, 0).is_some());
    tokio::time::advance(Duration::from_secs(10)).await;
    assert_eq!(post.await.status(), StatusCode::REQUEST_TIMEOUT);
    assert!(session.state.lock().receiving.is_empty());
    assert_eq!(session.packet_requests.snapshot().active, 0);
}

pub(super) async fn duplicates() {
    let state = limited();
    let _reader = attached_reader(&state, "a");
    let session = state.session("a").unwrap();
    let mut duplicates = Vec::new();
    for _ in 0..3 {
        duplicates.push(PacketRequest::new(session.clone(), 100).unwrap());
    }
    assert_eq!(session.state.lock().receiving[&100], 3);
    assert_eq!(session.packet_requests.snapshot().active, 3);
    check_full(&session);
    let head = PacketRequest::new(session.clone(), 0).unwrap();
    assert_eq!(session.head_request.snapshot().active, 1);
    drop(head);
    drop(duplicates);
    assert_eq!(session.packet_requests.snapshot().active, 0);
    assert_eq!(session.head_request.snapshot().active, 0);
}
fn check_full(session: &Arc<Session>) {
    assert!(matches!(
        PacketRequest::new(session.clone(), 1),
        Err(Rejection::Full)
    ));
    assert!(matches!(
        PacketRequest::new(session.clone(), 100),
        Err(Rejection::Full)
    ));
}
pub(super) async fn aggregate() {
    tokio::time::timeout(Duration::from_secs(5), one_request())
        .await
        .unwrap();
}
fn make(path: &str) -> Request<Body> {
    Request::get(format!("https://localhost/t/{path}"))
        .header("referer", format!("/?x_padding={}", "X".repeat(100)))
        .body(Body::Empty)
        .unwrap()
}
async fn one_request() {
    let mut state = service();
    Arc::get_mut(&mut state).unwrap().requests = Arc::new(Budget::new(Some(1)));
    let (carrier, _server, _endpoint) = streaming_carrier(state.clone(), XhttpVersion::H2).await;
    let tasks = Tasks::new();
    let memory = Memory::new(Arc::new(Budget::new(Some(1024))), Some(1024));
    let first = carrier
        .request(make("a"), memory.clone(), &tasks, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::OK);
    assert_eq!(state.requests.snapshot().active, 1);
    refuse(&carrier, &tasks, &memory, &state).await;
    let next = carrier.request(make("b"), memory, &tasks, Duration::from_secs(2));
    let second = next.await.unwrap();
    assert_eq!(second.status(), StatusCode::OK);
    assert_eq!(state.requests.snapshot().peak, 1);
    state.close("b");
}
async fn refuse(carrier: &Arc<Carrier>, tasks: &Tasks, memory: &Memory, state: &Arc<State>) {
    let error = carrier
        .request(make("b"), memory.clone(), tasks, Duration::from_secs(2))
        .await
        .err()
        .unwrap();
    check_refused(error);
    assert!(!state.sessions.lock().contains_key("b"));
    assert!(!state.session("a").unwrap().cancel.is_cancelled());
    state.close("a");
    while state.requests.snapshot().active != 0 {
        tokio::task::yield_now().await;
    }
}
pub(super) async fn cancellation() {
    let state = inactivity_service(64);
    let _inner = attached_reader(&state, "a");
    let session = state.session("a").unwrap();
    let held = session.memory.reserve_packet(64, 0).unwrap();
    let (reader, pumping) = deferred(&state);
    let req = buffered_request();
    let mut post = Box::pin(state.handle(req, reader));
    assert!(futures::poll!(&mut post).is_pending());
    tokio::task::yield_now().await;
    assert!(!pumping.is_finished());
    assert_eq!(state.memory.snapshot().active, 0);
    assert_eq!(session.packet_requests.snapshot().active, 1);
    drop(post);
    assert!(!pumping.await.unwrap());
    assert_eq!(session.packet_requests.snapshot().active, 0);
    assert!(session.state.lock().receiving.is_empty());
    drop(held);
}
fn deferred(state: &State) -> (Reader, tokio::task::JoinHandle<bool>) {
    let (mut writer, mut reader) = pipe(state.new_memory());
    let ready = reader.defer();
    let pumping = tokio::spawn(async move {
        if ready.await.is_ok() {
            writer.write_all(b"not admitted").await.unwrap();
            true
        } else {
            false
        }
    });
    (reader, pumping)
}
fn buffered_request() -> Request<()> {
    Request::post("http://localhost/t/a/0")
        .header("referer", format!("/?x_padding={}", "X".repeat(100)))
        .header("content-length", 12)
        .body(())
        .unwrap()
}
pub(super) async fn across() {
    for version in [XhttpVersion::H1, XhttpVersion::H2, XhttpVersion::H3] {
        tokio::time::timeout(Duration::from_secs(5), across_case(version))
            .await
            .unwrap_or_else(|error| panic!("{version:?}: {error}"));
    }
}
async fn across_case(version: XhttpVersion) {
    let state = limited();
    let _reader = attached_reader(&state, "a");
    let session = state.session("a").unwrap();
    let mut servers = Vec::new();
    let mut posts = Vec::new();
    for count in 1..=4 {
        let (carrier, tasks, endpoint) = streaming_carrier(state.clone(), version).await;
        servers.push((tasks, endpoint));
        posts.push(tokio::spawn(post(carrier)));
        if count < 4 {
            while session.packet_requests.snapshot().active != count {
                tokio::task::yield_now().await;
            }
        }
    }
    check_posts(posts, version, &state, &session).await;
    check_empty(&session, &state);
}
async fn post(carrier: Arc<Carrier>) -> io::Result<StatusCode> {
    let tasks = Tasks::new();
    let request = Request::post("https://localhost/t/a/100")
        .header("referer", format!("/?x_padding={}", "X".repeat(100)))
        .header("content-length", 0)
        .body(Body::Empty)
        .unwrap();
    carrier
        .request(
            request,
            Memory::new(Arc::new(Budget::new(Some(1024))), Some(1024)),
            &tasks,
            Duration::from_secs(4),
        )
        .await
        .map(|response| response.status())
}
type Post = tokio::task::JoinHandle<io::Result<StatusCode>>;
async fn check_posts(
    mut posts: Vec<Post>,
    version: XhttpVersion,
    state: &State,
    session: &Session,
) {
    let rejected = posts.pop().unwrap().await.unwrap();
    if version == XhttpVersion::H2 {
        check_refused(rejected.unwrap_err());
        assert!(!session.cancel.is_cancelled());
        assert!(posts.iter().all(|post| !post.is_finished()));
        state.close("a");
    } else {
        assert_eq!(rejected.unwrap(), StatusCode::SERVICE_UNAVAILABLE);
    }
    for post in posts {
        assert_eq!(
            post.await.unwrap().unwrap(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }
}
fn check_empty(session: &Session, state: &State) {
    assert_eq!(session.packet_requests.snapshot().active, 0);
    assert_eq!(session.head_request.snapshot().active, 0);
    assert!(session.state.lock().receiving.is_empty());
    assert!(session.state.lock().reserved.is_empty());
    assert_eq!(state.memory.snapshot().active, 0);
    assert_eq!(state.admission.snapshot().active, 0);
}
pub(super) async fn timeout() {
    for version in [XhttpVersion::H1, XhttpVersion::H2, XhttpVersion::H3] {
        tokio::time::timeout(Duration::from_secs(5), timeout_case(version))
            .await
            .unwrap_or_else(|error| panic!("{version:?}: {error}"));
    }
}
async fn timeout_case(version: XhttpVersion) {
    let mut state = service();
    let limits = &mut Arc::get_mut(&mut state).unwrap().config.limits;
    limits.packet_timeout_secs = 1;
    limits.max_requests_per_connection = 1;
    let _reader = attached_reader(&state, "a");
    let (carrier, _server, _endpoint) = streaming_carrier(state, version).await;
    let tasks = Tasks::new();
    for (suffix, status) in [
        ("a/30", StatusCode::REQUEST_TIMEOUT),
        ("b/0", StatusCode::OK),
    ] {
        check_status(&carrier, &tasks, suffix, status).await;
    }
}
async fn check_status(carrier: &Arc<Carrier>, tasks: &Tasks, suffix: &str, status: StatusCode) {
    let request = Request::post(format!("https://localhost/t/{suffix}"))
        .header("referer", format!("/?x_padding={}", "X".repeat(100)))
        .header("content-length", 0)
        .body(Body::Empty)
        .unwrap();
    let response = carrier
        .request(
            request,
            Memory::new(Arc::new(Budget::new(Some(1024))), Some(1024)),
            tasks,
            Duration::from_secs(3),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), status);
    assert_eq!(response.into_body().read(&mut [0]).await.unwrap(), 0);
}
