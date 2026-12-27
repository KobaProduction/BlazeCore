use super::*;
use crate::control::flows::{FlowContext, FlowInfo};
use crate::control::runtime::ControlService;
use futures::FutureExt;

#[tokio::test]
async fn connection_notes_reach_http_and_websocket_snapshots() {
    tokio::time::timeout(Duration::from_secs(3), async {
        for enabled in [false, true] {
            check_notes(enabled).await;
        }
    })
    .await
    .unwrap();
}
use crate::control::connection_notes::Phase;
use crate::control::flows::FlowGuard;
use crate::control::runtime::ControlRuntime;
type Socket = hyper_tungstenite::WebSocketStream<tokio::io::DuplexStream>;
fn state(service: &ControlService, permits: usize) -> (watch::Sender<Sample>, Arc<ApiState>) {
    let (sender, samples) = watch::channel(Sample::initial());
    let state = Arc::new(ApiState {
        management: None,
        runtime: service.runtime.clone(),
        samples,
        tasks: Default::default(),
        cancel: CancellationToken::new(),
        snapshots: Arc::new(tokio::sync::Semaphore::new(permits)),
    });
    (sender, state)
}
fn notes_service(enabled: bool) -> ControlService {
    let config = crate::config::ControlConfig {
        listeners: vec![
            serde_json::from_value(serde_json::json!({
                "clash_api_address":"127.0.0.1:0","secret":"test","connection_notes":enabled
            }))
            .unwrap(),
        ],
        ..Default::default()
    };
    ControlService::new(config).unwrap()
}
fn context(service: &ControlService) -> FlowContext {
    FlowContext {
        registry: service.runtime.flows.clone(),
        generation: 1,
        inbound: "test".into(),
        scope: "root".into(),
        protocol: "Socks5".into(),
    }
}
fn register(context: &FlowContext) -> FlowGuard {
    let notes = context.registry.start_notes();
    if let Some(notes) = &notes {
        notes.event(Phase::Routing, format_args!("fixture route"));
    }
    context.register(
        "tcp",
        &crate::address::NetLocation::from_str("fixture.test:443", None)
            .unwrap()
            .into(),
        vec!["DIRECT".into()],
        "all",
        FlowInfo {
            notes,
            ..Default::default()
        },
    )
}
async fn first(state: &ApiState, enabled: bool) -> serde_json::Value {
    let http: serde_json::Value =
        serde_json::from_slice(&connections(state).await.unwrap()).unwrap();
    assert_eq!(http["connections"][0].get("notes").is_some(), enabled);
    if enabled {
        assert_eq!(http["connections"][0]["notes"][0]["text"], "fixture route");
    }
    http
}
async fn pair(size: usize) -> (Socket, Socket) {
    let (client, server) = tokio::io::duplex(size);
    let server = hyper_tungstenite::WebSocketStream::from_raw_socket(
        server,
        hyper_tungstenite::tungstenite::protocol::Role::Server,
        None,
    )
    .await;
    let client = hyper_tungstenite::WebSocketStream::from_raw_socket(
        client,
        hyper_tungstenite::tungstenite::protocol::Role::Client,
        None,
    )
    .await;
    (client, server)
}
fn run(state: Arc<ApiState>, server: Socket, kind: &str) -> impl std::future::Future<Output = ()> {
    let runtime = state.runtime.clone();
    serve_websocket(
        state,
        server,
        Subscription::parse(kind, &HashMap::new()).unwrap(),
        runtime.subscribers.clone().try_acquire_owned().unwrap(),
        Arc::new(runtime.connections.clone().try_acquire_owned().unwrap()),
    )
}
async fn check_notes(enabled: bool) {
    let mut service = notes_service(enabled);
    let (sender, state) = state(&service, 2);
    let context = context(&service);
    let guard = register(&context);
    let http = first(&state, enabled).await;
    let (mut client, server) = pair(65536).await;
    let stream = run(state.clone(), server, "connections");
    let task = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(stream));
    let first = client.next().await.unwrap().unwrap().into_data();
    let snapshot: serde_json::Value = serde_json::from_slice(&first).unwrap();
    assert_eq!(snapshot, http);
    update(&mut client, &sender, &context, &guard, enabled).await;
    drop(guard);
    close(&mut client, &sender, &context).await;
    state.cancel.cancel();
    task.await.unwrap();
    service.shutdown().await;
}
async fn update(
    client: &mut Socket,
    sender: &watch::Sender<Sample>,
    context: &FlowContext,
    guard: &FlowGuard,
    enabled: bool,
) {
    if let Some(notes) = &guard.entry.notes {
        notes.event(Phase::Setup, format_args!("outbound ready"));
    }
    let sample = SerializedConnections::new(context.registry.snapshot(0));
    let updated = sample.bytes.as_ref().unwrap().clone();
    sender.send_replace(Sample {
        sequence: sample.sequence,
        connections: sample.bytes,
        ..Sample::initial()
    });
    assert_eq!(
        client.next().await.unwrap().unwrap().into_data().as_ref(),
        updated.as_ref()
    );
    if enabled {
        let updated: serde_json::Value = serde_json::from_slice(&updated).unwrap();
        assert_eq!(updated["connections"][0]["notes"][1]["phase"], "setup");
    }
}
async fn close(client: &mut Socket, sender: &watch::Sender<Sample>, context: &FlowContext) {
    let sample = SerializedConnections::new(context.registry.snapshot(0));
    sender.send_replace(Sample {
        sequence: sample.sequence,
        connections: sample.bytes,
        ..Sample::initial()
    });
    let closed = client.next().await.unwrap().unwrap().into_data();
    let closed: serde_json::Value = serde_json::from_slice(&closed).unwrap();
    assert_eq!(closed["connections"], json!([]));
}
#[tokio::test(start_paused = true)]
async fn websocket_write_deadline_releases_subscription_and_connection() {
    let service = ControlService::new(Default::default()).unwrap();
    let runtime = service.runtime.clone();
    let subscriptions = runtime.subscribers.available_permits();
    let connections = runtime.connections.available_permits();
    let (_sender, state) = state(&service, 2);
    let (_client, server) = tokio::io::duplex(1);
    let server = hyper_tungstenite::WebSocketStream::from_raw_socket(
        server,
        hyper_tungstenite::tungstenite::protocol::Role::Server,
        None,
    )
    .await;
    let task = run(state, server, "memory");
    check_deadline(task, &runtime, subscriptions, connections).await;
}
async fn check_deadline(
    task: impl std::future::Future<Output = ()>,
    runtime: &ControlRuntime,
    subscriptions: usize,
    connections: usize,
) {
    tokio::pin!(task);
    assert!(task.as_mut().now_or_never().is_none());
    assert_eq!(runtime.subscribers.available_permits(), subscriptions - 1);
    assert_eq!(runtime.connections.available_permits(), connections - 1);
    tokio::time::advance(Duration::from_millis(4999)).await;
    assert!(task.as_mut().now_or_never().is_none());
    tokio::time::advance(Duration::from_millis(1)).await;
    assert!(task.as_mut().now_or_never().is_none());
    tokio::time::advance(Duration::from_millis(250)).await;
    assert!(task.as_mut().now_or_never().is_some());
    assert_eq!(runtime.subscribers.available_permits(), subscriptions);
    assert_eq!(runtime.connections.available_permits(), connections);
}

#[tokio::test(start_paused = true)]
async fn http_write_deadline_releases_subscription_and_cancels_connection() {
    let service = ControlService::new(Default::default()).unwrap();
    let runtime = service.runtime.clone();
    let subscriptions = runtime.subscribers.available_permits();
    let (samples_sender, state) = state(&service, 2);
    let (sender, receiver) = mpsc::channel(1);
    let connection = CancellationToken::new();
    let task = memory_stream(state, sender, connection.clone());
    tokio::pin!(task);
    assert!(task.as_mut().now_or_never().is_none());
    assert_eq!(receiver.len(), 1);
    samples_sender.send_replace(Sample::initial());
    assert!(task.as_mut().now_or_never().is_none());
    assert_eq!(runtime.subscribers.available_permits(), subscriptions - 1);
    assert_http_timeout(task.as_mut(), &connection).await;
    assert_eq!(runtime.subscribers.available_permits(), subscriptions);
    assert!(connection.is_cancelled());
}

fn memory_stream(
    state: Arc<ApiState>,
    sender: mpsc::Sender<Result<hyper::body::Frame<Bytes>, io::Error>>,
    connection: CancellationToken,
) -> impl std::future::Future<Output = ()> {
    let runtime = state.runtime.clone();
    http(
        state,
        sender,
        Subscription::parse("memory", &HashMap::new()).unwrap(),
        connection,
        runtime.subscribers.clone().try_acquire_owned().unwrap(),
    )
}

async fn assert_http_timeout(
    mut task: std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
    connection: &CancellationToken,
) {
    tokio::time::advance(Duration::from_millis(4999)).await;
    assert!(task.as_mut().now_or_never().is_none());
    assert!(!connection.is_cancelled());
    tokio::time::advance(Duration::from_millis(1)).await;
    assert!(task.as_mut().now_or_never().is_some());
}

#[tokio::test]
async fn oversized_snapshot_closes_websocket_with_size_reason() {
    let error = json_bytes(&"x".repeat(32 * 1024 * 1024)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::FileTooLarge);

    tokio::time::timeout(Duration::from_secs(3), oversized(error))
        .await
        .unwrap();
}
async fn oversized(error: io::Error) {
    let service = ControlService::new(Default::default()).unwrap();
    let (sender, state) = state(&service, 2);
    let (mut client, server) = pair(4096).await;
    let task =
        tokio_util::task::AbortOnDropHandle::new(tokio::spawn(run(state, server, "connections")));
    assert!(client.next().await.unwrap().unwrap().is_text());
    sender.send_replace(Sample {
        sequence: u64::MAX,
        connections: Err(Arc::new(error)),
        ..Sample::initial()
    });
    let Message::Close(Some(frame)) = client.next().await.unwrap().unwrap() else {
        panic!("expected a close frame")
    };
    assert_eq!(frame.code, CloseCode::Size);
    assert_eq!(frame.reason, "response exceeds 32 MiB");
    task.await.unwrap();
}

#[tokio::test]
async fn cancelled_first_snapshot_stays_immediate() {
    let service = ControlService::new(Default::default()).unwrap();
    let (_sender, state) = state(&service, 0);
    let mut source = Source::new(
        &state,
        Subscription::parse("connections", &HashMap::new()).unwrap(),
    );
    assert!(source.next().now_or_never().is_none());
    state.snapshots.add_permits(1);
    let bytes = tokio::time::timeout(Duration::from_millis(500), source.next())
        .await
        .unwrap()
        .unwrap();
    let snapshot: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(snapshot["connections"], json!([]));
    assert!(source.last_sequence > 0);
}

fn older_sample(service: &ControlService) -> crate::control::flows::ConnectionsSnapshot {
    let guard = context(service).register(
        "tcp",
        &crate::address::NetLocation::from_str("example.com:80", None)
            .unwrap()
            .into(),
        Vec::new(),
        "all",
        FlowInfo::default(),
    );
    guard.entry.counters.upload(10);
    let older = service.runtime.flows.snapshot(0);
    guard.entry.counters.upload(20);
    drop(guard);
    older
}
#[tokio::test]
async fn initial_snapshot_fences_an_older_shared_snapshot_published_later() {
    let service = ControlService::new(Default::default()).unwrap();
    let (sender, state) = state(&service, 2);
    let mut source = Source::new(
        &state,
        Subscription::parse("connections", &HashMap::new()).unwrap(),
    );
    let older = older_sample(&service);

    let first: serde_json::Value = serde_json::from_slice(&source.next().await.unwrap()).unwrap();
    assert_eq!(first["uploadTotal"], 30);
    assert_eq!(first["connections"], json!([]));
    assert!(first.get("sequence").is_none());

    let second = after_older(&state, &sender, &mut source, older).await;
    assert_eq!(first, second);
}

async fn after_older(
    state: &ApiState,
    sender: &watch::Sender<Sample>,
    source: &mut Source,
    older: crate::control::flows::ConnectionsSnapshot,
) -> serde_json::Value {
    // Hold serialization/publication of the shared sample until after the first frame.
    let older = SerializedConnections::new(older);
    sender.send_replace(Sample {
        sequence: older.sequence,
        connections: older.bytes,
        ..Sample::initial()
    });
    let next = source.next();
    tokio::pin!(next);
    assert!(next.as_mut().now_or_never().is_none());

    let newer = SerializedConnections::new(state.runtime.flows.snapshot(0));
    sender.send_replace(Sample {
        sequence: newer.sequence,
        connections: newer.bytes,
        ..Sample::initial()
    });
    serde_json::from_slice(&next.await.unwrap()).unwrap()
}
