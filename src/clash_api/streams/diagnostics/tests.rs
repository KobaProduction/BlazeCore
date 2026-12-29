use super::*;
mod isolation;
use crate::control::flows::{FlowContext, FlowGuard, FlowInfo, FlowRegistry};
use crate::control::tracked_stream::TrackedStream;
use crate::traffic::Registry;
use serde_json::Value;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

fn context() -> (FlowContext, Arc<Hub>) {
    let registry = Arc::new(FlowRegistry::default());
    let traffic = Arc::new(Registry::default());
    traffic.bind(17, "local", Some("subject-1".into()));
    registry.traffic.set(traffic.clone()).unwrap();
    let context = FlowContext {
        registry,
        generation: 17,
        inbound: "local".into(),
        protocol: "Shadowsocks".into(),
        scope: "root".into(),
    };
    (context, traffic.diagnostics.clone())
}

fn register(flow: &FlowContext) -> FlowGuard {
    let target = crate::address::NetLocation::from_str("fixture.test:443", None).unwrap();
    flow.register(
        "tcp",
        &target.into(),
        vec!["DIRECT".into()],
        "private-rule",
        FlowInfo {
            sniff_host: Some("example.test".into()),
            ..Default::default()
        },
    )
}

async fn read(feed: &mut Traffic) -> Value {
    let frame = tokio::time::timeout(std::time::Duration::from_secs(2), feed.next())
        .await
        .unwrap()
        .unwrap();
    serde_json::from_slice(&frame).unwrap()
}

async fn roundtrip(guard: FlowGuard) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut peer, _) = listener.accept().await.unwrap();
    let mut stream = TrackedStream::new(Box::new(client), guard);
    stream.write_all(b"private").await.unwrap();
    let mut request = [0; 7];
    peer.read_exact(&mut request).await.unwrap();
    assert_eq!(request, *b"private");
    peer.write_all(b"x").await.unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), b'x');
}

#[tokio::test]
async fn tcp_flow_has_one_trace_and_private_destinations() {
    let (flow, hub) = context();
    let mut plain = Traffic::new(&hub, &Query::new(), LevelFilter::Info).unwrap();
    let query = Query::from([("details".into(), "destination".into())]);
    let mut detail = Traffic::new(&hub, &query, LevelFilter::Trace).unwrap();
    let guard = register(&flow);
    let id = guard.entry.id.replace('-', "");
    roundtrip(guard).await;
    let route = read(&mut plain).await;
    assert!(!route.to_string().contains("fixture.test"));
    assert!(!route.to_string().contains("example.test"));
    assert_eq!(route["identity"]["subject_id"], "subject-1");
    assert_eq!(route["identity"]["device_id"], Value::Null);
    assert_eq!(route["generation"], 17);
    assert_eq!(read(&mut plain).await["data"]["event"], "flow_closed");
    check_detail(&mut detail, &id).await;
}

async fn check_detail(detail: &mut Traffic, id: &str) {
    let route = read(detail).await;
    assert_eq!(route["data"]["destination"]["sniff_host"], "example.test");
    assert_eq!(route["data"]["chain"][0], "DIRECT");
    assert_eq!(route["data"]["destination"]["process"], Value::Null);
    assert_ne!(route["span_id"], route["parent_span_id"]);
    assert_eq!(route["trace_id"], id);
    assert!(!route.to_string().contains("private-rule"));
    check_transfers(detail, id, &route["parent_span_id"]).await;
}

async fn check_transfers(detail: &mut Traffic, id: &str, parent: &Value) {
    loop {
        let next = read(detail).await;
        assert_eq!(next["trace_id"], id);
        assert!(!next.to_string().contains("private"));
        if next["data"]["event"] == "flow_closed" {
            assert_eq!(&next["span_id"], parent);
            assert_eq!(next["data"]["uplink_bytes"], 7);
            assert_eq!(next["data"]["downlink_bytes"], 1);
            break;
        }
        assert_eq!(next["data"]["event"], "transfer");
    }
}

#[tokio::test]
async fn filter_is_exact_and_disconnect_disables_sampling() {
    let (flow, hub) = context();
    assert!(!hub.enabled(Level::Info));
    let query = Query::from([("device_id".into(), "absent".into())]);
    let mut feed = Traffic::new(&hub, &query, LevelFilter::Trace).unwrap();
    drop(register(&flow));
    assert!(matches!(
        feed.feed.rx.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Empty)
    ));
    assert!(hub.sampling());
    drop(feed);
    assert!(!hub.enabled(Level::Info));
    assert!(!hub.sampling());
    let invalid = Query::from([("deivce".into(), "x".into())]);
    assert!(Traffic::new(&hub, &invalid, LevelFilter::Trace).is_err());
}

#[tokio::test]
async fn lag_is_explicit_and_reader_recovers() {
    let (flow, hub) = context();
    let mut feed = Traffic::new(&hub, &Query::new(), LevelFilter::Warn).unwrap();
    assert!(!hub.enabled(Level::Info));
    assert!(hub.enabled(Level::Warn));
    let target = crate::address::NetLocation::from_str("fixture.test:443", None).unwrap();
    for _ in 0..513 {
        let attempt = crate::control::flows::attempt::Attempt::start(&flow, "udp", &target);
        attempt.fail(io::ErrorKind::TimedOut);
    }
    assert_eq!(read(&mut feed).await["skipped_before_filter"], 1);
    let failure = read(&mut feed).await;
    assert_eq!(failure["data"]["error_kind"], "TimedOut");
    assert_eq!(failure["severity_number"], 13);
}

#[test]
fn sampling_stays_bounded_for_long_lived_peers() {
    use crate::traffic::diagnostics::sampled;
    assert_eq!(
        (1..=16).filter(|n| sampled(*n)).collect::<Vec<_>>(),
        [1, 2, 3, 4, 8, 16]
    );
    assert!(sampled(1024 * 1025));
    assert!(!sampled(1024 * 1025 + 1));
}

#[test]
fn critical_records_carry_component_and_source() {
    let event = LogEvent {
        level: Level::Error,
        time: "now".into(),
        message: "runtime.failed".into(),
        critical: true,
        component: "blazecore::process",
        trace_id: None,
        span_id: None,
        line: Some(5),
    };
    let frame: Value = serde_json::from_slice(&core_frame(&event).unwrap()).unwrap();
    assert_eq!(frame["level"], "critical");
    assert_eq!(frame["severity_number"], 21);
    assert_eq!(frame["component"], "blazecore::process");
}
