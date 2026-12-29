use super::*;
use std::time::Instant;

fn subscriber(hub: &Arc<Hub>, tag: &str, level: LevelFilter) -> Traffic {
    let query = Query::from([("inbound_tag".into(), tag.into())]);
    Traffic::new(hub, &query, level).unwrap()
}

#[tokio::test]
async fn busy_trace_cannot_displace_another_readers_events() {
    let (flow, hub) = context();
    let mut other = flow.clone();
    other.inbound = "other".into();
    let mut slow = subscriber(&hub, "local", LevelFilter::Trace);
    let mut quiet = subscriber(&hub, "other", LevelFilter::Info);
    drop(register(&other));
    for _ in 0..1024 {
        let guard = register(&flow);
        guard.entry.counters.upload(1);
    }
    assert_eq!(read(&mut quiet).await["data"]["event"], "route_selected");
    assert_eq!(read(&mut quiet).await["data"]["event"], "flow_closed");
    assert_eq!(read(&mut slow).await["skipped"], 2560);
}

#[test]
fn first_trace_subscription_observes_concurrent_uploads_on_live_flow() {
    let (flow, hub) = context();
    let _base = subscriber(&hub, "local", LevelFilter::Info);
    let guard = register(&flow);
    let counters = &guard.entry.counters;
    counters.upload(1);
    let start = std::sync::Barrier::new(2);
    let mut trace = std::thread::scope(|scope| {
        let writer = scope.spawn(|| {
            start.wait();
            for _ in 0..1024 {
                counters.upload(1);
            }
        });
        start.wait();
        let trace = subscriber(&hub, "local", LevelFilter::Trace);
        writer.join().unwrap();
        trace
    });
    counters.upload(1);
    assert!(trace.feed.rx.try_recv().is_ok());
}

#[tokio::test]
async fn subscriptions_refresh_per_flow_interest() {
    let (flow, hub) = context();
    let _base = subscriber(&hub, "local", LevelFilter::Info);
    let guard = register(&flow);
    let mut other = subscriber(&hub, "other", LevelFilter::Trace);
    guard.entry.counters.upload(7);
    let mut active = subscriber(&hub, "local", LevelFilter::Trace);
    guard.entry.counters.upload(13);
    let event = read(&mut active).await;
    assert_eq!(event["data"]["sequence"], 1);
    assert_eq!(event["data"]["uplink_bytes"], 13);
    drop(active);
    guard.entry.counters.upload(23);
    assert!(other.feed.rx.try_recv().is_err());
    let mut again = subscriber(&hub, "local", LevelFilter::Trace);
    guard.entry.counters.upload(27);
    assert_eq!(read(&mut again).await["data"]["sequence"], 2);
}

#[tokio::test]
async fn destination_collection_requires_a_matching_subscriber() {
    let (flow, hub) = context();
    let mut plain = subscriber(&hub, "local", LevelFilter::Info);
    let query = Query::from([
        ("inbound_tag".into(), "unrelated".into()),
        ("details".into(), "destination".into()),
    ]);
    let _other = Traffic::new(&hub, &query, LevelFilter::Info).unwrap();
    drop(register(&flow));
    let event = plain.feed.rx.try_recv().unwrap();
    assert!(matches!(
        event.data,
        Data::RouteSelected {
            destination: None,
            ..
        }
    ));
}

fn measure(flow: &FlowContext) -> u128 {
    let guard = register(flow);
    let counters = &guard.entry.counters;
    let start = Instant::now();
    for _ in 0..1_000_000 {
        std::hint::black_box(counters).upload(1024);
    }
    let elapsed = start.elapsed().as_micros();
    assert_eq!(counters.totals().0, 1_024_000_000);
    elapsed
}

#[test]
fn compare_counter_paths() {
    let (flow, hub) = context();
    let off = measure(&flow);
    let _other = subscriber(&hub, "other", LevelFilter::Trace);
    let unrelated = measure(&flow);
    let _info = subscriber(&hub, "local", LevelFilter::Info);
    let info = measure(&flow);
    let _trace = subscriber(&hub, "local", LevelFilter::Trace);
    let trace = measure(&flow);
    eprintln!(
        "one million counter updates (us) off={off} unrelated={unrelated} info={info} trace={trace}"
    );
}
