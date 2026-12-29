use super::query::{Basis, Group, Query};
use super::*;

#[test]
fn speed_needs_two_recent_samples() {
    let now = Instant::now();
    let mut rate = Rate::default();
    assert!(rate.update(2, 4, now).is_none());
    assert!(
        rate.update(4, 8, now + Duration::from_millis(100))
            .is_none()
    );
    let speed = rate.update(12, 44, now + Duration::from_secs(2)).unwrap();
    assert_eq!(speed.uplink_bytes_per_second, 5);
    assert_eq!(speed.downlink_bytes_per_second, 20);
    assert!(rate.update(13, 45, now + Duration::from_secs(33)).is_none());
}

fn stream(subject: &str, tag: &str, server: Option<&str>) -> Dimensions {
    Dimensions {
        subject_id: Some(subject.into()),
        inbound_tag: Some(tag.into()),
        server_id: server.map(str::to_owned),
        ..Default::default()
    }
}

fn mixed_registry() -> Registry {
    let registry = Registry::default();
    registry
        .counters(stream("a", "one", None))
        .unwrap()
        .record(12, 1);
    registry
        .counters(stream("b", "two", None))
        .unwrap()
        .record(2, 4);
    registry
        .counters(stream("a", "wg", Some("edge")))
        .unwrap()
        .record(7, 9);
    registry
}

#[test]
fn grouped_cursor_keeps_later_members_in_the_original_group() {
    let registry = mixed_registry();
    let mut q = Query {
        group_by: Group::Subject,
        limit: Some(1),
        ..Default::default()
    };
    let first = registry.query(&q);
    let total = &first.rows[0].metrics;
    assert_eq!(total.byte_basis, Basis::Mixed);
    assert_eq!((total.uplink_bytes, total.downlink_bytes), (19, 10));
    assert!(total.active_connections.is_none());
    q.after = first.next_after.unwrap();
    let second = registry.query(&q);
    assert_eq!(second.rows[0].metrics.uplink_bytes, 2);
    assert_eq!(second.rows[0].metrics.active_connections, Some(0));
    assert_eq!(second.next_after, None);
}

#[test]
fn reconnect_and_saturation_never_reset_totals() {
    let registry = Registry::default();
    let key = stream("a", "one", None);
    let row = registry.counters(key.clone()).unwrap();
    assert_eq!(row.sample(false).last_activity_ms, None);
    row.up.store(u64::MAX - 1, Ordering::Relaxed);
    row.record(5, 6);
    drop(row);
    let current = registry.counters(key).unwrap();
    current.record(1, 2);
    let page = registry.query(&Query::default());
    let metrics = &page.rows[0].metrics;
    assert_eq!(metrics.uplink_bytes, u64::MAX);
    assert_eq!(metrics.downlink_bytes, 8);
    assert!(metrics.last_activity_ms.is_some());
    assert_eq!(
        serde_json::to_value(metrics).unwrap()["uplink_bytes"],
        u64::MAX.to_string()
    );
}
