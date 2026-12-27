use super::*;
use crate::address::NetLocation;
use crate::control::flows::{FlowContext, FlowInfo, FlowRegistry};
pub(super) async fn shutdown(
    notes: Arc<ConnectionNotes>,
    delay: u16,
    boundaries: WriteBoundaries,
    expected: usize,
) {
    let mut writer = with_notes(notes.clone(), delay, boundaries);
    writer.write_all(b"ab").await.unwrap();
    writer.flush().await.unwrap();
    assert_eq!(notes.snapshot().len(), 1);
    writer.shutdown().await.unwrap();
    writer.shutdown().await.unwrap();
    let events = notes.snapshot();
    assert_eq!(events.len(), expected);
    if let Some(skipped) = events.get(1) {
        assert_eq!(
            serde_json::to_value(skipped).unwrap()["text"],
            "anti_dpi strategy=tcp_write_split event=write_skipped reason=stream_ended remaining_boundaries=2"
        );
    }
}
fn with_notes(
    notes: Arc<ConnectionNotes>,
    delay: u16,
    boundaries: WriteBoundaries,
) -> TcpPrelude<WriteRecorder> {
    TcpPrelude::for_write_split(WriteRecorder::default(), boundaries, uniform_delay(delay))
        .with_notes(Some(PreludeNotes {
            notes: Arc::downgrade(&notes),
            strategy: "tcp_write_split",
        }))
}
pub(super) async fn counters() {
    let context = FlowContext {
        registry: Arc::new(FlowRegistry::default()),
        generation: 1,
        inbound: "test".into(),
        scope: "root".into(),
        protocol: "Socks5".into(),
    };
    let destination = NetLocation::from_str("test.example:443", None)
        .unwrap()
        .into();
    let [first, second] = [2, 4].map(|offset| NonZeroU16::new(offset).unwrap());
    let boundaries = WriteBoundaries::new(first, &[second]).unwrap();
    for half_close in [false, true] {
        check_counters(&context, &destination, boundaries, half_close).await;
    }
}
fn totals(context: &FlowContext) -> serde_json::Value {
    serde_json::to_value(context.registry.snapshot(0)).unwrap()["blazecoreTcpWriteBoundaries"]
        .clone()
}
async fn check_counters(
    context: &FlowContext,
    destination: &crate::address::ResolvedLocation,
    boundaries: WriteBoundaries,
    half_close: bool,
) {
    let guard = context.register("tcp", destination, vec![], "all", FlowInfo::default());
    let mut writer =
        TcpPrelude::for_write_split(WriteRecorder::default(), boundaries, uniform_delay(0))
            .with_flow(Some(Arc::downgrade(&guard.entry)));
    writer.write_all(b"ab").await.unwrap();
    if half_close {
        writer.shutdown().await.unwrap();
        writer.shutdown().await.unwrap();
    }
    let expected = serde_json::json!({
        "reached": if half_close { 2 } else { 1 },
        "skipped": u8::from(half_close),
    });
    assert_eq!(totals(context), expected);
    drop(writer);
    drop(guard);
    assert_eq!(totals(context), expected);
}
pub(super) async fn deferred(notes: Arc<ConnectionNotes>, input: &[u8], event: &str) {
    let mut writer = tls_writer(&notes);
    for byte in input {
        writer.write_all(&[*byte]).await.unwrap();
    }
    writer.flush().await.unwrap();
    writer.write_all(b"later").await.unwrap();
    writer.flush().await.unwrap();

    let recorded = notes.snapshot();
    assert_eq!(recorded.len(), 1);
    let encoded = serde_json::to_value(&recorded[0]).unwrap();
    assert_eq!(encoded["phase"], "setup");
    assert_eq!(
        encoded["text"],
        format!("anti_dpi strategy=tls_record_split event={event}")
    );
}
fn tls_writer(notes: &Arc<ConnectionNotes>) -> TcpPrelude<WriteRecorder> {
    TcpPrelude::for_tls(WriteRecorder::default(), TlsRecordBoundaries::default()).with_notes(Some(
        PreludeNotes {
            notes: Arc::downgrade(notes),
            strategy: "tls_record_split",
        },
    ))
}
