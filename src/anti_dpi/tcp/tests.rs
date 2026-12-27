use super::super::tests::{client_hello_records, prepare_hostname_pipeline};
use super::super::{TcpPrefix, prepare_tcp_splits, resolve_hostname_write};
use super::*;
use crate::sniff::{TLS_RECORD_HEADER, ValidatedTls, client_hello_sni};
use blazecore_domain::anti_dpi::{
    ClientHelloChunkPlan, HostnameMarker, HostnameSplitPoint, HostnameWritePlan, HttpHostCase,
    TcpPreparation, TlsRecordPlan,
};
use std::num::NonZeroU16;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn uniform_delay(milliseconds: u16) -> InterWriteDelay {
    InterWriteDelay::from_millis(milliseconds).unwrap()
}

#[derive(Default)]
struct WriteRecorder {
    offered: Vec<usize>,
    accepted: Vec<u8>,
}

impl AsyncRead for WriteRecorder {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() != 0 {
            out.put_slice(b"x");
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for WriteRecorder {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let count = if self.offered.is_empty() {
            input.len().min(2)
        } else {
            input.len()
        };
        self.offered.push(input.len());
        self.accepted.extend_from_slice(&input[..count]);
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

mod notes;
mod prefix;
mod timing;

fn test_pipeline(
    tls: TlsRecordBoundaries,
    write: WriteBoundaries,
) -> TcpPrelude<TcpPrelude<WriteRecorder>> {
    tls_then_write(
        WriteRecorder::default(),
        tls,
        write,
        uniform_delay(0),
        None,
        None,
    )
}
#[tokio::test]
async fn tcp_hostname_split_preserves_bytes_and_stops_at_first_http_head() {
    prefix::http().await;
}
#[tokio::test]
async fn tcp_client_hello_chunk_caps_writes_without_sni_and_preserves_wire_bytes() {
    prefix::chunk().await;
}
#[tokio::test]
async fn tcp_pipeline_chunks_before_client_hello_end_after_buffered_and_streamed_cuts() {
    prefix::pipeline().await;
}
#[tokio::test]
async fn tls_pipeline_splits_multiple_later_records_and_preserves_wire_payload() {
    prefix::multiple().await;
}
#[tokio::test]
async fn tcp_write_split_preserves_boundary_after_a_partial_write() {
    let mut writer = TcpPrelude::for_write_split(
        WriteRecorder::default(),
        WriteBoundaries::new(NonZeroU16::new(3).unwrap(), &[]).unwrap(),
        uniform_delay(0),
    );
    writer.write_all(b"abcdefgh").await.unwrap();
    writer.write_all(b"ijk").await.unwrap();
    assert_eq!(writer.inner.offered, [3, 1, 5, 3]);
    assert_eq!(writer.inner.accepted, b"abcdefghijk");
}

#[tokio::test]
async fn tcp_write_split_retains_every_boundary_across_writes() {
    let [first, second, third] = [3, 6, 9].map(|offset| NonZeroU16::new(offset).unwrap());
    let boundaries = WriteBoundaries::new(first, &[second, third]).unwrap();
    let mut writer =
        TcpPrelude::for_write_split(WriteRecorder::default(), boundaries, uniform_delay(0));
    writer.write_all(b"abcdefgh").await.unwrap();
    writer.flush().await.unwrap();
    writer.write_all(b"ijk").await.unwrap();
    assert_eq!(writer.inner.offered, [3, 1, 3, 2, 1, 2]);
    assert_eq!(writer.inner.accepted, b"abcdefghijk");
}

#[tokio::test]
async fn tcp_pipeline_splits_socket_writes_after_tls_record_transformation() {
    let [first, second] = [5, 9].map(|offset| NonZeroU16::new(offset).unwrap());
    let boundaries = WriteBoundaries::new(first, &[second]).unwrap();
    let mut writer = test_pipeline(TlsRecordBoundaries::default(), boundaries);
    writer
        .write_all(&[22, 3, 1, 0, 7, 1, 0, 0, 3, b'a', b'b', b'c'])
        .await
        .unwrap();
    writer.shutdown().await.unwrap();
    assert_eq!(writer.inner.inner.offered, [5, 3, 4, 5, 3]);
    assert_eq!(
        writer.inner.inner.accepted,
        [22, 3, 1, 0, 4, 1, 0, 0, 3, 22, 3, 1, 0, 3, b'a', b'b', b'c']
    );
}

#[tokio::test]
async fn tls_record_offsets_stream_across_flush_and_partial_writes() {
    let original = [
        22, 3, 1, 0, 10, 1, 0, 0, 6, b'a', b'b', b'c', b'd', b'e', b'f', 23, 3, 3, 0, 1, 0xaa,
    ];
    let split = [
        22, 3, 1, 0, 1, 1, 22, 3, 1, 0, 3, 0, 0, 6, 22, 3, 1, 0, 3, b'a', b'b', b'c', 22, 3, 1, 0,
        3, b'd', b'e', b'f', 23, 3, 3, 0, 1, 0xaa,
    ];
    for (offsets, expected) in [
        (&[1, 4, 7, 10, 16_383][..], &split[..]),
        (&[16_383], &original),
    ] {
        prefix::partial(&original, offsets, expected).await;
    }
}
#[tokio::test(start_paused = true)]
async fn inter_write_delay_starts_at_accepted_boundaries_and_includes_final_remainder() {
    timing::delay().await;
}
#[tokio::test(start_paused = true)]
async fn write_delay_sequence_pauses_only_at_its_resolved_ordinals() {
    timing::sequence().await;
}
#[tokio::test(start_paused = true)]
async fn shutdown_does_not_wait_for_an_inter_write_delay() {
    let boundaries = WriteBoundaries::new(NonZeroU16::new(2).unwrap(), &[]).unwrap();
    let mut writer =
        TcpPrelude::for_write_split(WriteRecorder::default(), boundaries, uniform_delay(100));
    let started = tokio::time::Instant::now();
    assert_eq!(writer.write(b"hello").await.unwrap(), 2);
    assert!(matches!(writer.prelude, Prelude::WritePause { .. }));
    writer.shutdown().await.unwrap();
    assert_eq!(tokio::time::Instant::now(), started);
    assert!(matches!(writer.prelude, Prelude::Done));
    assert_eq!(writer.inner.accepted, b"he");
}

#[tokio::test(start_paused = true)]
async fn shutdown_notes_count_only_unreached_write_boundaries_once() {
    let registry = crate::control::flows::FlowRegistry::new(true);
    let [first, second, third] = [2, 4, 8].map(|offset| NonZeroU16::new(offset).unwrap());
    for (delay, additional) in [
        (0, &[second, third][..]),
        (100, &[second, third]),
        (100, &[]),
    ] {
        let notes = registry.start_notes().unwrap();
        let boundaries = WriteBoundaries::new(first, additional).unwrap();
        let expected = if additional.is_empty() { 1 } else { 2 };
        notes::shutdown(notes, delay, boundaries, expected).await;
    }
}
#[tokio::test]
async fn write_boundary_counts_include_only_successful_shutdown_skips() {
    notes::counters().await;
}
#[tokio::test(start_paused = true)]
async fn dynamic_write_plans_pause_only_when_a_boundary_is_resolved() {
    timing::dynamic().await;
}
#[tokio::test(start_paused = true)]
async fn final_write_pause_wakes_the_read_or_existing_write_waiter() {
    let boundaries = WriteBoundaries::new(NonZeroU16::new(2).unwrap(), &[]).unwrap();
    for writer_pending in [false, true] {
        timing::check_wakes(boundaries, writer_pending).await;
    }
}
#[tokio::test]
async fn tls_record_preparation_notes_resolve_deferred_input_once() {
    let registry = crate::control::flows::FlowRegistry::new(true);
    for (input, event) in [
        (&b"\x16\x03\x01\x00\x07\x01\x00\x00\x03abc"[..], "prepared"),
        (&b"GET /"[..], "skipped reason=not_applicable"),
        (&b"\x16\x03\x01"[..], "skipped reason=not_applicable"),
    ] {
        let notes = registry.start_notes().unwrap();
        notes::deferred(notes, input, event).await;
    }
}
#[tokio::test]
async fn chunked_prefix_and_partial_writes_preserve_handshake_bytes() {
    let (writer, mut reader) = tokio::io::duplex(4);
    let mut writer = TcpPrelude::for_tls(writer, TlsRecordBoundaries::default());
    let write = async {
        writer.write_all(&[22, 3]).await.unwrap();
        writer
            .write_all(&[1, 0, 7, 1, 0, 0, 3, b'a', b'b', b'c'])
            .await
            .unwrap();
        writer.write_all(&[23, 3, 3, 0, 1, 0xaa]).await.unwrap();
        writer.shutdown().await.unwrap();
    };
    let mut wire = Vec::new();
    let ((), result) = tokio::join!(write, reader.read_to_end(&mut wire));
    result.unwrap();
    assert_eq!(
        wire,
        [
            22, 3, 1, 0, 4, 1, 0, 0, 3, 22, 3, 1, 0, 3, b'a', b'b', b'c', 23, 3, 3, 0, 1, 0xaa,
        ]
    );
}

#[tokio::test]
async fn flush_and_shutdown_forward_an_incomplete_prefix() {
    for flush in [false, true] {
        let (writer, mut reader) = tokio::io::duplex(16);
        let mut writer = TcpPrelude::for_tls(writer, TlsRecordBoundaries::default());
        writer.write_all(&[22, 3, 1]).await.unwrap();
        if flush {
            writer.flush().await.unwrap();
        } else {
            writer.shutdown().await.unwrap();
        }
        let mut bytes = [0; 3];
        reader.read_exact(&mut bytes).await.unwrap();
        assert_eq!(bytes, [22, 3, 1]);
    }
}
