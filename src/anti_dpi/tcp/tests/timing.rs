use super::*;
use std::{io::IoSlice, task::Waker};
use tokio::time::{Instant, advance};
type Writer = TcpPrelude<WriteRecorder>;
pub(super) async fn delay() {
    let boundaries =
        WriteBoundaries::new(NonZeroU16::new(4).unwrap(), &[NonZeroU16::new(6).unwrap()]).unwrap();
    let mut writer =
        TcpPrelude::for_write_split(WriteRecorder::default(), boundaries, uniform_delay(10));
    let started = Instant::now();
    write_until_pause(&mut writer, started).await;
    let cx = &mut Context::from_waker(Waker::noop());
    check_read(&mut writer, cx, started).await;
    let final_boundary = vectored(&mut writer, cx, started).await;
    assert!(Pin::new(&mut writer).poll_write(cx, b"gh").is_pending());
    assert_eq!(writer.write(b"gh").await.unwrap(), 2);
    assert!(Instant::now().duration_since(final_boundary) >= Duration::from_millis(10));
    assert!(matches!(writer.prelude, Prelude::Done));
    assert_eq!(writer.inner.accepted, b"abcdefgh");
}

async fn write_until_pause(writer: &mut Writer, started: Instant) {
    assert_eq!(writer.write(b"abcdefgh").await.unwrap(), 2);
    assert_eq!(writer.write(b"cdefgh").await.unwrap(), 2);
    assert_eq!(Instant::now(), started);
    assert!(matches!(writer.prelude, Prelude::WritePause { .. }));
}
async fn check_read(writer: &mut Writer, cx: &mut Context<'_>, started: Instant) {
    assert!(matches!(
        Pin::new(&mut *writer).poll_write(cx, b""),
        Poll::Ready(Ok(0))
    ));
    writer.flush().await.unwrap();
    let mut response = [0];
    writer.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"x");
    assert_eq!(Instant::now(), started);
}
async fn vectored(writer: &mut Writer, cx: &mut Context<'_>, started: Instant) -> Instant {
    let slices = [IoSlice::new(b""), IoSlice::new(b"efgh")];
    advance(Duration::from_millis(9)).await;
    assert!(
        Pin::new(&mut *writer)
            .poll_write_vectored(cx, &slices)
            .is_pending()
    );
    assert_eq!(writer.write_vectored(&slices).await.unwrap(), 2);
    let final_boundary = Instant::now();
    assert!(final_boundary.duration_since(started) >= Duration::from_millis(10));
    assert!(matches!(
        writer.prelude,
        Prelude::WritePause { next: None, .. }
    ));
    final_boundary
}

pub(super) async fn sequence() {
    let [first, second, third] = [2, 4, 6].map(|n| NonZeroU16::new(n).unwrap());
    let boundaries = WriteBoundaries::new(first, &[second, third]).unwrap();
    let delays = InterWriteDelay::from_sequence(&[7, 0, 20]).unwrap();
    let mut writer = TcpPrelude::for_write_split(WriteRecorder::default(), boundaries, delays);
    let start = Instant::now();
    assert_eq!(writer.write(b"abcdefgh").await.unwrap(), 2);

    advance(Duration::from_millis(6)).await;
    let cx = &mut Context::from_waker(Waker::noop());
    assert!(Pin::new(&mut writer).poll_write(cx, b"cdefgh").is_pending());
    assert_eq!(writer.write(b"cdefgh").await.unwrap(), 2);
    let resumed = Instant::now();
    assert!(resumed.duration_since(start) >= Duration::from_millis(7));
    assert_eq!(writer.write(b"efgh").await.unwrap(), 2);
    assert_eq!(Instant::now(), resumed);
    last(&mut writer, resumed).await;
}
async fn last(writer: &mut Writer, resumed: Instant) {
    advance(Duration::from_millis(19)).await;
    let cx = &mut Context::from_waker(Waker::noop());
    assert!(Pin::new(&mut *writer).poll_write(cx, b"gh").is_pending());
    assert_eq!(writer.write(b"gh").await.unwrap(), 2);
    assert!(Instant::now().duration_since(resumed) >= Duration::from_millis(20));
    assert_eq!(writer.inner.accepted, b"abcdefgh");
}

pub(super) async fn dynamic() {
    let boundary = NonZeroU16::new(2).unwrap();
    let boundaries = WriteBoundaries::new(boundary, &[]).unwrap();
    let prepare = TcpPreparation::HttpHostCase(
        HttpHostCase::with_host_options(Some("HOST"), Default::default()).unwrap(),
    );
    for (standalone, write, millis) in cases(boundary) {
        for strategy in [
            Strategy::Stream(standalone),
            Strategy::TcpPipeline { prepare, write },
        ] {
            verify(strategy, boundaries, millis).await;
        }
    }
}
fn cases(boundary: NonZeroU16) -> [(StreamStrategy, TcpWritePlan, u64); 2] {
    let hostname = HostnameWritePlan::new(&[HostnameSplitPoint::Middle.into()], &[])
        .unwrap()
        .with_inter_write_delay(InterWriteDelay::from_millis(10).unwrap());
    let chunk = ClientHelloChunkPlan::new(boundary, InterWriteDelay::from_millis(20).unwrap());
    [
        (
            StreamStrategy::TcpHostnameSplit(hostname),
            TcpWritePlan::Hostname(hostname),
            10,
        ),
        (
            StreamStrategy::TcpClientHelloChunk(chunk),
            TcpWritePlan::ClientHelloChunk(chunk),
            20,
        ),
    ]
}
async fn verify(strategy: Strategy, boundaries: WriteBoundaries, millis: u64) {
    let unresolved = prepare_tcp_splits(strategy, None, true);
    assert!(unresolved.write.is_none());
    let (writer, _reader) = tokio::io::duplex(16);
    let mut writer = wrap_tcp(Box::new(writer), strategy, unresolved, None);
    let began = Instant::now();
    assert_eq!(writer.write(b"abcd").await.unwrap(), 4);
    assert_eq!(Instant::now(), began);
    let prepared = PreparedSplits {
        write: Some(boundaries),
        ..unresolved
    };
    verify_delay(strategy, prepared, millis, began).await;
}
async fn verify_delay(strategy: Strategy, prepared: PreparedSplits, millis: u64, began: Instant) {
    let (writer, mut reader) = tokio::io::duplex(16);
    let mut writer = wrap_tcp(Box::new(writer), strategy, prepared, None);
    assert_eq!(writer.write(b"abcd").await.unwrap(), 2);
    assert_eq!(Instant::now(), began);
    advance(Duration::from_millis(millis - 1)).await;
    let cx = &mut Context::from_waker(Waker::noop());
    assert!(Pin::new(&mut *writer).poll_write(cx, b"cd").is_pending());
    writer.write_all(b"cd").await.unwrap();
    assert!(began.elapsed() >= Duration::from_millis(millis));
    let mut bytes = [0; 4];
    reader.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"abcd");
}

use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Wake;
#[derive(Default)]
struct WakeCount(AtomicUsize);

impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}
pub(super) async fn check_wakes(boundaries: WriteBoundaries, writer_pending: bool) {
    let mut writer =
        TcpPrelude::for_write_split(WriteRecorder::default(), boundaries, uniform_delay(10));
    writer.write_all(b"ab").await.unwrap();

    let read_wakes = Arc::new(WakeCount::default());
    let write_wakes = Arc::new(WakeCount::default());
    let reader = Waker::from(read_wakes.clone());
    let writer_waker = Waker::from(write_wakes.clone());
    let reader_cx = &mut Context::from_waker(&reader);
    let writer_cx = &mut Context::from_waker(&writer_waker);
    register(&mut writer, reader_cx, writer_cx, writer_pending);
    verify_wakes(&read_wakes, &write_wakes, writer_pending).await;
    writer.poll_final_write_pause(reader_cx);
    assert!(matches!(writer.prelude, Prelude::Done));
    assert_eq!(writer.inner.accepted, b"ab");
}
fn register(
    writer: &mut Writer,
    reader_cx: &mut Context<'_>,
    writer_cx: &mut Context<'_>,
    writer_pending: bool,
) {
    writer.poll_final_write_pause(reader_cx);
    if writer_pending {
        assert!(
            Pin::new(&mut *writer)
                .poll_write(writer_cx, b"c")
                .is_pending()
        );
        writer.poll_final_write_pause(reader_cx);
    }
    assert!(matches!(writer.prelude, Prelude::WritePause { .. }));
}
async fn verify_wakes(read_wakes: &WakeCount, write_wakes: &WakeCount, writer_pending: bool) {
    assert_eq!(read_wakes.0.load(Ordering::Relaxed), 0);
    assert_eq!(write_wakes.0.load(Ordering::Relaxed), 0);

    sleep(Duration::from_millis(11)).await;
    assert_eq!(read_wakes.0.load(Ordering::Relaxed) != 0, !writer_pending);
    assert_eq!(write_wakes.0.load(Ordering::Relaxed) != 0, writer_pending);
}
