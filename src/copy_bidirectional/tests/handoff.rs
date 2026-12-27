use super::*;
use crate::anti_dpi::{PreparedSplits, wrap_tcp};
use blazecore_domain::anti_dpi::{AbsoluteWritePlan, Strategy, StreamStrategy, WriteBoundaries};
use std::{num::NonZeroU16, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::{self, Instant},
};
use tokio_util::task::AbortOnDropHandle;

const PREFIX: &[u8; 4] = b"lead";
const DELAY_MS: u16 = 40;
type Handoff = (CopyOutcome, Instant, Box<dyn AsyncStream>);
pub(super) async fn idle() {
    let (_client, inbound, outbound, mut origin) = connections().await;
    let mut outbound = split(outbound);
    time::pause();
    outbound.write_all(PREFIX).await.unwrap();
    assert!(outbound.plain_tcp().is_none());
    let boundary_time = Instant::now();

    // Keep the copy on its own task so that advancing time or polling the
    // watchdog cannot give it a wake that its own timer failed to register.
    let (first_poll, polled) = oneshot::channel();
    let copy = AbortOnDropHandle::new(tokio::spawn(relay(inbound, outbound, first_poll)));
    polled.await.unwrap();
    let _outbound = wait(copy, boundary_time).await;
    time::resume();
    let mut received = [0; PREFIX.len()];
    time::timeout(Duration::from_secs(1), origin.read_exact(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&received, PREFIX);
}
async fn connections() -> (TcpStream, TcpStream, TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (client, inbound) = tokio::join!(TcpStream::connect(addr), listener.accept());
    let client = client.unwrap();
    let (inbound, _) = inbound.unwrap();
    let (outbound, origin) = tokio::join!(TcpStream::connect(addr), listener.accept());
    let outbound = outbound.unwrap();
    let (origin, _) = origin.unwrap();
    outbound.writable().await.unwrap();
    (client, inbound, outbound, origin)
}
fn split(outbound: TcpStream) -> Box<dyn AsyncStream> {
    let boundaries = WriteBoundaries::new(NonZeroU16::new(PREFIX.len() as u16).unwrap(), &[]);
    let plan = AbsoluteWritePlan::new(boundaries.unwrap(), DELAY_MS).unwrap();
    wrap_tcp(
        Box::new(outbound),
        Strategy::Stream(StreamStrategy::TcpWriteSplit(plan)),
        PreparedSplits::default(),
        None,
    )
}
async fn relay(
    mut inbound: TcpStream,
    mut outbound: Box<dyn AsyncStream>,
    first_poll: oneshot::Sender<()>,
) -> Handoff {
    let mut copy = CopyBidirectional::new(
        &mut inbound,
        &mut *outbound,
        false,
        false,
        DEFAULT_BUF_SIZE,
        DEFAULT_BUF_SIZE,
    );
    copy.allow_splice = true;
    let outcome = poll_first(copy, first_poll).await;
    (outcome, Instant::now(), outbound)
}
async fn poll_first(
    mut copy: impl Future<Output = io::Result<CopyOutcome>> + Unpin,
    first_poll: oneshot::Sender<()>,
) -> CopyOutcome {
    let mut first_poll = Some(first_poll);
    std::future::poll_fn(|cx| {
        let result = Pin::new(&mut copy).poll(cx);
        if let Some(first_poll) = first_poll.take() {
            assert!(result.is_pending());
            first_poll.send(()).unwrap();
        }
        result
    })
    .await
    .unwrap()
}
async fn wait(copy: AbortOnDropHandle<Handoff>, boundary_time: Instant) -> Box<dyn AsyncStream> {
    let delay = Duration::from_millis(u64::from(DELAY_MS));
    let tick = Duration::from_millis(1);
    time::advance(delay - tick).await;
    assert!(!copy.is_finished());
    time::advance(tick).await;
    let watchdog = Duration::from_secs(1);
    let (outcome, handoff_time, outbound) = time::timeout(watchdog, copy)
        .await
        .expect("an idle relay must wake when the final write pause elapses")
        .unwrap();
    assert!(matches!(outcome, CopyOutcome::Splice));
    assert!((delay..delay + watchdog).contains(&(handoff_time - boundary_time)));
    outbound
}
