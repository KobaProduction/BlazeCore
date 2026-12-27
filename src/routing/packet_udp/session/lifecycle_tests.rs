use super::*;
use crate::async_stream::{
    AsyncFlushMessage, AsyncPing, AsyncReadMessage, AsyncShutdownMessage, AsyncWriteMessage,
};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::task::Context;

use crate::ip_stack::wake::{Wake, WakeReceiver};
use crate::routing::packet_udp::UdpHandler;

mod admission;
mod budgets;
mod cancellation;
mod dns;
mod expiry;
mod flushing;
mod quic;
mod replies;
mod sources;

struct Stack {
    manager: PacketUdpManager,
    input: mpsc::Sender<PacketBuffer>,
    output: mpsc::Receiver<PacketBuffer>,
    wake: Wake,
    _receiver: WakeReceiver,
}

impl Stack {
    fn new(limits: PacketResourceLimits) -> Self {
        let route = PacketRoute::new(
            Arc::new(ClientProxySelector::new(Vec::new())),
            Arc::new(crate::resolver::NativeResolver::new()),
        );
        Self::routed(route, 1, limits)
    }
    fn routed(route: PacketRoute, capacity: usize, limits: PacketResourceLimits) -> Self {
        let (input, from_tun) = mpsc::channel(capacity);
        let (to_tun, output) = mpsc::channel(1);
        let (wake, _receiver) = Wake::new().unwrap();
        let (reader, writer) = UdpHandler::new(from_tun, to_tun, wake.clone()).split();
        let manager = PacketUdpManager::new(reader, writer, route, limits, TaskTracker::new());
        Self {
            manager,
            input,
            output,
            wake,
            _receiver,
        }
    }
}
impl Default for Stack {
    fn default() -> Self {
        Self::new(PacketResourceLimits::default())
    }
}

#[derive(Default)]
struct FlushState {
    mode: AtomicU8,
    entered: tokio::sync::Notify,
    waker: futures::task::AtomicWaker,
    accept_next_before_flush: bool,
    early_reply: AtomicBool,
}

struct StalledFlush(Arc<FlushState>);

impl AsyncReadMessage for StalledFlush {
    fn poll_read_message(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.0.early_reply.swap(false, Ordering::AcqRel) {
            buffer.put_slice(b"early reply");
            // As with a held QUIC original, an incoming reply releases the hold.
            self.0.mode.store(1, Ordering::Release);
            self.0.waker.wake();
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
}

impl AsyncWriteMessage for StalledFlush {
    fn poll_write_message(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<()>> {
        assert_eq!(data, b"packet");
        Poll::Ready(Ok(()))
    }
}

impl AsyncFlushMessage for StalledFlush {
    fn poll_flush_message(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.waker.register(cx.waker());
        self.0.entered.notify_one();
        match self.0.mode.load(Ordering::Acquire) {
            1 => Poll::Ready(Ok(())),
            2 => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            _ => Poll::Pending,
        }
    }
}

impl AsyncShutdownMessage for StalledFlush {
    fn poll_shutdown_message(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncPing for StalledFlush {
    fn supports_ping(&self) -> bool {
        false
    }
    fn poll_write_ping(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncMessageStream for StalledFlush {
    fn waiting_for_next_datagram(&self) -> bool {
        self.0.accept_next_before_flush && self.0.mode.load(Ordering::Acquire) == 0
    }
}

fn replies(count: u16) -> bytes::BytesMut {
    use crate::xudp::frame::{FrameMetadata, FrameOption, SessionStatus};
    use bytes::{BufMut, BytesMut};
    let mut frames = BytesMut::new();
    for sequence in 0..count {
        FrameMetadata {
            session_id: 0,
            status: SessionStatus::Keep,
            option: FrameOption::new().with_data(),
            target: None,
            network: None,
        }
        .encode(&mut frames)
        .unwrap();
        frames.put_u16(2);
        frames.put_u16(sequence);
    }
    frames
}
async fn buffered_xudp_replies(count: u16) -> Box<dyn AsyncMessageStream> {
    use tokio::io::AsyncWriteExt;
    let frames = replies(count);
    let (inner, mut peer) = tokio::io::duplex(frames.len());
    peer.write_all(&frames).await.unwrap();
    Box::new(crate::xudp::client_stream::XudpClientStream::new(
        Box::new(inner),
        NetLocation::UNSPECIFIED,
    ))
}

fn untracked_response(message: UdpMessage) -> DestinationResponse {
    DestinationResponse {
        message,
        cancellation: None,
    }
}

fn endpoints() -> Endpoints {
    Endpoints::new(
        "10.0.0.2:1234".parse().unwrap(),
        "1.1.1.1:443".parse().unwrap(),
    )
}
fn one_slot() -> Arc<Budget> {
    Arc::new(Budget::new(Some(1)))
}
fn response(data: &[u8]) -> DestinationResponse {
    let Endpoints { peer, source } = endpoints();
    untracked_response((PacketBuffer::copy_from_slice(data), source, peer))
}

fn tracked_responses() -> (DestinationTasks, mpsc::Receiver<DestinationResponse>) {
    let (responses, received) = mpsc::channel(1);
    (
        DestinationTasks {
            responses,
            tracker: TaskTracker::new(),
        },
        received,
    )
}

fn destination_limits(n: usize) -> DestinationLimits {
    DestinationLimits {
        total: Arc::new(Budget::new(Some(n))),
        per_session: Some(n),
    }
}
