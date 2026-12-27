use super::*;

fn router_fixture(
    server: &mut ServerStream,
    selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    need_initial_flush: bool,
) -> UdpRouter<'_> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    UdpRouter::new(server, selector, resolver, need_initial_flush, &resources)
}

use bytes::{BufMut, BytesMut};
use futures::task::noop_waker;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::address::Address;
use crate::async_stream::AsyncStream;
use crate::resolver::NativeResolver;
use crate::xudp::XudpMessageStream;
use crate::xudp::frame::{FrameMetadata, FrameOption, SessionStatus, TargetNetwork};
use crate::xudp::message_stream::MAX_XUDP_ROUTES;

use crate::client_proxy_selector::{ConnectAction, ConnectRule};
use crate::tcp::chain_builder::build_direct_chain_group;
use tokio::net::UdpSocket;

mod cancellation;
mod fake;
mod policy;
mod rejection;
mod shutdown;
mod startup;
mod writes;
mod xudp;
struct PendingByteStream {
    input: Vec<u8>,
    offset: usize,
}

impl AsyncRead for PendingByteStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset == self.input.len() {
            return Poll::Pending;
        }

        let end = (self.offset + buf.remaining()).min(self.input.len());
        buf.put_slice(&self.input[self.offset..end]);
        self.offset = end;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for PendingByteStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncPing for PendingByteStream {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncStream for PendingByteStream {}

#[derive(Debug)]
struct CountingFailingResolver {
    calls: Arc<AtomicUsize>,
}

impl Resolver for CountingFailingResolver {
    fn resolve_location(
        &self,
        _location: &NetLocation,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            tokio::task::yield_now().await;
            Err(io::Error::other("injected DNS failure"))
        })
    }
}

#[derive(Default)]
struct RemoteState {
    writes: Mutex<Vec<Vec<u8>>>,
    pending_write: Mutex<Option<Vec<u8>>>,
    reply: Mutex<Option<Vec<u8>>>,
    blocked: AtomicBool,
    fail_write: AtomicBool,
    write_polls: AtomicUsize,
    shutdown_polls: AtomicUsize,
    drops: AtomicUsize,
}

struct RecordingRemote {
    state: Arc<RemoteState>,
}

impl Drop for RecordingRemote {
    fn drop(&mut self) {
        self.state.drops.fetch_add(1, Ordering::SeqCst);
    }
}

impl AsyncReadMessage for RecordingRemote {
    fn poll_read_message(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let Some(reply) = self.state.reply.lock().unwrap().take() else {
            return Poll::Pending;
        };
        buf.put_slice(&reply);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWriteMessage for RecordingRemote {
    fn poll_write_message(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<()>> {
        self.state.write_polls.fetch_add(1, Ordering::SeqCst);
        if self.state.fail_write.load(Ordering::SeqCst) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let mut pending = self.state.pending_write.lock().unwrap();
        if let Some(previous) = pending.as_ref() {
            assert_eq!(
                previous, buf,
                "a pending packet was replaced before completion"
            );
        }
        if self.state.blocked.load(Ordering::SeqCst) {
            *pending = Some(buf.to_vec());
            return Poll::Pending;
        }
        pending.take();
        self.state.writes.lock().unwrap().push(buf.to_vec());
        Poll::Ready(Ok(()))
    }
}

impl AsyncFlushMessage for RecordingRemote {
    fn poll_flush_message(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncShutdownMessage for RecordingRemote {
    fn poll_shutdown_message(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.state.shutdown_polls.fetch_add(1, Ordering::SeqCst);
        Poll::Pending
    }
}

impl AsyncPing for RecordingRemote {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncMessageStream for RecordingRemote {}

type PacketQueue = Arc<Mutex<VecDeque<(NetLocation, Vec<u8>)>>>;

struct ResponseWrite {
    source: NetLocation,
    payload: Vec<u8>,
    accepted: bool,
}

#[derive(Clone, Default)]
struct PacketSource {
    packets: PacketQueue,
    closed: Arc<Mutex<VecDeque<MessageSessionId>>>,
    block_writes: Arc<AtomicBool>,
    recorded_responses: Option<Arc<Mutex<Vec<ResponseWrite>>>>,
}

impl AsyncReadTargetedMessage for PacketSource {
    fn targeted_eof_on_empty(&self) -> bool {
        false
    }
    fn poll_read_targeted_message(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<NetLocation>> {
        match self.packets.lock().unwrap().pop_front() {
            Some((destination, payload)) => {
                buf.put_slice(&payload);
                Poll::Ready(Ok(destination))
            }
            None => Poll::Pending,
        }
    }
}
impl AsyncReadSessionMessage for PacketSource {
    fn poll_read_session_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<(MessageSessionId, NetLocation)>> {
        self.poll_read_targeted_message(cx, buf)
            .map_ok(|location| (1, location))
    }
    fn take_closed_session(&mut self) -> Option<MessageSessionId> {
        self.closed.lock().unwrap().pop_front()
    }
}
impl AsyncWriteSourcedMessage for PacketSource {
    fn poll_write_sourced_message(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        payload: &[u8],
        source: &NetLocation,
    ) -> Poll<io::Result<()>> {
        let blocked = self.block_writes.load(Ordering::SeqCst);
        if let Some(responses) = &self.recorded_responses {
            responses.lock().unwrap().push(ResponseWrite {
                source: source.clone(),
                payload: payload.to_vec(),
                accepted: !blocked,
            });
        }
        if blocked {
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }
}
impl AsyncWriteSessionMessage for PacketSource {
    fn poll_write_session_message(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: MessageSessionId,
        _: &[u8],
        _: &NetLocation,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
impl AsyncFlushMessage for PacketSource {
    fn poll_flush_message(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
impl AsyncShutdownMessage for PacketSource {
    fn poll_shutdown_message(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
impl AsyncPing for PacketSource {
    fn supports_ping(&self) -> bool {
        false
    }
    fn poll_write_ping(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}
impl AsyncTargetedMessageStream for PacketSource {}
impl AsyncSessionMessageStream for PacketSource {}

fn test_router(server: &mut ServerStream) -> UdpRouter<'_> {
    router_fixture(
        server,
        Arc::new(ClientProxySelector::new(Vec::new())),
        Arc::new(NativeResolver::new()),
        false,
    )
}

fn seed_pending(router: &mut UdpRouter<'_>, key: LookupKey, data: &[u8]) {
    let destination = match &key {
        LookupKey::Destination(destination) => destination.clone(),
        LookupKey::SessionId(_) => NetLocation::from_str("127.0.0.1:53", None).unwrap(),
    };
    let packet = router.retain_startup_packet(data).unwrap();
    reserve(&mut router.session_lookup, &key);
    router.startup.pending.push(PendingSessionCreate {
        route: PendingRoute::new(BlockCache::Destination),
        lookup_key: key,
        destination,
        session_id: 1,
        packets: vec![packet],
        quic: None,
        future: Box::pin(std::future::pending()),
    });
}

fn reserve(lookup: &mut SessionLookup, key: &LookupKey) {
    match (lookup, key) {
        (SessionLookup::ByDestination(map), LookupKey::Destination(destination)) => {
            map.insert(destination.clone(), KeyState::Pending);
        }
        (SessionLookup::BySessionId(map), LookupKey::SessionId(id)) => {
            map.insert(*id, KeyState::Pending);
        }
        _ => unreachable!(),
    }
}
fn finish_setup(router: &mut UdpRouter<'_>, state: Arc<RemoteState>) {
    finish_setup_with_remote(router, Box::new(RecordingRemote { state }));
}

fn finish_setup_with_remote(router: &mut UdpRouter<'_>, remote: Box<dyn AsyncMessageStream>) {
    let permit = router.resources.try_stream().unwrap();
    let reply_identity = router.startup.pending[0].destination.clone();
    router.startup.pending[0].future = Box::pin(async move {
        Ok(SessionCreateResult {
            permit,
            remote,
            reply_identity,
        })
    });
    assert!(
        router.poll_pending_create(&mut Context::from_waker(futures::task::noop_waker_ref()), 0)
    );
}

fn queue(source: &PacketSource, target: &NetLocation, data: &[u8]) {
    source
        .packets
        .lock()
        .unwrap()
        .push_back((target.clone(), data.to_vec()));
}
fn start(
    router: &mut UdpRouter<'_>,
    destination: &NetLocation,
    session_id: MessageSessionId,
    data: &[u8],
) {
    let mut cx = Context::from_waker(futures::task::noop_waker_ref());
    router.start_session_creation(
        &mut cx,
        InboundPacket {
            destination: destination.clone(),
            session_id,
        },
        data,
    );
}
async fn connected(router: &mut UdpRouter<'_>) {
    futures::future::poll_fn(|cx| {
        router.poll_pending_creates(cx);
        if router.startup.pending.is_empty() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    assert_eq!(router.sessions.len(), 1);
}
async fn written(router: &mut UdpRouter<'_>) {
    futures::future::poll_fn(|cx| {
        router.poll_outbound(cx, false);
        if router.outgoing.writes.is_empty() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
}
use crate::control::flows::{FlowContext, FlowRegistry};
use crate::control::tracked_stream::TrackedMessageStream;
fn register(
    registry: &Arc<FlowRegistry>,
    destination: &NetLocation,
) -> crate::control::flows::FlowGuard {
    FlowContext {
        registry: registry.clone(),
        generation: 1,
        inbound: "test".into(),
        scope: "root".into(),
        protocol: "Socks5".into(),
    }
    .register(
        "udp",
        &destination.clone().into(),
        vec!["DIRECT".into()],
        "all",
        Default::default(),
    )
}
fn tracked(
    guard: crate::control::flows::FlowGuard,
    state: &Arc<RemoteState>,
) -> Box<dyn AsyncMessageStream> {
    Box::new(TrackedMessageStream::new(
        Box::new(RecordingRemote {
            state: state.clone(),
        }),
        guard,
    ))
}
fn pending(router: &mut UdpRouter<'_>) {
    let mut cx = Context::from_waker(futures::task::noop_waker_ref());
    assert!(Pin::new(router).poll(&mut cx).is_pending());
}
fn assert_retained(router: &UdpRouter<'_>, id: SessionKey) {
    assert_eq!(router.responses.queue.len(), 1);
    assert_eq!(router.responses.queue[0].id, id);
}
