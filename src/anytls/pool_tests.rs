use super::anytls_types::{Command, FRAME_HEADER_SIZE, Frame, FrameCodec};
use super::{AnyTlsClientHandler, PaddingFactory, PoolOptions};
use crate::{
    address::{NetLocation, ResolvedLocation},
    async_stream::{AsyncMessageStream, AsyncShutdownMessageExt, AsyncStream},
    tcp::{
        carrier_dialer::{CarrierDialer, RouteKey},
        tcp_handler::{ClientTransport, TcpClientHandler},
    },
};
use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, ReadBuf},
    sync::mpsc,
};

mod reference_peer;
mod xhttp;

#[derive(Debug)]
struct Dialer {
    key: RouteKey,
    calls: AtomicUsize,
    peers: mpsc::UnboundedSender<tokio::io::DuplexStream>,
}

#[async_trait]
impl CarrierDialer for Dialer {
    fn route_key(&self) -> &RouteKey {
        &self.key
    }
    async fn open_stream(&self) -> io::Result<Box<dyn AsyncStream>> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let (client, peer) = tokio::io::duplex(4096);
        self.peers.send(peer).map_err(io::Error::other)?;
        Ok(Box::new(client))
    }
}

fn dialer(
    id: usize,
) -> (
    Arc<Dialer>,
    mpsc::UnboundedReceiver<tokio::io::DuplexStream>,
) {
    let (peers, rx) = mpsc::unbounded_channel();
    (
        Arc::new(Dialer {
            key: RouteKey(vec![id]),
            calls: AtomicUsize::new(0),
            peers,
        }),
        rx,
    )
}

fn transport<D: CarrierDialer + 'static>(dialer: &Arc<D>) -> ClientTransport<'static> {
    let route = dialer.clone();
    let dialer = dialer.clone();
    ClientTransport {
        route,
        open: Box::pin(async move { dialer.open_stream().await }),
    }
}

fn handler(options: PoolOptions) -> AnyTlsClientHandler {
    AnyTlsClientHandler::with_options(
        "test".into(),
        Arc::new(PaddingFactory::new(b"stop=1\n0=0-0").unwrap()),
        true,
        options,
    )
}

fn configured_handler(config: serde_json::Value) -> Box<dyn TcpClientHandler> {
    crate::tcp::tcp_client_handler_factory::create_tcp_client_handler(
        crate::config::test_support::from_json(config).unwrap(),
        &NetLocation::from_str("127.0.0.1:443", None).unwrap(),
        Arc::new(crate::resolver::NativeResolver::new()),
    )
    .unwrap()
}

fn target() -> ResolvedLocation {
    NetLocation::from_str("127.0.0.1:12345", None)
        .unwrap()
        .into()
}

async fn connect<D: CarrierDialer + 'static>(
    handler: &dyn TcpClientHandler,
    dialer: &Arc<D>,
) -> Box<dyn AsyncStream> {
    handler
        .connect_client_tcp(transport(dialer), target())
        .await
        .unwrap()
        .client_stream
}

struct Peer<T = tokio::io::DuplexStream> {
    io: T,
    buffer: BytesMut,
}

impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> Peer<T> {
    async fn new(mut io: T) -> Self {
        let mut auth = [0; 34];
        io.read_exact(&mut auth).await.unwrap();
        let padding = u16::from_be_bytes([auth[32], auth[33]]) as usize;
        io.read_exact(&mut vec![0; padding]).await.unwrap();
        Self {
            io,
            buffer: BytesMut::new(),
        }
    }
    async fn frame(&mut self) -> Frame {
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Some(frame) = FrameCodec::decode(&mut self.buffer).unwrap() {
                    return frame;
                }
                assert_ne!(self.io.read_buf(&mut self.buffer).await.unwrap(), 0);
            }
        })
        .await
        .unwrap()
    }
    async fn send(&mut self, cmd: Command, id: u32, data: &[u8]) {
        let mut buffer = BytesMut::new();
        Frame::with_data(cmd, id, Bytes::copy_from_slice(data))
            .encode_into(&mut buffer)
            .unwrap();
        self.io.write_all(&buffer).await.unwrap();
        self.io.flush().await.unwrap();
    }
    async fn opened(&mut self, id: u32) {
        if id == 1 {
            assert_eq!(self.frame().await.cmd, Command::Settings);
        }
        let syn = self.frame().await;
        assert_eq!((syn.cmd, syn.stream_id), (Command::Syn, id));
        assert_eq!(self.frame().await.cmd, Command::Psh);
    }
}

async fn settle() {
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
}

async fn warm_v2_second_lease(
    handler: &AnyTlsClientHandler,
    dialer: &Arc<Dialer>,
    peers: &mut mpsc::UnboundedReceiver<tokio::io::DuplexStream>,
) -> (Box<dyn AsyncStream>, Peer) {
    let stream = connect(handler, dialer).await;
    let mut peer = Peer::new(peers.recv().await.unwrap()).await;
    peer.opened(1).await;
    peer.send(Command::ServerSettings, 0, b"v=2").await;
    settle().await;
    drop(stream);
    assert_eq!(peer.frame().await.cmd, Command::Fin);
    let stream = connect(handler, dialer).await;
    peer.opened(2).await;
    (stream, peer)
}

async fn assert_message_echo(
    stream: &mut dyn AsyncMessageStream,
    payload: &[u8],
    buffer: &mut [u8],
) {
    futures::future::poll_fn(|cx| Pin::new(&mut *stream).poll_write_message(cx, payload))
        .await
        .unwrap();
    futures::future::poll_fn(|cx| Pin::new(&mut *stream).poll_flush_message(cx))
        .await
        .unwrap();
    let mut response = ReadBuf::new(buffer);
    futures::future::poll_fn(|cx| Pin::new(&mut *stream).poll_read_message(cx, &mut response))
        .await
        .unwrap();
    assert_eq!(response.filled(), payload);
}

mod reuse;
#[tokio::test]
async fn transport_wrappers_run_in_order_only_on_pool_miss() {
    reuse::wrappers().await;
}
#[tokio::test]
async fn invalid_destination_does_not_consume_an_idle_session() {
    reuse::invalid().await;
}

#[derive(Default)]
struct WakeCount(AtomicUsize);

impl std::task::Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

mod leases;
#[tokio::test]
async fn attachment_after_writer_disposal_returns_exactly_one_lease() {
    leases::attach().await;
}
#[tokio::test]
async fn retained_terminal_streams_release_cancelled_write_reservations() {
    leases::retained().await;
}
#[tokio::test]
async fn handoff_retains_session_when_completion_wakes_stream_drop() {
    leases::handoff().await;
}
#[test]
fn terminal_completion_disposes_stale_waker_outside_lifecycle_lock() {
    leases::stale();
}

mod pending;
#[tokio::test(start_paused = true)]
async fn watchdog_excludes_previous_lease_backlog() {
    pending::backlog().await;
}
#[tokio::test]
async fn peer_fin_wakes_pending_write_flush_and_shutdown() {
    pending::wake().await;
}

#[tokio::test]
async fn terminal_uot_shutdown_does_not_flush_a_new_lease() {
    use crate::vless::VlessMessageStream;

    let handler = handler(PoolOptions::default());
    let (dialer, mut peers) = dialer(1);
    let stream = connect(&handler, &dialer).await;
    let mut peer = Peer::new(peers.recv().await.unwrap()).await;
    peer.opened(1).await;
    peer.send(Command::Fin, 1, b"").await;
    settle().await;
    let mut next = connect(&handler, &dialer).await;
    peer.opened(2).await;
    next.write_all(&[7; 32000]).await.unwrap();
    settle().await;
    let mut udp = VlessMessageStream::new(stream);
    tokio::time::timeout(Duration::from_secs(1), udp.shutdown_message())
        .await
        .expect("terminal UoT shutdown waited on a different lease")
        .unwrap();
    assert_eq!(dialer.calls.load(Ordering::Relaxed), 1);
}

mod relay;
#[tokio::test]
async fn peer_fin_preserves_buffered_response_during_a_relay_upload() {
    relay::buffered().await;
}
#[tokio::test]
async fn sequential_shutdown_drop_and_peer_fin_reuse_exactly_once() {
    relay::sequential().await;
}
#[tokio::test]
async fn concurrent_leases_mru_and_route_isolation() {
    relay::concurrent().await;
}
#[tokio::test]
async fn warm_v2_uot_header_precedes_ack_and_pool_is_shared_with_tcp() {
    relay::uot().await;
}

#[tokio::test(start_paused = true)]
async fn version_one_warm_opens_have_no_watchdog() {
    let handler = handler(PoolOptions::default());
    let (dialer, mut peers) = dialer(1);
    let stream = connect(&handler, &dialer).await;
    let mut peer = Peer::new(peers.recv().await.unwrap()).await;
    peer.opened(1).await;
    drop(stream);
    assert_eq!(peer.frame().await.cmd, Command::Fin);
    let mut stream = connect(&handler, &dialer).await;
    peer.opened(2).await;
    tokio::time::advance(Duration::from_secs(4)).await;
    settle().await;
    stream.write_all(b"live").await.unwrap();
    assert_eq!(peer.frame().await.data.as_ref(), b"live");
    assert_eq!(dialer.calls.load(Ordering::Relaxed), 1);
}

#[tokio::test(start_paused = true)]
async fn watchdog_disarms_on_a_non_stream_control_header() {
    let handler = handler(PoolOptions::default());
    let (dialer, mut peers) = dialer(1);
    let mut stream = connect(&handler, &dialer).await;
    let mut peer = Peer::new(peers.recv().await.unwrap()).await;
    peer.opened(1).await;
    peer.send(Command::ServerSettings, 0, b"v=2").await;
    peer.send(Command::Psh, 1, b"ready").await;
    stream.read_exact(&mut [0; 5]).await.unwrap();
    drop(stream);
    assert_eq!(peer.frame().await.cmd, Command::Fin);
    let mut stream = connect(&handler, &dialer).await;
    peer.opened(2).await;
    peer.send(Command::HeartResponse, 0, b"").await;
    settle().await;
    tokio::time::advance(Duration::from_secs(4)).await;
    settle().await;
    stream.write_all(b"live").await.unwrap();
    assert_eq!(peer.frame().await.data.as_ref(), b"live");
}

mod watchdog;
#[tokio::test(start_paused = true)]
async fn watchdog_accepts_data_without_ack_and_retires_silent_carriers() {
    watchdog::silent().await;
}
#[tokio::test(start_paused = true)]
async fn watchdog_disarms_before_a_slow_response_payload_arrives() {
    watchdog::slow().await;
}
#[tokio::test(start_paused = true)]
async fn watchdog_does_not_disarm_on_an_incomplete_header() {
    watchdog::partial().await;
}
#[tokio::test(start_paused = true)]
async fn watchdog_does_not_reuse_an_old_header_for_the_next_lease() {
    watchdog::stale().await;
}

#[tokio::test(start_paused = true)]
async fn local_completion_does_not_disarm_the_warm_open_watchdog() {
    for shutdown in [false, true] {
        let handler = handler(PoolOptions::default());
        let (dialer, mut peers) = dialer(1);
        let (mut stream, mut peer) = warm_v2_second_lease(&handler, &dialer, &mut peers).await;
        if shutdown {
            stream.shutdown().await.unwrap();
        }
        drop(stream);
        assert_eq!(peer.frame().await.cmd, Command::Fin);
        tokio::time::advance(Duration::from_secs(4)).await;
        settle().await;
        let _next = connect(&handler, &dialer).await;
        assert_eq!(
            dialer.calls.load(Ordering::Relaxed),
            2,
            "shutdown={shutdown}"
        );
    }
}

#[tokio::test]
async fn negative_ack_surfaces_error_without_poisoning_carrier() {
    let handler = handler(PoolOptions::default());
    let (dialer, mut peers) = dialer(1);
    let mut stream = connect(&handler, &dialer).await;
    let mut peer = Peer::new(peers.recv().await.unwrap()).await;
    peer.opened(1).await;
    peer.send(Command::SynAck, 1, b"refused").await;
    assert_eq!(
        stream.read(&mut [0; 1]).await.unwrap_err().kind(),
        io::ErrorKind::ConnectionRefused
    );
    assert!(stream.write_all(b"late").await.is_err());
    assert_eq!(peer.frame().await.cmd, Command::Fin);
    let _next = connect(&handler, &dialer).await;
    peer.opened(2).await;
    assert_eq!(dialer.calls.load(Ordering::Relaxed), 1);
}

mod expiry;
#[tokio::test(start_paused = true)]
async fn expiry_minimum_dead_idle_and_handler_drop() {
    expiry::minimum().await;
}
#[tokio::test(start_paused = true)]
async fn configured_short_intervals_are_normalized_and_reaper_restarts() {
    expiry::intervals().await;
}
#[tokio::test]
async fn disable_reuse_and_closed_idle_require_fresh_dials() {
    expiry::disabled().await;
}
#[test]
fn configuration_defaults_and_offline_construction() {
    expiry::defaults();
}

#[async_trait]
impl crate::tcp::socket_connector::SocketConnector for Dialer {
    async fn connect(
        &self,
        _: &Arc<dyn crate::resolver::Resolver>,
        _: &ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncStream>> {
        self.open_stream().await
    }
    async fn connect_udp_bidirectional(
        &self,
        _: &Arc<dyn crate::resolver::Resolver>,
        _: ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn bind_interface(&self) -> Option<&str> {
        None
    }
}

mod chains;
#[tokio::test]
async fn chains_reuse_tls_once_per_selected_prefix_for_tcp_and_udp() {
    chains::reuse().await;
}
#[tokio::test]
async fn dropping_chained_idle_pools_closes_every_carrier() {
    chains::close().await;
}

mod negotiated;
#[tokio::test]
async fn negotiated_padding_is_shared_with_new_sessions_and_invalid_updates_are_ignored() {
    negotiated::shared().await;
}

mod negotiation;
#[tokio::test]
async fn negotiated_padding_updates_live_writers_without_resetting_counters() {
    negotiation::live().await;
}

mod warm_failure;
#[tokio::test]
async fn cancelled_or_failed_warm_uot_setup_retires_without_replay() {
    tokio::time::timeout(Duration::from_secs(3), async {
        for cancel in [false, true] {
            warm_failure::check(cancel).await;
        }
    })
    .await
    .unwrap();
}

#[derive(Debug)]
struct NetworkDialer {
    address: String,
    calls: AtomicUsize,
    key: RouteKey,
}

#[async_trait]
impl CarrierDialer for NetworkDialer {
    fn route_key(&self) -> &RouteKey {
        &self.key
    }
    async fn open_stream(&self) -> io::Result<Box<dyn AsyncStream>> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(Box::new(
            tokio::net::TcpStream::connect(&self.address).await?,
        ))
    }
}
