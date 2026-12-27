use super::test_io::H2Writes;
use super::*;
use crate::address::NetLocation;
use crate::async_stream::{AsyncTargetedMessageStream, test_streams::FlushGatedStream};
use crate::h2mux::{H2MuxClientSession, H2MuxOptions};
use crate::routing::ingress::{
    UdpSetup,
    fixed::{
        DeadlineProfile, EarlyAction, FixedError, FixedInbound, FixedRequest, FixedSetup,
        FixedUdpSetup,
    },
    targeted::TargetedUdpSetup,
    tests::PacketMode,
};
use crate::vless::VlessMessageStream;
use blazecore_application::datagram_setup::PeekRead;
use blazecore_domain::{datagram_setup::FIRST_DATAGRAM_PEEK, ingress::ReplyCheckpoint};
use std::{future::poll_fn, net::SocketAddr, pin::Pin};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::{Notify, oneshot};
use tokio_util::task::AbortOnDropHandle;
type Server = AbortOnDropHandle<io::Result<()>>;
struct Tunnel {
    client: h2::client::SendRequest<Bytes>,
    _driver: AbortOnDropHandle<Result<(), h2::Error>>,
}
impl Tunnel {
    async fn open(
        routes: H2MuxRoutes,
        resolver: Arc<dyn Resolver>,
        resources: &Arc<ResourceScope>,
        source: SocketAddr,
    ) -> (Self, Server) {
        let (peer, server) = transport(8192).await;
        let server_resources = resources.clone();
        let server = AbortOnDropHandle::new(tokio::spawn(async move {
            handle_h2mux_session_with_routes(
                PrependStream::new(FlushGatedStream::new(server).with_peer_addr(source), None),
                true,
                routes,
                resolver,
                &server_resources,
            )
            .await
        }));
        let (client, connection) = h2::client::handshake(peer).await.unwrap();
        let peer = Self {
            client,
            _driver: AbortOnDropHandle::new(tokio::spawn(connection)),
        };
        (peer, server)
    }
    async fn pair(resources: &Arc<ResourceScope>, size: usize) -> (Self, H2MuxServerSession) {
        let (peer, server) = transport(size).await;
        let (client, server) = tokio::join!(
            h2::client::handshake(peer),
            H2MuxServerSession::new(server, resources)
        );
        let (client, connection) = client.unwrap();
        (
            Self {
                client,
                _driver: AbortOnDropHandle::new(tokio::spawn(connection)),
            },
            server.unwrap(),
        )
    }
    fn send(&mut self, initial: Bytes) -> (h2::client::ResponseFuture, h2::SendStream<Bytes>) {
        let request = http::Request::builder()
            .method("CONNECT")
            .uri("mux.example:443")
            .body(())
            .unwrap();
        let (response, mut send) = self.client.send_request(request, false).unwrap();
        send.send_data(initial, false).unwrap();
        (response, send)
    }
    async fn start(&mut self, initial: Bytes) -> H2MuxStream {
        let (response, send) = self.send(initial);
        let response = response.await.unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        let mut peer = H2MuxStream::new(send, response.into_body());
        assert_eq!(
            peer.read_u8().await.unwrap(),
            super::super::h2mux_protocol::STATUS_SUCCESS
        );
        peer
    }
}
async fn transport(size: usize) -> (DuplexStream, DuplexStream) {
    let (mut peer, server) = tokio::io::duplex(size);
    SessionRequest::new(MuxProtocol::H2Mux, false)
        .write(&mut peer)
        .await
        .unwrap();
    (peer, server)
}
fn limited() -> Arc<ResourceScope> {
    crate::resources::test_support::new_scope(crate::config::GlobalLimits {
        max_streams: Some(1),
        ..Default::default()
    })
}
async fn abort(server: Server, resources: &ResourceScope) {
    assert_eq!(resources.snapshot().streams.active, 1);
    assert!(!server.is_finished());
    server.abort();
    assert!(server.await.unwrap_err().is_cancelled());
}
async fn released(resources: &ResourceScope) {
    while resources.snapshot().streams.active != 0 {
        tokio::task::yield_now().await;
    }
}
type AddressedPacket<'a> = (&'a str, &'a [u8], &'a str, &'a [u8]);
const ADDRESSED_PACKETS: [AddressedPacket<'static>; 2] = [
    (
        "192.0.2.10:5353",
        b"first",
        "198.51.100.12:1234",
        b"reply one",
    ),
    (
        "target.invalid:53",
        b"second",
        "[2001:db8::4]:8443",
        b"reply two",
    ),
];

mod addressed;
#[tokio::test]
async fn packet_addr_uses_injected_router_and_preserves_preread() {
    addressed::preserve().await;
}

mod fixed;
#[tokio::test]
async fn fixed_udp_acks_before_routing_and_relays_preread_once() {
    fixed::acknowledge().await;
}

mod datagrams;
#[tokio::test]
async fn fake_dns_udp_modes() {
    datagrams::fake().await;
}
#[tokio::test]
async fn udp_optimistic_failures_close_without_a_second_status() {
    datagrams::failures().await;
}

mod tcp;
#[tokio::test]
async fn fake_dns_adapter_contract() {
    tcp::fake().await;
}
#[tokio::test]
async fn sniffed_stream_preserves_lazy_status_early_data_and_half_close() {
    tcp::sniff().await;
}

mod idle;
#[tokio::test(start_paused = true)]
async fn idle_goaway_allows_existing_stream_to_finish() {
    idle::finish().await;
}
#[tokio::test(start_paused = true)]
async fn idle_goaway_bounds_stalled_stream_drain() {
    idle::stalled().await;
}
#[tokio::test]
async fn dropping_server_closes_driver_and_waiting_streams() {
    idle::dropping().await;
}
