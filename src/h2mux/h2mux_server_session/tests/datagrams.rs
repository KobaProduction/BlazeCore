use super::*;
use crate::routing::ingress::tests::{UdpCase, UdpFixture};
pub(super) async fn fake() {
    timeout(Duration::from_secs(10), async {
        for packet_addr in [false, true] {
            for case in UdpCase::ALL {
                exercise(case, packet_addr).await;
            }
        }
    })
    .await
    .unwrap();
}
async fn exercise(case: UdpCase, packet_addr: bool) {
    let mut tasks = JoinSet::new();
    let resources = crate::resources::test_support::new_scope(Default::default());
    let fixture = UdpFixture::new(case, &mut tasks, &resources).await;
    let mode = packet_mode(packet_addr);
    let (mut tunnel, mut server) = Tunnel::pair(&resources, 65536).await;
    let response_gated = !packet_addr && case == UdpCase::Stun;
    let initial = initial(&fixture, mode, response_gated);
    let (response, send) = tunnel.send(initial);
    let _handler = serve(&mut server, &fixture, &resources, packet_addr).await;
    let mut peer = open(response, send).await;
    if response_gated {
        peer.write_all(&fixture.request(mode)).await.unwrap();
    }
    fixture.read_reply(&mut peer, mode).await;
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
}
fn packet_mode(packet_addr: bool) -> PacketMode {
    if packet_addr {
        PacketMode::Socks
    } else {
        PacketMode::Fixed
    }
}
fn initial(fixture: &UdpFixture, mode: PacketMode, gated: bool) -> Bytes {
    let packet_addr = matches!(mode, PacketMode::Socks);
    let mut bytes = StreamRequest::udp(fixture.target.clone(), packet_addr)
        .encode()
        .unwrap();
    if !gated {
        bytes.extend(fixture.request(mode));
    }
    Bytes::from(bytes)
}
async fn serve(
    server: &mut H2MuxServerSession,
    fixture: &UdpFixture,
    resources: &Arc<ResourceScope>,
    packet_addr: bool,
) -> Server {
    let inbound = server.accept().await.unwrap();
    assert_eq!(inbound.request.packet_addr, packet_addr);
    assert!(inbound.request.is_udp());
    tokio_util::task::AbortOnDropHandle::new(tokio::spawn(stream_fixture(
        inbound,
        true,
        fixture.selector.clone(),
        fixture.resolver.clone(),
        resources,
    )))
}
async fn open(response: h2::client::ResponseFuture, send: h2::SendStream<Bytes>) -> H2MuxStream {
    let response = response.await.unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);
    let mut peer = H2MuxStream::new(send, response.into_body());
    assert_eq!(
        peer.read_u8().await.unwrap(),
        super::super::super::h2mux_protocol::STATUS_SUCCESS
    );
    peer
}
pub(super) async fn failures() {
    timeout(Duration::from_secs(5), async {
        for blocked in [true, false] {
            fail(blocked).await;
        }
    })
    .await
    .unwrap();
}
async fn fail(blocked: bool) {
    use crate::routing::ingress::tests::protocol_failure_selector;
    let resources = crate::resources::test_support::new_scope(Default::default());
    let target = NetLocation::from_str("192.0.2.1:443", None).unwrap();
    let (mut tunnel, mut server) = Tunnel::pair(&resources, 8192).await;
    let (response, send) = tunnel.send(Bytes::from(
        StreamRequest::udp(target.clone(), false).encode().unwrap(),
    ));
    let inbound = server.accept().await.unwrap();
    let handler = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(stream_fixture(
        inbound,
        true,
        protocol_failure_selector(blocked),
        Arc::new(crate::resolver::NativeResolver),
        &resources,
    )));
    let mut peer = H2MuxStream::new(send, response.await.unwrap().into_body());
    send_packet(&mut peer, &target).await;
    assert_failure(peer, handler, blocked).await;
}
async fn send_packet(peer: &mut H2MuxStream, target: &NetLocation) {
    assert_eq!(
        peer.read_u8().await.unwrap(),
        super::super::super::h2mux_protocol::STATUS_SUCCESS
    );
    peer.write_all(&PacketMode::Fixed.packet(target, &crate::sniff::udp::tests::stun_packet()))
        .await
        .unwrap();
    peer.flush().await.unwrap();
}
async fn assert_failure(mut peer: H2MuxStream, handler: Server, blocked: bool) {
    assert_eq!(
        handler.await.unwrap().unwrap_err().kind(),
        if blocked {
            io::ErrorKind::ConnectionRefused
        } else {
            io::ErrorKind::PermissionDenied
        }
    );
    let mut extra = Vec::new();
    let _ = peer.read_to_end(&mut extra).await;
    assert!(extra.is_empty(), "second status after optimistic success");
}
