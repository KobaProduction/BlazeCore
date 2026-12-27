use super::*;
use crate::routing::ingress::tests::{PacketMode, UdpCase, UdpFixture};
use crate::tcp::ingress::tests::FakeTcpCase;
pub(super) async fn udp() {
    timeout(Duration::from_secs(10), async {
        for fixed in [false, true] {
            for case in UdpCase::ALL {
                udp_case(fixed, case).await;
            }
        }
    })
    .await
    .unwrap();
}
async fn udp_case(fixed: bool, case: UdpCase) {
    let mut tasks = tokio::task::JoinSet::new();
    let resources = crate::resources::test_support::new_scope(Default::default());
    let fixture = UdpFixture::new(case, &mut tasks, &resources).await;
    let (server, mut peer) = duplex(8192);
    let session = forwarding_session(
        server,
        fixture.resolver.clone(),
        fixture.selector.clone(),
        true,
        &resources,
    );
    let server = run(&session, 2);
    for id in [2, 3] {
        exchange(&mut peer, &fixture, id, case, fixed).await;
        assert!(!session.is_closed.load(Ordering::Relaxed));
    }
    finish(tasks, session, server).await;
}
async fn finish(mut tasks: tokio::task::JoinSet<()>, session: Arc<AnyTlsSession>, server: Runner) {
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
    session.close().await;
    server.await.unwrap().unwrap();
}

fn packet_mode(fixed: bool) -> PacketMode {
    if fixed {
        PacketMode::Fixed
    } else {
        PacketMode::Uot
    }
}
async fn exchange(
    peer: &mut DuplexStream,
    fixture: &UdpFixture,
    id: u32,
    case: UdpCase,
    fixed: bool,
) {
    let mode = packet_mode(fixed);
    let eager = fixed && id == 2 && matches!(case, UdpCase::Dtls | UdpCase::StunHostname);
    let mut header = make_header(fixture, fixed);
    if eager {
        header.extend(fixture.request(mode));
    }
    send_syn(peer, id, header).await;
    let status = read_status(peer, id).await;
    assert_eq!(&status, &Frame::control(Command::SynAck, id).encode()[..]);
    // The second stream proves the session survives; DNS supports repeated queries.
    if id == 2 || case == UdpCase::Dns {
        send_and_read(peer, id, fixture, mode, eager).await;
    }
    peer.write_all(&Frame::control(Command::Fin, id).encode())
        .await
        .unwrap();
}
async fn send_and_read(
    peer: &mut DuplexStream,
    id: u32,
    fixture: &UdpFixture,
    mode: PacketMode,
    eager: bool,
) {
    if !eager {
        peer.write_all(&Frame::data(id, Bytes::from(fixture.request(mode))).encode())
            .await
            .unwrap();
    }
    read_reply(peer, id, fixture, mode).await;
}
fn make_header(fixture: &UdpFixture, fixed: bool) -> Vec<u8> {
    let magic = NetLocation::from_str(UOT_V2_MAGIC_ADDRESS, Some(0)).unwrap();
    let mut header = crate::socks_handler::write_location_to_vec(&magic).unwrap();
    header.extend(fixture.uot_header(fixed));
    header
}
async fn send_syn(peer: &mut DuplexStream, id: u32, header: Vec<u8>) {
    peer.write_all(&Frame::control(Command::Syn, id).encode())
        .await
        .unwrap();
    peer.write_all(&Frame::data(id, Bytes::from(header)).encode())
        .await
        .unwrap();
}
async fn read_status(peer: &mut DuplexStream, id: u32) -> [u8; 7] {
    let mut status = [0; 7];
    loop {
        peer.read_exact(&mut status).await.unwrap();
        if status[0] != Command::Fin as u8 {
            break;
        }
        assert_eq!(&status, &Frame::control(Command::Fin, id - 1).encode()[..]);
    }
    status
}
async fn read_reply(peer: &mut DuplexStream, id: u32, fixture: &UdpFixture, mode: PacketMode) {
    let mut reply = Vec::new();
    loop {
        let status = read_status(peer, id).await;
        assert_eq!(status[0], Command::Psh as u8);
        assert_eq!(&status[1..5], &id.to_be_bytes());
        let len = u16::from_be_bytes([status[5], status[6]]) as usize;
        let mut bytes = vec![0; len];
        peer.read_exact(&mut bytes).await.unwrap();
        reply.extend(bytes);
        if let Some(payload) = mode.reply(&fixture.target, &reply) {
            fixture.assert_reply(payload);
            break;
        }
    }
}
pub(super) async fn tcp() {
    timeout(Duration::from_secs(10), async {
        for version in [1, 2] {
            for case in [
                FakeTcpCase::Dns,
                FakeTcpCase::Tls,
                FakeTcpCase::Http,
                FakeTcpCase::Plain,
            ] {
                tcp_case(version, case).await;
            }
        }
    })
    .await
    .unwrap();
}
async fn tcp_case(version: u8, case: FakeTcpCase) {
    let mut tasks = tokio::task::JoinSet::new();
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (selector, resolver, target, payload) = case.fixture(&mut tasks, &resources).await;
    let (server, mut peer) = duplex(8192);
    let session = forwarding_session(server, resolver, selector, true, &resources);
    let server = run(&session, version);
    let header = crate::socks_handler::write_location_to_vec(&target).unwrap();
    send_syn(&mut peer, 2, header).await;
    if version == 2 {
        read_ack(&mut peer).await;
    }
    send_payload(&mut peer, payload).await;
    let reply = tcp_reply(&mut peer).await;
    case.assert_reply(&reply);
    assert!(!session.is_closed.load(Ordering::Relaxed));
    finish(tasks, session, server).await;
}
async fn read_ack(peer: &mut DuplexStream) {
    let mut status = [0; 7];
    peer.read_exact(&mut status).await.unwrap();
    assert_eq!(
        status.as_slice(),
        Frame::control(Command::SynAck, 2).encode().as_ref()
    );
}

async fn send_payload(peer: &mut DuplexStream, payload: Vec<u8>) {
    peer.write_all(&Frame::data(2, Bytes::from(payload)).encode())
        .await
        .unwrap();
    peer.write_all(&Frame::control(Command::Fin, 2).encode())
        .await
        .unwrap();
}
async fn tcp_reply(peer: &mut DuplexStream) -> Vec<u8> {
    let mut reply = Vec::new();
    loop {
        let mut header = [0; 7];
        peer.read_exact(&mut header).await.unwrap();
        assert_eq!(&header[1..5], &2u32.to_be_bytes());
        let length = u16::from_be_bytes([header[5], header[6]]) as usize;
        let mut data = vec![0; length];
        peer.read_exact(&mut data).await.unwrap();
        if header[0] == Command::Fin as u8 {
            assert_eq!(length, 0);
            break;
        }
        assert_eq!(header[0], Command::Psh as u8);
        reply.extend(data);
    }
    reply
}
