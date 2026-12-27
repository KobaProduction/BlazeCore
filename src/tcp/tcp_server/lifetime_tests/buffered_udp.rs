use super::*;
use crate::routing::ingress::tests::{PacketMode, UdpCase, UdpFixture, protocol_failure_selector};
use tokio::io::{AsyncReadExt, DuplexStream};

#[tokio::test]
async fn fake_dns_udp_modes() {
    let resources = resources();
    timeout(Duration::from_secs(10), async {
        for fixed in [false, true] {
            for case in UdpCase::ALL {
                check_mode(case, fixed, &resources).await;
            }
        }
    })
    .await
    .unwrap();
}
async fn check_mode(case: UdpCase, fixed: bool, resources: &Arc<ResourceScope>) {
    let mut tasks = tokio::task::JoinSet::new();
    let fixture = UdpFixture::new(case, &mut tasks, resources).await;
    let mode = if fixed {
        PacketMode::Fixed
    } else {
        PacketMode::Uot
    };
    let handler = socks(&fixture, resources);
    let (mut peer, _server) = spawn_stream(resources.clone(), handler, fixture.resolver.clone());
    authenticate(&mut peer).await;

    peer.write_all(&fixture.uot_header(fixed)).await.unwrap();
    peer.write_all(&fixture.request(mode)).await.unwrap();
    fixture.read_reply(&mut peer, mode).await;
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
}
fn socks(fixture: &UdpFixture, resources: &Arc<ResourceScope>) -> Arc<dyn TcpServerHandler> {
    Arc::new(crate::socks_handler::SocksTcpServerHandler::new(
        None,
        Some("127.0.0.1".parse().unwrap()),
        fixture.selector.clone(),
        fixture.resolver.clone(),
        resources,
    ))
}
async fn authenticate(mut peer: &mut DuplexStream) {
    peer.write_all(&[5, 1, 0]).await.unwrap();
    let mut auth = [0; 2];
    peer.read_exact(&mut auth).await.unwrap();
    assert_eq!(auth, [5, 0]);
    let magic = NetLocation::from_str(crate::uot::UOT_V2_MAGIC_ADDRESS, Some(0)).unwrap();
    let mut request = vec![5, 1, 0];
    request.extend(crate::socks_handler::write_location_to_vec(&magic).unwrap());
    peer.write_all(&request).await.unwrap();
    let mut status = [0; 3];
    peer.read_exact(&mut status).await.unwrap();
    assert_eq!(status, [5, 0, 0]);
    crate::socks_handler::read_location_direct(&mut peer)
        .await
        .unwrap();
}
#[derive(Debug)]
struct BufferedUdpHandler {
    selector: Arc<ClientProxySelector>,
    target: NetLocation,
}

#[async_trait]
impl TcpServerHandler for BufferedUdpHandler {
    async fn setup_server_stream(
        &self,
        stream: Box<dyn AsyncStream>,
    ) -> io::Result<TcpServerSetupResult> {
        let mut stream = tokio::io::BufStream::new(stream);
        stream.write_all(b"ready").await?;
        Ok(TcpServerSetupResult::FixedUdp {
            remote_location: self.target.clone(),
            stream: Box::new(crate::vless::VlessMessageStream::new(stream)),
            need_initial_flush: true,
            ingress: FixedUdpIngress::new(self.selector.clone()),
        })
    }
}

#[tokio::test]
async fn udp_sniff_flushes_buffered_success_before_waiting_for_a_packet() {
    let resources = resources();
    timeout(Duration::from_secs(5), async {
        let mut tasks = tokio::task::JoinSet::new();
        let fixture = UdpFixture::new(UdpCase::Stun, &mut tasks, &resources).await;
        let handler = buffered(fixture.selector.clone(), fixture.target.clone());
        let (mut peer, forwarding) =
            spawn_stream(resources.clone(), handler, fixture.resolver.clone());
        ready(&mut peer).await;
        peer.write_all(&fixture.request(PacketMode::Fixed))
            .await
            .unwrap();
        fixture.read_reply(&mut peer, PacketMode::Fixed).await;
        peer.shutdown().await.unwrap();
        forwarding.await.unwrap().unwrap();
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
    })
    .await
    .unwrap();
}
async fn ready(peer: &mut DuplexStream) {
    let mut status = [0; 5];
    peer.read_exact(&mut status).await.unwrap();
    assert_eq!(&status, b"ready");
}
#[tokio::test]
async fn udp_sniff_failures_close_after_buffered_success_without_another_response() {
    let resources = resources();
    timeout(Duration::from_secs(5), async {
        for (failure, kind, message) in failures() {
            check_failure(&resources, failure, kind, message).await;
        }
    })
    .await
    .unwrap();
}
fn failures() -> [(&'static str, io::ErrorKind, &'static str); 3] {
    [
        (
            "block",
            io::ErrorKind::ConnectionRefused,
            "Blocked bidirectional udp forward",
        ),
        (
            "dial",
            io::ErrorKind::PermissionDenied,
            "test UDP dial failure",
        ),
        ("read", io::ErrorKind::UnexpectedEof, ""),
    ]
}
async fn check_failure(
    resources: &Arc<ResourceScope>,
    failure: &str,
    kind: io::ErrorKind,
    message: &str,
) {
    let target = NetLocation::from_str("192.0.2.1:443", None).unwrap();
    let selector = protocol_failure_selector(failure == "block");
    let handler = buffered(selector, target.clone());
    let (mut peer, forwarding) = spawn_stream(
        resources.clone(),
        handler,
        Arc::new(crate::resolver::NativeResolver),
    );
    ready(&mut peer).await;
    send_failure(&mut peer, &target, failure).await;
    let mut extra = Vec::new();
    peer.read_to_end(&mut extra).await.unwrap();
    assert!(extra.is_empty(), "second response after success: {failure}");
    let error = forwarding.await.unwrap().unwrap_err();
    assert_eq!(error.kind(), kind, "{failure}: {error}");
    if failure != "read" {
        assert_eq!(error.to_string(), message);
    }
}
async fn send_failure(peer: &mut DuplexStream, target: &NetLocation, failure: &str) {
    if failure == "read" {
        peer.write_all(&[0, 20, 0]).await.unwrap();
        peer.shutdown().await.unwrap();
    } else {
        peer.write_all(&PacketMode::Fixed.packet(target, &crate::sniff::udp::tests::stun_packet()))
            .await
            .unwrap();
    }
}

fn buffered(selector: Arc<ClientProxySelector>, target: NetLocation) -> Arc<BufferedUdpHandler> {
    Arc::new(BufferedUdpHandler { selector, target })
}
