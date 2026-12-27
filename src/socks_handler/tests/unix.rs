use super::*;
use crate::config::ResolvedServerProxyConfig::{Mixed, Socks};
use crate::tcp::tcp_server_handler_factory::{HandlerServices, create_tcp_server_handler_shared};
use tokio::net::{UdpSocket, UnixStream};
pub(super) async fn exercise() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
    let selector = selector(&resolver, &resources);
    for protocol in protocols() {
        let handler = create_tcp_server_handler_shared(
            protocol,
            &selector,
            &resolver,
            None,
            &mut HandlerServices::new(&resources).with_unix_udp_control(),
        )
        .unwrap();
        run(handler).await;
    }
}

fn selector(
    resolver: &Arc<dyn Resolver>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> Arc<ClientProxySelector> {
    Arc::new(
        crate::tcp::tcp_client_handler_factory::create_test_selector(
            vec![crate::config::ResolvedRuleConfig::default()],
            resolver.clone(),
            resources,
        )
        .unwrap(),
    )
}
fn protocols() -> [crate::config::ResolvedServerProxyConfig; 2] {
    [
        Socks {
            username: None,
            password: None,
            udp_enabled: true,
        },
        Mixed {
            username: None,
            password: None,
            udp_enabled: true,
        },
    ]
}
async fn run(handler: Box<dyn TcpServerHandler>) {
    let (mut control, server) = UnixStream::pair().unwrap();
    let task = tokio::spawn(async move {
        let TcpServerSetupResult::Session(session) =
            handler.setup_server_stream(Box::new(server)).await.unwrap()
        else {
            panic!("expected UDP session");
        };
        session.await;
    });
    let relay = associate(&mut control).await;
    exchange(relay).await;
    drop(control);
    task.await.unwrap();
}
async fn associate(control: &mut UnixStream) -> (Ipv4Addr, u16) {
    control.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0; 2];
    control.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    control
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut reply = [0; 10];
    control.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply[..8], &[5, 0, 0, 1, 127, 0, 0, 1]);
    (
        Ipv4Addr::LOCALHOST,
        u16::from_be_bytes([reply[8], reply[9]]),
    )
}
async fn exchange(relay: (Ipv4Addr, u16)) {
    let echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target = echo.local_addr().unwrap();
    let mut packet = vec![];
    crate::socks5_udp_relay::encode_socks5_udp_packet(
        &NetLocation::from_ip_addr(target.ip(), target.port()),
        b"relay",
        &mut packet,
    );
    udp.send_to(&packet, relay).await.unwrap();
    let mut payload = [0; 64];
    let (count, from) = echo.recv_from(&mut payload).await.unwrap();
    assert_eq!(&payload[..count], b"relay");
    echo.send_to(&payload[..count], from).await.unwrap();
    let (count, from) = udp.recv_from(&mut payload).await.unwrap();
    assert_eq!(from, SocketAddr::from(relay));
    assert_eq!(&payload[..count], &packet);
}
