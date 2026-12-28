use super::*;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
pub(super) async fn exercise() {
    for (ipv6, dual_stack) in [(false, false), (true, false), (false, true)] {
        let mode = Mode { ipv6, dual_stack };
        for wrapped in [false, true] {
            mode.run(wrapped, mode.wildcard()).await;
        }
    }
    // An internal SOCKS handler has no configured listener family of its own.
    Mode {
        ipv6: true,
        dual_stack: false,
    }
    .run(true, Ipv4Addr::UNSPECIFIED.into())
    .await;
}
struct Mode {
    ipv6: bool,
    dual_stack: bool,
}
impl Mode {
    async fn run(&self, wrapped: bool, relay_ip: IpAddr) {
        let wildcard = self.wildcard();
        let loopback: IpAddr = if self.ipv6 { "::1" } else { "127.0.0.1" }.parse().unwrap();
        let listener = self.bind(wildcard);
        let echo = tokio::net::UdpSocket::bind((loopback, 0)).await.unwrap();
        let target = echo.local_addr().unwrap();
        let handler = server(relay_ip);
        let (mut control, task) = connect(listener, loopback, handler, wrapped).await;
        let relay = associate(&mut control, loopback).await;
        exchange(&echo, loopback, target, relay).await;
        drop(control);
        task.await.unwrap();
        let rebound = tokio::net::UdpSocket::bind(relay).await.unwrap();
        drop(rebound);
    }

    fn wildcard(&self) -> IpAddr {
        if self.ipv6 || self.dual_stack {
            "::"
        } else {
            "0.0.0.0"
        }
        .parse()
        .unwrap()
    }
    fn bind(&self, wildcard: IpAddr) -> TcpListener {
        let socket = if wildcard.is_ipv6() {
            let socket = tokio::net::TcpSocket::new_v6().unwrap();
            socket2::SockRef::from(&socket)
                .set_only_v6(!self.dual_stack)
                .unwrap();
            socket
        } else {
            tokio::net::TcpSocket::new_v4().unwrap()
        };
        socket.bind(SocketAddr::new(wildcard, 0)).unwrap();
        socket.listen(128).unwrap()
    }
}
fn server(wildcard: IpAddr) -> SocksTcpServerHandler {
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let resources = crate::resources::test_support::new_scope(Default::default());
    let selector = Arc::new(
        crate::tcp::tcp_client_handler_factory::create_test_selector(
            vec![crate::config::ResolvedRuleConfig::default()],
            resolver.clone(),
            &resources,
        )
        .unwrap(),
    );
    SocksTcpServerHandler::new(None, Some(wildcard), selector, resolver, &resources)
}
async fn connect(
    listener: TcpListener,
    loopback: IpAddr,
    handler: SocksTcpServerHandler,
    wrapped: bool,
) -> (TcpStream, tokio::task::JoinHandle<()>) {
    let addr = (loopback, listener.local_addr().unwrap().port());
    let control = TcpStream::connect(addr).await.unwrap();
    let (server, _) = listener.accept().await.unwrap();
    let stream: Box<dyn AsyncStream> = if wrapped {
        Box::new(crate::prepend_stream::PrependStream::new(server, None))
    } else {
        Box::new(server)
    };
    let task = tokio::spawn(async move {
        let TcpServerSetupResult::Session(session) =
            handler.setup_server_stream(stream).await.unwrap()
        else {
            panic!("expected UDP session")
        };
        session.await;
    });
    (control, task)
}
async fn associate(control: &mut TcpStream, loopback: IpAddr) -> SocketAddr {
    control
        .write_all(&[5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut method = [0; 2];
    control.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    let ipv6 = loopback.is_ipv6();
    let mut reply = vec![0; if ipv6 { 22 } else { 10 }];
    control.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply[..3], &[5, 0, 0]);
    let address = decode_address(&reply, ipv6);
    assert_eq!(address, loopback);
    SocketAddr::new(
        address,
        u16::from_be_bytes(reply[reply.len() - 2..].try_into().unwrap()),
    )
}
fn decode_address(reply: &[u8], ipv6: bool) -> IpAddr {
    if ipv6 {
        IpAddr::V6(std::net::Ipv6Addr::from(
            <[u8; 16]>::try_from(&reply[4..20]).unwrap(),
        ))
    } else {
        IpAddr::V4(std::net::Ipv4Addr::new(
            reply[4], reply[5], reply[6], reply[7],
        ))
    }
}
async fn exchange(echo: &UdpSocket, loopback: IpAddr, target: SocketAddr, relay: SocketAddr) {
    let udp = tokio::net::UdpSocket::bind((loopback, 0)).await.unwrap();
    let mut packet = vec![0, 0, 0];
    packet.extend_from_slice(
        &write_location_to_vec(&NetLocation::from_ip_addr(target.ip(), target.port())).unwrap(),
    );
    packet.extend_from_slice(b"relay");
    udp.send_to(&packet, relay).await.unwrap();
    let mut payload = [0; 64];
    let (count, from) = echo.recv_from(&mut payload).await.unwrap();
    assert_eq!(&payload[..count], b"relay");
    echo.send_to(&payload[..count], from).await.unwrap();
    let (count, _) = udp.recv_from(&mut payload).await.unwrap();
    assert_eq!(&payload[..count], &packet);
}
