use super::*;
use std::net::SocketAddr;
use tokio::net::{TcpListener, UdpSocket};
pub(super) async fn primary() {
    for system_pair in [true, false] {
        let (tcp, udp) = crate::dns::bind_tcp_and_udp().await;
        let address = udp.local_addr().unwrap();
        let servers = servers(address, system_pair);
        let mut options = ResolverOpts::default();
        options.timeout = Duration::from_millis(100);
        options.attempts = 1;
        let raw = RawDnsExchange::new(servers, exchange(address, false).provider, options);
        if system_pair {
            paired(raw, tcp).await;
        } else {
            unpaired(raw, tcp).await;
        }
    }
}
fn servers(address: SocketAddr, system_pair: bool) -> Vec<NameServerConfig> {
    let mut udp_config = ConnectionConfig::udp();
    udp_config.port = address.port();
    let mut tcp_config = ConnectionConfig::tcp();
    tcp_config.port = address.port();
    if system_pair {
        vec![NameServerConfig::new(
            address.ip(),
            true,
            vec![udp_config, tcp_config],
        )]
    } else {
        vec![
            NameServerConfig::new(address.ip(), true, vec![udp_config]),
            NameServerConfig::new(address.ip(), true, vec![tcp_config]),
        ]
    }
}
async fn paired(raw: RawDnsExchange, tcp: TcpListener) {
    assert_eq!(
        raw.exchange(request().to_vec().unwrap())
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(20), tcp.accept())
            .await
            .is_err()
    );
}
async fn unpaired(raw: RawDnsExchange, tcp: TcpListener) {
    let server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
        let (mut stream, _) = tcp.accept().await.unwrap();
        let answer = read_tcp(&mut stream).await.into_response();
        write_tcp(&mut stream, answer).await;
    }));
    let answer = raw.exchange(request().to_vec().unwrap()).await.unwrap();
    assert_eq!(Message::from_vec(&answer).unwrap().metadata.id, 17);
    server.await.unwrap();
}
fn upstream(socket: &UdpSocket, server_index: usize, mut config: ConnectionConfig) -> Upstream {
    config.port = socket.local_addr().unwrap().port();
    Upstream {
        server_index,
        ip: "127.0.0.1".parse().unwrap(),
        config,
        connection: Mutex::new(None),
    }
}
pub(super) async fn healthy() {
    for (system_pair, extra_silent) in [(false, false), (true, false), (true, true)] {
        let silent = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let second_silent = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let healthy = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let mut raw = silent_primary(&silent, system_pair);
        if extra_silent {
            raw.upstreams
                .push(upstream(&second_silent, 1, ConnectionConfig::udp()));
        }
        raw.upstreams
            .push(upstream(&healthy, 2, ConnectionConfig::udp()));
        respond(raw, healthy).await;
    }
}
async fn respond(raw: RawDnsExchange, healthy: UdpSocket) {
    let server = tokio::spawn(async move {
        let mut bytes = [0; 2048];
        let (len, peer) = healthy.recv_from(&mut bytes).await.unwrap();
        let reply = Message::from_vec(&bytes[..len]).unwrap().into_response();
        healthy
            .send_to(&reply.to_vec().unwrap(), peer)
            .await
            .unwrap();
    });
    let answer = raw.exchange(request().to_vec().unwrap()).await.unwrap();
    assert_eq!(Message::from_vec(&answer).unwrap().metadata.id, 17);
    server.await.unwrap();
}
pub(super) async fn pending() {
    for completed in [false, true] {
        let silent = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let mut address = silent.local_addr().unwrap();
        address.set_ip("127.0.0.1".parse().unwrap());
        let mut raw = exchange(address, false);
        raw.context.options.timeout = Duration::from_millis(30);
        add_pending_tcp(&mut raw, address, completed).await;
        let error = raw.exchange(request().to_vec().unwrap()).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(!crate::resolver::dns_setup_pending(&error));
    }
}
async fn setup(completed: bool) -> Connection {
    let (finished, done) = tokio::sync::oneshot::channel();
    let setup = connection_setup(
        Box::pin(async move {
            if !completed {
                futures::future::pending::<()>().await;
            }
            let _ = finished.send(());
            Err(NetError::Timeout)
        }),
        tokio::time::Instant::now() + Duration::from_secs(1),
    );
    if completed {
        done.await.unwrap();
    }
    assert!(setup.peek().is_none());
    setup
}

fn silent_primary(silent: &UdpSocket, system_pair: bool) -> RawDnsExchange {
    let mut raw = exchange(silent.local_addr().unwrap(), false);
    raw.context.options.timeout = Duration::from_millis(200);
    if system_pair {
        raw.upstreams
            .push(upstream(silent, 0, ConnectionConfig::tcp()));
    }
    raw.upstreams[0].ip = "127.0.0.1".parse().unwrap();
    raw
}

async fn add_pending_tcp(raw: &mut RawDnsExchange, address: SocketAddr, completed: bool) {
    let mut config = ConnectionConfig::tcp();
    config.port = address.port();
    let setup = setup(completed).await;
    raw.upstreams.push(Upstream {
        server_index: 0,
        ip: address.ip(),
        config,
        connection: Mutex::new(Some(setup)),
    });
}
