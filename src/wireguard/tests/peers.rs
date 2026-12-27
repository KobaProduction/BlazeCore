use super::*;
use crate::ip_stack::udp::UdpConnection;
use tokio::sync::{mpsc, oneshot};
type Rebind = oneshot::Sender<()>;

async fn forward(back: &UdpSocket, port: u16, outbound: &mut [u8]) {
    let len = outbound.len();
    back.send_to(&outbound[..len], ("127.0.0.1", port))
        .await
        .unwrap();
    if outbound.first() == Some(&4) && len > 32 {
        back.send_to(&outbound[..len], ("127.0.0.1", port))
            .await
            .unwrap();
        outbound[len - 1] ^= 0x80;
        back.send_to(&outbound[..len], ("127.0.0.1", port))
            .await
            .unwrap();
    }
}

async fn relay(
    front: UdpSocket,
    mut back: UdpSocket,
    port: u16,
    mut commands: mpsc::Receiver<Rebind>,
) {
    let mut outbound = [0; 65536];
    let mut inbound = [0; 65536];
    let mut client = None;
    loop {
        tokio::select! {
                            _packet = front.recv_from(&mut outbound) => {
                                let (len, source) = _packet.unwrap(); client = Some(source);
        forward(&back,port,&mut outbound[..len]).await;
                            }
                            _packet = back.recv(&mut inbound) => {
                                let len = _packet.unwrap();
                                front.send_to(&inbound[..len],client.unwrap()).await.unwrap();
                            }
            Some(_done) = commands.recv() => rebind(&mut back, _done).await,
                        }
    }
}

async fn rebind(back: &mut UdpSocket, done: Rebind) {
    *back = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    done.send(()).unwrap();
}

async fn open_target(prepared: &Prepared) -> (UdpSocket, UdpConnection) {
    let target = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let target_addr = SocketAddr::new(
        "127.0.0.1".parse().unwrap(),
        target.local_addr().unwrap().port(),
    );
    let stream = prepared.endpoints[CLIENT]
        .connector
        .handle()
        .unwrap()
        .open_udp(target_addr)
        .await
        .unwrap();
    (target, stream)
}
async fn roundtrip(target: &UdpSocket, stream: &mut UdpConnection, expected: &[u8]) {
    futures::future::poll_fn(|cx| Pin::new(&mut *stream).poll_write_message(cx, expected))
        .await
        .unwrap();
    let mut data = [0; 64];
    let (len, source) = target.recv_from(&mut data).await.unwrap();
    assert_eq!(&data[..len], expected);
    target.send_to(&data[..len], source).await.unwrap();
    let mut buf = ReadBuf::new(&mut data);
    futures::future::poll_fn(|cx| Pin::new(&mut *stream).poll_read_message(cx, &mut buf))
        .await
        .unwrap();
    assert_eq!(buf.filled(), expected);
    assert!(
        tokio::time::timeout(Duration::from_millis(100), target.recv(&mut data))
            .await
            .is_err(),
        "replay was forwarded"
    );
}
async fn roam(prepared: &Prepared, rebind: mpsc::Sender<Rebind>) {
    let (target, mut stream) = open_target(prepared).await;
    for expected in [b"before roaming", b"after  roaming"] {
        roundtrip(&target, &mut stream, expected).await;
        let (done, ack) = tokio::sync::oneshot::channel();
        rebind.send(done).await.unwrap();
        ack.await.unwrap();
    }
}

fn roaming_config(port: u16, front_port: u16) -> ValidatedConfigs {
    let mut configs = validate(&pair_config(port)).unwrap();
    configs.wireguard_endpoints[CLIENT].peers[0].endpoint = Some(format!("127.0.0.1:{front_port}"));
    for config in &mut configs.wireguard_endpoints {
        config.peers[0].pre_shared_key = None;
    }
    configs
}
#[tokio::test]
async fn wireguard_replay_corruption_and_authenticated_endpoint_roaming() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    tokio::time::timeout(Duration::from_secs(10), async {
        let reservation = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let port = reservation.local_addr().unwrap().port();
        let front = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let front_port = front.local_addr().unwrap().port();
        let back = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let (rebind, commands) = mpsc::channel(1);
        let mut tasks = JoinSet::new();
        tasks.spawn(relay(front, back, port, commands));
        let mut configs = roaming_config(port, front_port);
        let prepared = Prepared::new(&mut configs, &resources).await.unwrap();
        drop(reservation);
        let mut running = start_prepared(&prepared, &resources).await;
        roam(&prepared, rebind).await;
        running.stop().await;
    })
    .await
    .unwrap();
}

#[cfg(all(unix, feature = "ffi"))]
async fn protected(configs: &mut ValidatedConfigs, resources: &Arc<ResourceScope>) -> Prepared {
    let egress = EgressSockets::required(Arc::new(crate::tun::FnSocketProtector::new(|_| {
        Err(stdio::ErrorKind::PermissionDenied.into())
    })));
    let clock = Arc::new(crate::clock::RuntimeClock::default());
    let transport =
        ClientTransportFactory::new(resources, WorkerCount::STANDALONE, &clock, &egress);
    Prepared::for_workers(configs, &[], &transport)
        .await
        .unwrap()
}
#[cfg(all(unix, feature = "ffi"))]
#[tokio::test]
async fn wireguard_outer_socket_protection_failure_prevents_binding() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (reservation, mut configs) = reserve_pair();
    let port = reservation.local_addr().unwrap().port();
    let prepared = protected(&mut configs, &resources).await;
    drop(reservation);
    let mut running = Running::default();
    assert_eq!(
        prepared
            .start(&mut DnsRegistry::new(&resources), &mut running)
            .await
            .unwrap_err()
            .kind(),
        stdio::ErrorKind::PermissionDenied
    );
    running.stop().await;
    assert!(prepared.endpoints[SERVER].connector.handle().is_err());
    std::net::UdpSocket::bind(("0.0.0.0", port)).unwrap();
}

fn invalidate(configs: &mut ValidatedConfigs, failure: &str) {
    match failure {
        "psk" => {
            configs.wireguard_endpoints[CLIENT].peers[0].pre_shared_key =
                Some(crate::config::wireguard::WireguardKey([44; 32]))
        }
        "source" => configs.wireguard_endpoints[CLIENT].addresses = vec!["10.77.0.99/32".into()],
        "inbound" => configs.wireguard_endpoints[SERVER].inbound = None,
        _ => unreachable!(),
    }
}
async fn expect_blocked(prepared: &Prepared, failure: &str) {
    let (target, mut stream) = open_target(prepared).await;
    for _ in 0..3 {
        futures::future::poll_fn(|cx| {
            Pin::new(&mut stream).poll_write_message(cx, b"must not arrive")
        })
        .await
        .unwrap();
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(300), target.recv(&mut [0; 64]))
            .await
            .is_err(),
        "forwarded {failure}"
    );
}
#[tokio::test]
async fn wireguard_rejects_wrong_psk_spoofed_sources_and_unsolicited_flows() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    tokio::time::timeout(Duration::from_secs(10), async {
        for failure in ["psk", "source", "inbound"] {
            let (reservation, mut configs) = reserve_pair();
            invalidate(&mut configs, failure);
            let prepared = Prepared::new(&mut configs, &resources).await.unwrap();
            drop(reservation);
            let mut running = start_prepared(&prepared, &resources).await;
            expect_blocked(&prepared, failure).await;
            running.stop().await;
        }
    })
    .await
    .unwrap();
}

fn add_client(configs: &mut ValidatedConfigs) {
    let mut peer = configs.wireguard_endpoints[SERVER].peers[0].clone();
    peer.public_key = serde_json::from_value(serde_json::json!(public(44))).unwrap();
    peer.allowed_ips = vec!["10.77.0.3/32".into(), "fd77::3/128".into()];
    configs.wireguard_endpoints[SERVER].peers.push(peer);
    let mut client = configs.wireguard_endpoints[CLIENT].clone();
    client.id = "second-client".into();
    client.private_key = crate::config::wireguard::WireguardKey([44; 32]);
    client.addresses = vec!["10.77.0.3/32".into(), "fd77::3/128".into()];
    configs.wireguard_endpoints.push(client);
}
#[tokio::test]
async fn wireguard_multiple_peers_share_a_bind_without_cross_delivering_replies() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    tokio::time::timeout(Duration::from_secs(10), async {
        let (reservation, mut configs) = reserve_pair();
        add_client(&mut configs);
        let prepared = Prepared::new(&mut configs, &resources).await.unwrap();
        drop(reservation);
        let mut running = start_prepared(&prepared, &resources).await;
        for v6 in [false, true] {
            let (tcp, udp, _echoes) = echo_servers(v6).await;
            tokio::join!(
                check_echo(prepared.endpoints[CLIENT].connector.as_ref(), tcp, udp),
                check_echo(prepared.endpoints[2].connector.as_ref(), tcp, udp)
            );
        }
        running.stop().await;
    })
    .await
    .unwrap();
}
