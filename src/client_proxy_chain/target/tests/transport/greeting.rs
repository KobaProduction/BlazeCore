use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Debug)]
struct BootstrapOnce {
    peers: Vec<SocketAddr>,
    calls: AtomicUsize,
}

impl Resolver for BootstrapOnce {
    fn resolve_location(&self, location: &NetLocation) -> ResolveFuture {
        assert_eq!(self.calls.fetch_add(1, Ordering::Relaxed), 0);
        Bootstrap(self.peers.clone()).resolve_location(location)
    }
}

async fn race() -> (Fixture, TcpListener) {
    let mut fixture = Fixture::start().await;
    let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peers = vec![
        first.local_addr().unwrap(),
        fixture.listener.local_addr().unwrap(),
    ];
    fixture.resolver = Arc::new(BootstrapOnce {
        peers,
        calls: AtomicUsize::new(0),
    });
    (fixture, first)
}

async fn greeting(listener: TcpListener) -> TcpStream {
    let (mut socket, _) = listener.accept().await.unwrap();
    expect(&mut socket, &[5, 1, 0]).await;
    socket
}

#[tokio::test]
async fn closed_and_silent_greetings_fall_back_with_one_bootstrap_lookup() {
    for silent in [false, true] {
        let (fixture, first) = race().await;
        let peer = async {
            let mut socket = greeting(first).await;
            if silent {
                assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
            }
        };
        timeout(Duration::from_secs(3), async {
            tokio::join!(peer, fixture.tcp(AsIs, NAME));
        })
        .await
        .unwrap();
    }
}

fn associate(fixture: &Fixture) -> ClientProxyChain {
    let config = crate::config::test_support::from_json_str(
        r#"{"address":"edge.test:1080","protocol":{"type":"socks","udp_mode":"associate"}}"#,
    )
    .unwrap();
    build_client_proxy_chain(
        OneOrSome::One(ResolvedClientHop::Single(config)),
        fixture.resolver.clone(),
        &fixture.resources,
    )
}

async fn udp_peer(fixture: &Fixture, relay: bool) {
    let (mut socket, _) = fixture.listener.accept().await.unwrap();
    expect(&mut socket, &[5, 1, 0]).await;
    socket.write_all(&[5, 0]).await.unwrap();
    if relay {
        expect(&mut socket, &[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        socket
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 53])
            .await
            .unwrap();
    } else {
        expect(&mut socket, &[5, 1, 0, 3]).await;
        let len = socket.read_u8().await.unwrap() as usize;
        socket.read_exact(&mut vec![0; len + 2]).await.unwrap();
        acknowledge(&mut socket).await;
        expect(&mut socket, &[1]).await;
        expect(&mut socket, NAME).await;
    }
}

#[tokio::test]
async fn udp_control_streams_retry_only_the_greeting() {
    for relay in [false, true] {
        let (fixture, first) = race().await;
        let chain = if relay {
            associate(&fixture)
        } else {
            fixture.chain(AsIs)
        };
        let peer = async {
            drop(greeting(first).await);
            udp_peer(&fixture, relay).await;
        };
        let open = chain.connect_udp_bidirectional(&fixture.resolver, host());
        timeout(Duration::from_secs(3), async {
            let ((), result) = tokio::join!(peer, open);
            result.unwrap();
        })
        .await
        .unwrap();
    }
}

async fn reject_or_drop(first: TcpListener, reject: bool) {
    let mut socket = greeting(first).await;
    if reject {
        socket.write_all(&[5, 255]).await.unwrap();
    } else {
        socket.write_all(&[5, 0]).await.unwrap();
        expect(&mut socket, &[5, 1, 0]).await;
        expect(&mut socket, NAME).await;
    }
}

#[tokio::test]
async fn authoritative_rejection_or_closed_connect_reply_never_replays_commands() {
    for reject in [false, true] {
        let (fixture, first) = race().await;
        let peer = reject_or_drop(first, reject);
        let chain = fixture.chain(AsIs);
        let connect = chain.connect_tcp(host(), &fixture.resolver);
        let ((), result) = tokio::join!(peer, timeout(Duration::from_secs(3), connect));
        assert!(result.unwrap().is_err());
        assert!(
            timeout(Duration::from_millis(25), fixture.listener.accept())
                .await
                .is_err()
        );
    }
}
