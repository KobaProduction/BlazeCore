use super::*;

async fn repeat_tail_first_hello(
    socks: &Socks5UdpAssociation,
    origin: &UdpSocket,
    [head, tail]: [&[u8]; 2],
) -> SocketAddr {
    let target = SocksDestination::Ip(origin.local_addr().unwrap());
    send_socks_datagram(socks, &target, tail).await;
    let peer = expect_native(origin, tail).await;
    expect_no_copy(origin, PARTIAL_QUIET).await;

    send_socks_datagram(socks, &target, tail).await;
    assert_eq!(expect_native(origin, tail).await, peer);
    expect_no_copy(origin, PARTIAL_QUIET).await;

    send_socks_datagram(socks, &target, head).await;
    assert_eq!(expect_native(origin, head).await, peer);
    for fragment in [tail, head] {
        assert_eq!(expect_native(origin, fragment).await, peer);
    }
    peer
}

async fn check_cookie_retry(
    proxy: SocketAddr,
    origin: &UdpSocket,
    (initial, challenge): (&[u8], &[u8]),
    retried: &[Vec<u8>; 2],
    repeat: bool,
) {
    let socks = Socks5UdpAssociation::connect("127.0.0.1", proxy.port())
        .await
        .unwrap();
    let target = SocksDestination::Ip(origin.local_addr().unwrap());
    let peer =
        exchange_initial_cookie_challenge(&socks, origin, &target, (initial, challenge), repeat)
            .await;
    expect_no_copy(origin, PARTIAL_QUIET).await;

    send_socks_datagram(&socks, &target, &retried[0]).await;
    assert_eq!(expect_native(origin, &retried[0]).await, peer);
    expect_no_copy(origin, PARTIAL_QUIET).await;
    send_socks_datagram(&socks, &target, &retried[1]).await;
    assert_eq!(expect_native(origin, &retried[1]).await, peer);
    if repeat {
        check_paced_cookie_retry_copies(&socks, origin, (&target, peer), challenge, retried).await;
    }
    check_ordinary_udp_after_cookie(&socks, origin, &target, peer).await;
}

async fn exchange_initial_cookie_challenge(
    socks: &Socks5UdpAssociation,
    origin: &UdpSocket,
    target: &SocksDestination,
    (initial, challenge): (&[u8], &[u8]),
    repeat: bool,
) -> SocketAddr {
    let (returned_challenge, peer) = tokio::join!(
        socks.send_to_with_timeout(target.clone(), initial, UDP_TIMEOUT),
        async {
            let peer = expect_native(origin, initial).await;
            assert_eq!(expect_native(origin, initial).await, peer);
            origin.send_to(challenge, peer).await.unwrap();
            if repeat {
                origin.send_to(challenge, peer).await.unwrap();
            }
            peer
        },
    );
    assert_eq!(returned_challenge.unwrap(), challenge);
    if repeat {
        expect_socks_datagram(socks, target, challenge).await;
    }
    peer
}

async fn check_paced_cookie_retry_copies(
    socks: &Socks5UdpAssociation,
    origin: &UdpSocket,
    (target, peer): (&SocksDestination, SocketAddr),
    challenge: &[u8],
    retried: &[Vec<u8>; 2],
) {
    origin.send_to(challenge, peer).await.unwrap();
    let mut premature_copy = [0; 2048];
    tokio::select! {
        biased;
        _ = origin.recv_from(&mut premature_copy) => {
            panic!("a paced copy reached the origin before the late HelloVerifyRequest returned");
        }
        () = expect_socks_datagram(socks, target, challenge) => {}
    }
    for fragment in retried {
        assert_eq!(expect_native(origin, fragment).await, peer);
    }
}

pub(super) async fn check_cookie_challenges(
    proxy: std::net::SocketAddr,
    enabled: tokio::net::UdpSocket,
    default: tokio::net::UdpSocket,
    initial: Vec<u8>,
    challenge: Vec<u8>,
) {
    for (origin, cookie, same_random, repeat) in [
        (&enabled, COOKIE, true, true),
        (&default, COOKIE, true, false),
        (&enabled, b"owned-cookie-xyz".as_slice(), true, false),
        (&enabled, COOKIE, false, false),
    ] {
        let hello = modeled_cookie_hello(&initial, cookie, same_random);
        let body_len = hello.len() - 25;
        let retry = [
            client_hello_fragment(&hello, 1, 0..64),
            client_hello_fragment(&hello, 2, 64..body_len),
        ];
        check_cookie_retry(proxy, origin, (&initial, &challenge), &retry, repeat).await;
    }
}

pub(super) async fn observe_reordering(
    proxy: SocketAddr,
    origin: UdpSocket,
    initial: Vec<u8>,
    retried: Vec<u8>,
    challenge: Vec<u8>,
) {
    let target = SocksDestination::Ip(origin.local_addr().unwrap());
    let socks = Socks5UdpAssociation::connect("127.0.0.1", proxy.port())
        .await
        .unwrap();
    let first = [
        client_hello_fragment(&initial, 0, 0..64),
        client_hello_fragment(&initial, 1, 64..initial.len() - 25),
    ];
    let peer = repeat_tail_first_hello(&socks, &origin, [&first[0], &first[1]]).await;

    origin.send_to(&challenge, peer).await.unwrap();
    expect_socks_datagram(&socks, &target, &challenge).await;
    repeat_retried_hello(&socks, &origin, &retried, peer).await;
    check_ordinary_udp_after_cookie(&socks, &origin, &target, peer).await;
}

async fn repeat_retried_hello(
    socks: &Socks5UdpAssociation,
    origin: &UdpSocket,
    retried: &[u8],
    peer: SocketAddr,
) {
    let second = [
        client_hello_fragment(retried, 2, 0..64),
        client_hello_fragment(retried, 3, 64..retried.len() - 25),
    ];
    assert_eq!(
        repeat_tail_first_hello(socks, origin, [&second[0], &second[1]]).await,
        peer
    );
}
