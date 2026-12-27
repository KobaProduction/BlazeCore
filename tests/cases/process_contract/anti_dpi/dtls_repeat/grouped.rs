use super::*;

pub(super) async fn run_grouped_exchanges(
    proxy: SocketAddr,
    fixed: UdpSocket,
    mapped: UdpSocket,
    default: UdpSocket,
) {
    let packets = grouped_hello();

    timeout(Duration::from_secs(12), async {
        let late = [packets.cold[1].as_slice(), packets.repacked.as_slice()];
        check_whole(proxy, &fixed, &packets, &late).await;
        check_split(proxy, &mapped, &packets, &late).await;
        check_first_packet(proxy, &default, &packets.whole, 0, b"later ordinary UDP").await;
        for packet in [&packets.mixed, &packets.truncated] {
            check_first_packet(proxy, &fixed, packet, 0, b"later ordinary UDP").await;
        }
    })
    .await
    .expect("the local grouped DTLS ClientHello exchanges did not finish");
}

type Datagrams<'a> = &'a [&'a [u8]];

async fn check_grouped_dtls_cookie_exchange(
    proxy: SocketAddr,
    origin: &UdpSocket,
    (originals, late): (Datagrams<'_>, Datagrams<'_>),
    (challenge, cookie_hello): (&[u8], &[u8]),
    repeat_cookie: bool,
) {
    let socks = Socks5UdpAssociation::connect("127.0.0.1", proxy.port())
        .await
        .unwrap();
    let target = SocksDestination::Ip(origin.local_addr().unwrap());
    let peer = observe_grouped_dtls_hello(&socks, origin, &target, originals).await;
    check_late_dtls_fragments_after_challenge(&socks, origin, (&target, peer), challenge, late)
        .await;
    send_socks_datagram(&socks, &target, cookie_hello).await;
    assert_eq!(expect_native(origin, cookie_hello).await, peer);
    if repeat_cookie {
        assert_eq!(expect_native(origin, cookie_hello).await, peer);
    }
    check_ordinary_udp_after_cookie(&socks, origin, &target, peer).await;
}

async fn check_late_dtls_fragments_after_challenge(
    socks: &Socks5UdpAssociation,
    origin: &UdpSocket,
    (target, peer): (&SocksDestination, SocketAddr),
    challenge: &[u8],
    late: &[&[u8]],
) {
    origin.send_to(challenge, peer).await.unwrap();
    expect_socks_datagram(socks, target, challenge).await;
    for datagram in late {
        send_socks_datagram(socks, target, datagram).await;
        assert_eq!(expect_native(origin, datagram).await, peer);
        expect_no_copy(origin, PARTIAL_QUIET).await;
    }
}

async fn observe_grouped_dtls_hello(
    socks: &Socks5UdpAssociation,
    origin: &UdpSocket,
    target: &SocksDestination,
    originals: &[&[u8]],
) -> SocketAddr {
    let mut observed_peer = None;
    for (index, datagram) in originals.iter().enumerate() {
        send_socks_datagram(socks, target, datagram).await;
        let peer = expect_native(origin, datagram).await;
        assert_eq!(*observed_peer.get_or_insert(peer), peer);
        if index + 1 < originals.len() {
            expect_no_copy(origin, PARTIAL_QUIET).await;
        }
    }
    let peer = observed_peer.unwrap();
    for datagram in originals {
        assert_eq!(expect_native(origin, datagram).await, peer);
    }
    peer
}

fn grouped_cookie_hello(hello: &[u8], first_record: u8) -> Vec<u8> {
    [
        client_hello_fragment(hello, first_record, 0..64),
        client_hello_fragment(hello, 9, 64..hello.len() - 25),
    ]
    .concat()
}

fn grouped_hello() -> GroupedHello {
    let initial = decode_hex(CLIENT_HELLO);
    let cold = cold_records(&initial);
    let whole = cold.concat();
    let partial = cold[..2].concat();
    let repacked = [cold[2].as_slice(), cold[0].as_slice()].concat();
    let [challenge, cookie_hello, stale_cookie_hello] = cookie_retries(&initial);
    let mixed = [whole.as_slice(), server_hello().as_slice()].concat();
    let truncated = [whole.as_slice(), &[22, 0xfe, 0xfd]].concat();
    GroupedHello {
        cold,
        whole,
        partial,
        repacked,
        challenge,
        cookie_hello,
        stale_cookie_hello,
        mixed,
        truncated,
    }
}

fn cookie_retries(initial: &[u8]) -> [Vec<u8>; 3] {
    let mut challenge = modeled_hello_verify_request(COOKIE);
    challenge[10] = 4; // Echo the nonfirst record from the grouped cold datagram.
    let retried = modeled_cookie_hello(initial, COOKIE, true);
    let cookie_hello = grouped_cookie_hello(&retried, 8);
    // Both records must advance beyond the maximum cold record (7), not merely HVR's 4.
    let stale_cookie_hello = grouped_cookie_hello(&retried, 6);
    [challenge, cookie_hello, stale_cookie_hello]
}

async fn check_whole(proxy: SocketAddr, fixed: &UdpSocket, packets: &GroupedHello, late: &[&[u8]]) {
    check_grouped_dtls_cookie_exchange(
        proxy,
        fixed,
        (&[packets.whole.as_slice()], late),
        (&packets.challenge, &packets.cookie_hello),
        true,
    )
    .await;
}

async fn check_split(
    proxy: SocketAddr,
    mapped: &UdpSocket,
    packets: &GroupedHello,
    late: &[&[u8]],
) {
    let split_datagrams = [packets.partial.as_slice(), packets.cold[2].as_slice()];
    check_grouped_dtls_cookie_exchange(
        proxy,
        mapped,
        (&split_datagrams, late),
        (&packets.challenge, &packets.cookie_hello),
        true,
    )
    .await;
    check_grouped_dtls_cookie_exchange(
        proxy,
        mapped,
        (&split_datagrams, &[]),
        (&packets.challenge, &packets.stale_cookie_hello),
        false,
    )
    .await;
}

struct GroupedHello {
    cold: [Vec<u8>; 3],
    whole: Vec<u8>,
    partial: Vec<u8>,
    repacked: Vec<u8>,
    challenge: Vec<u8>,
    cookie_hello: Vec<u8>,
    stale_cookie_hello: Vec<u8>,
    mixed: Vec<u8>,
    truncated: Vec<u8>,
}

fn cold_records(initial: &[u8]) -> [Vec<u8>; 3] {
    [
        client_hello_fragment(initial, 0, 0..36),
        client_hello_fragment(initial, 4, 36..72),
        client_hello_fragment(initial, 7, 72..initial.len() - 25),
    ]
}
