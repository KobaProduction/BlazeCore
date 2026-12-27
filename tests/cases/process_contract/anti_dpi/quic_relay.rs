use std::net::SocketAddr;

use blazecore_test_support::socks5::{Socks5UdpAssociation, SocksDestination, encode_udp_datagram};
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;

const MAX_QUIC_DATAGRAM: usize = 4096;
const MAX_IP_SOCKS_HEADER: usize = 22;

pub(super) async fn bridge_socks(
    bridge: &UdpSocket,
    client: SocketAddr,
    socks: &Socks5UdpAssociation,
    target: SocketAddr,
    done: &CancellationToken,
) {
    bridge_socks_observed((bridge, client), socks, target, done, |_| {}).await;
}

pub(super) async fn bridge_socks_observed(
    (bridge, client): (&UdpSocket, SocketAddr),
    socks: &Socks5UdpAssociation,
    target: SocketAddr,
    done: &CancellationToken,
    observe: impl FnMut(&[u8]),
) {
    let relay = socks.relay_addr();
    for address in [bridge.local_addr().unwrap(), client, relay, target] {
        assert!(address.ip().is_loopback() && address.port() != 0);
    }

    let target = SocksDestination::Ip(target);
    let header = encode_udp_datagram(&target, &[]).unwrap();
    Route {
        bridge,
        socks,
        client,
        relay,
        target,
        header,
        done,
    }
    .run(observe)
    .await;
}

async fn send(
    socket: &UdpSocket,
    packet: &[u8],
    destination: SocketAddr,
    done: &CancellationToken,
) -> bool {
    tokio::select! {
        _ = done.cancelled() => false,
        _sent = socket.send_to(packet, destination) => {
            assert_eq!(_sent.expect("send complete local UDP datagram"), packet.len());
            true
        }
    }
}

fn client_frame(
    received: std::io::Result<(usize, SocketAddr)>,
    client: SocketAddr,
    from_client: &[u8],
    target: &SocksDestination,
    observe: &mut impl FnMut(&[u8]),
) -> Vec<u8> {
    let (length, sender) = received.expect("receive from owned Quinn client");
    assert_eq!(sender, client);
    assert!(length <= MAX_QUIC_DATAGRAM);
    let packet = &from_client[..length];
    observe(packet);
    encode_udp_datagram(target, packet).unwrap()
}

fn relay_packet<'a>(
    received: std::io::Result<(usize, SocketAddr)>,
    relay: SocketAddr,
    from_socks: &'a [u8],
    header: &[u8],
) -> &'a [u8] {
    let (length, sender) = received.expect("receive from owned SOCKS relay");
    assert_eq!(sender, relay);
    let packet = from_socks[..length]
        .strip_prefix(header)
        .expect("unfragmented SOCKS response from the exact selected target");
    assert!(packet.len() <= MAX_QUIC_DATAGRAM);
    packet
}

struct Route<'a> {
    bridge: &'a UdpSocket,
    socks: &'a Socks5UdpAssociation,
    client: SocketAddr,
    relay: SocketAddr,
    target: SocksDestination,
    header: Vec<u8>,
    done: &'a CancellationToken,
}
impl Route<'_> {
    async fn run(&self, mut observe: impl FnMut(&[u8])) {
        // The extra byte lets us detect truncation on sockets that return the
        // received prefix instead of an error when the supplied buffer is short.
        let mut from_client = [0; MAX_QUIC_DATAGRAM + 1];
        let mut from_socks = [0; MAX_QUIC_DATAGRAM + MAX_IP_SOCKS_HEADER + 1];
        loop {
            tokio::select! {
            biased;
            _ = self.done.cancelled() => return,
            received = self.bridge.recv_from(&mut from_client) => {
            let frame = client_frame(received, self.client, &from_client, &self.target, &mut observe);
            if !send(self.socks.socket(), &frame, self.relay, self.done).await { return; }
            }
            received = self.socks.socket().recv_from(&mut from_socks) => {
            let packet = relay_packet(received, self.relay, &from_socks, &self.header);
            if !send(self.bridge, packet, self.client, self.done).await { return; }
            }
            }
        }
    }
}
