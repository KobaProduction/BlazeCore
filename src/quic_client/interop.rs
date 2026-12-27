use std::{
    future::poll_fn,
    io,
    net::{Ipv4Addr, Ipv6Addr},
    pin::Pin,
    sync::Arc,
    time::Duration,
};

use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream, UdpSocket},
};
use tokio_util::task::AbortOnDropHandle;

use crate::{
    address::{Address, NetLocation},
    async_stream::{AsyncMessageStream, AsyncShutdownMessageExt},
    client_proxy_chain::ClientProxyChain,
    config::ResolvedClientChain,
    resolver::{NativeResolver, Resolver},
    tcp::chain_builder::try_build_client_proxy_chain,
};

#[path = "interop_relay.rs"]
mod relay;

use crate::async_stream::AsyncStream;
use serde_json::Value;
use tokio::time::timeout;
mod fixture;
use fixture::{peer, peer_with_options};
mod hopping;
mod rejection;

#[derive(Clone, Copy, Default)]
enum TlsPolicy {
    #[default]
    Insecure,
    Pinned,
    WrongPin,
    WebPkiAndPin,
}

#[derive(Default)]
struct PeerOptions {
    ipv6: bool,
    tls: TlsPolicy,
    relay_ports: usize,
    impaired: bool,
}

struct Peer {
    chain: ClientProxyChain,
    resolver: Arc<dyn Resolver>,
    relay: Option<relay::Relay>,
    _process: blazecore_test_support::process::ProcessGuard,
    _config: tempfile::NamedTempFile,
}

fn loopback_target(port: u16) -> NetLocation {
    NetLocation::new(Address::Ipv4(Ipv4Addr::LOCALHOST), port)
}

async fn write_message(stream: &mut dyn AsyncMessageStream, data: &[u8]) -> io::Result<()> {
    poll_fn(|cx| Pin::new(&mut *stream).poll_write_message(cx, data)).await
}

async fn read_message(
    stream: &mut dyn AsyncMessageStream,
    buffer: &mut ReadBuf<'_>,
) -> io::Result<()> {
    poll_fn(|cx| Pin::new(&mut *stream).poll_read_message(cx, buffer)).await
}

async fn exercise(protocol: serde_json::Value) {
    exercise_with_options(protocol, PeerOptions::default()).await;
}

async fn exercise_with_options(protocol: serde_json::Value, options: PeerOptions) {
    let (bind, address) = loopback(options.ipv6);
    let impaired = options.impaired;
    let peer = peer_with_options(protocol, options).await;

    let listener = TcpListener::bind(bind).await.unwrap();
    let target = NetLocation::new(address.clone(), listener.local_addr().unwrap().port());
    let tcp_task = AbortOnDropHandle::new(tokio::spawn(tcp_echo(listener)));
    let udp = UdpSocket::bind(bind).await.unwrap();
    let udp_target = NetLocation::new(address, udp.local_addr().unwrap().port());
    let udp_task = AbortOnDropHandle::new(tokio::spawn(udp_echo(udp)));
    timeout(
        Duration::from_secs(40),
        exchange(&peer, target, udp_target, impaired),
    )
    .await
    .unwrap();
    drop((tcp_task, udp_task));
}
async fn tcp_echo(listener: TcpListener) {
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        let (mut stream, _) = listener.accept().await.unwrap();
        tasks.spawn(async move {
            let (mut read, mut write) = stream.split();
            tokio::io::copy(&mut read, &mut write).await.unwrap();
            write.shutdown().await.unwrap();
        });
    }
}
async fn udp_echo(udp: UdpSocket) {
    let mut buffer = vec![0; 65536];
    loop {
        let (length, peer) = udp.recv_from(&mut buffer).await.unwrap();
        udp.send_to(&buffer[..length], peer).await.unwrap();
    }
}
async fn exchange(peer: &Peer, target: NetLocation, udp_target: NetLocation, impaired: bool) {
    let streams = open_tcp(peer, target).await;
    let data = vec![42; 256 * 1024];
    for mut stream in streams {
        let (mut read, mut write) = tokio::io::split(&mut stream);
        let mut response = vec![0; data.len()];
        tokio::try_join!(write.write_all(&data), read.read_exact(&mut response)).unwrap();
        assert_eq!(response, data);
        drop((read, write));
        stream.shutdown().await.unwrap();
        assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
    }
    if impaired {
        under_loss(peer, udp_target).await
    } else {
        concurrent(peer, udp_target).await
    }
}
async fn open_tcp(peer: &Peer, target: NetLocation) -> Vec<Box<dyn AsyncStream>> {
    let (chain, resolver) = (&peer.chain, &peer.resolver);
    let mut streams = Vec::new();
    for _ in 0..4 {
        streams.push(
            chain
                .connect_tcp(target.clone().into(), resolver)
                .await
                .unwrap()
                .client_stream,
        );
    }
    streams
}
async fn association(peer: &Peer, target: NetLocation) -> Box<dyn AsyncMessageStream> {
    peer.chain
        .connect_udp_bidirectional(&peer.resolver, target.into())
        .await
        .unwrap()
}
async fn under_loss(peer: &Peer, udp_target: NetLocation) {
    assert!(
        peer.relay
            .as_ref()
            .unwrap()
            .dropped()
            .iter()
            .all(|count| *count > 0)
    );
    let mut association = association(peer, udp_target).await;
    retry(&mut *association).await;
    association.shutdown_message().await.unwrap();
}
async fn retry(association: &mut dyn AsyncMessageStream) {
    // Datagram relays need application retries under deliberate loss.
    // The same association must still deliver a complete fragmented reply.
    let payload = vec![71; 4096];
    let mut response = vec![0; payload.len()];
    for attempt in 0..10 {
        write_message(&mut *association, &payload).await.unwrap();
        let mut buffer = ReadBuf::new(&mut response);
        let read = read_message(association, &mut buffer);
        if let Ok(result) = timeout(Duration::from_secs(1), read).await {
            result.unwrap();
            assert_eq!(buffer.filled(), payload);
            return;
        }
        assert!(attempt < 9, "UDP association did not recover under loss");
    }
}
async fn concurrent(peer: &Peer, udp_target: NetLocation) {
    let mut associations = Vec::new();
    for _ in 0..8 {
        associations.push(association(peer, udp_target.clone()).await);
    }
    for length in [0, 1, 1200, 4096] {
        // No retries: every association must receive its own first packet.
        for (index, association) in associations.iter_mut().enumerate() {
            let data = vec![index as u8; length];
            write_message(&mut **association, &data).await.unwrap();
        }
        for (index, association) in associations.iter_mut().enumerate() {
            let mut data = vec![0; 65535];
            let mut buffer = ReadBuf::new(&mut data);
            read_message(&mut **association, &mut buffer).await.unwrap();
            assert_eq!(buffer.filled(), vec![index as u8; length]);
        }
    }
}
#[tokio::test]
async fn hysteria2_sing_box_tcp_and_concurrent_udp() {
    exercise(json!({"type": "hysteria2", "password": "test-password"})).await;
}

#[tokio::test]
async fn tuic_sing_box_tcp_and_both_udp_modes() {
    for mode in ["native", "quic"] {
        exercise(
            json!({"type": "tuic", "uuid": "01234567-89ab-4def-8123-456789abcdef",
            "password": "test-password", "udp_relay_mode": mode}),
        )
        .await;
    }
}

#[tokio::test]
async fn hysteria2_sing_box_salamander() {
    exercise(json!({"type": "hysteria2", "password": "test-password",
        "obfs": {"type": "salamander", "password": "obfs-password"}}))
    .await;
}

fn native_protocols() -> [serde_json::Value; 3] {
    [
        json!({"type": "hysteria2", "password": "test-password"}),
        json!({"type": "tuic", "uuid": "01234567-89ab-4def-8123-456789abcdef",
            "password": "test-password", "udp_relay_mode": "native"}),
        json!({"type": "tuic", "uuid": "01234567-89ab-4def-8123-456789abcdef",
            "password": "test-password", "udp_relay_mode": "quic"}),
    ]
}

#[tokio::test]
async fn sing_box_ipv6_pinned_tls_tcp_and_udp() {
    for protocol in native_protocols() {
        exercise_with_options(
            protocol,
            PeerOptions {
                ipv6: true,
                tls: TlsPolicy::Pinned,
                ..Default::default()
            },
        )
        .await;
    }
}

#[tokio::test]
async fn sing_box_tcp_and_udp_recover_from_bidirectional_loss_and_delay() {
    for protocol in native_protocols() {
        exercise_with_options(
            protocol,
            PeerOptions {
                relay_ports: 1,
                impaired: true,
                tls: TlsPolicy::Pinned,
                ..Default::default()
            },
        )
        .await;
    }
}

#[tokio::test]
async fn tuic_quic_downlink_burst_preserves_the_server_association() {
    let peer = peer(json!({"type":"tuic", "password":"test-password",
        "uuid":"01234567-89ab-4def-8123-456789abcdef", "udp_relay_mode":"quic"}))
    .await;
    timeout(Duration::from_secs(10), burst(&peer))
        .await
        .unwrap();
}
async fn burst(peer: &Peer) {
    let echo = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let target = loopback_target(echo.local_addr().unwrap().port());
    let mut association = association(peer, target).await;
    write_message(&mut *association, b"start").await.unwrap();
    let mut buffer = [0; 2048];
    let (_, first) = echo.recv_from(&mut buffer).await.unwrap();
    // More than the old 64-stream credit, without waiting for client replies.
    for index in 0u16..256 {
        echo.send_to(&index.to_be_bytes(), first).await.unwrap();
    }
    receive_burst(&mut *association).await;
    write_message(&mut *association, b"again").await.unwrap();
    let (_, second) = echo.recv_from(&mut buffer).await.unwrap();
    assert_eq!(
        first, second,
        "burst must not close the server's UDP association"
    );
    association.shutdown_message().await.unwrap();
}
async fn receive_burst(association: &mut dyn AsyncMessageStream) {
    let mut buffer = [0; 2048];
    let mut received = 0;
    let deadline = tokio::time::sleep(Duration::from_millis(300));
    tokio::pin!(deadline);
    loop {
        let mut data = ReadBuf::new(&mut buffer);
        tokio::select! {
            _ = &mut deadline => break,
            _result = read_message(&mut *association, &mut data) => {
                _result.unwrap();
                received += 1;
            }
        }
    }
    assert!(received > 64, "only {received} replies arrived");
}

fn loopback(ipv6: bool) -> (&'static str, Address) {
    if ipv6 {
        ("[::]:0", Address::Ipv6(Ipv6Addr::LOCALHOST))
    } else {
        ("0.0.0.0:0", Address::Ipv4(Ipv4Addr::LOCALHOST))
    }
}
