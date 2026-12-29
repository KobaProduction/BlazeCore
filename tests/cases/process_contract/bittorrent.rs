//! Exercise the public JSON matcher through SOCKS with real loopback destinations.
use super::Process;
use blazecore_test_support::{
    socks5::{Socks5UdpAssociation, SocksDestination, encode_udp_datagram},
    xray::connect,
};
use serde_json::{Value, json};
use std::{io, net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};

const TCP: &[u8] = b"\x13BitTorrent protocol\x00\x00\x00\x00\x00\x00\x00\x00ABCDEFGHIJKLMNOPQRST12345678901234567890";
const UDP: &[u8] = &[
    0x41, 0, 1, 2, 3, 4, 5, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 0, 0,
];
const ORDINARY: &[u8] = b"ordinary traffic";
const LOCAL: &str = "127.0.0.1:0";

fn config(proxy: SocketAddr, reject: bool) -> Value {
    let deny = json!({"type":"reject"});
    let direct = json!({"type":"route","target":"local"});
    let (action, fallback) = if reject {
        (deny, direct)
    } else {
        (direct, deny)
    };
    json!({
        "version":1,
        "inbounds":{"in":{"listen":proxy,"protocol":{"type":"socks","udp_enabled":true},
            "routing":"policy","sniff":false}},
        "routing":{"policy":{
            "rules":[{"match":{"protocol":"bittorrent"},"action":action}],
            "default":fallback
        }},
        "outbounds":{"local":{"protocol":{"type":"direct"}}}
    })
}

#[tokio::test]
async fn one_rule_rejects_tcp_and_utp_without_blocking_ordinary_traffic() {
    check(true).await;
}

#[tokio::test]
async fn one_rule_allows_tcp_and_utp_without_forwarding_other_traffic() {
    check(false).await;
}

async fn check(reject: bool) {
    let reservation = TcpListener::bind(LOCAL).await.unwrap();
    let proxy = reservation.local_addr().unwrap();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("bittorrent.json");
    std::fs::write(&path, config(proxy, reject).to_string()).unwrap();
    drop(reservation);
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;
    timeout(Duration::from_secs(10), exercise(proxy, reject))
        .await
        .unwrap()
        .unwrap();
}

async fn exercise(proxy: SocketAddr, reject: bool) -> io::Result<()> {
    streams(proxy, reject).await?;
    let (blocked_udp, allowed_udp) = payloads(UDP, reject);
    datagrams(proxy, blocked_udp, allowed_udp).await
}

async fn streams(proxy: SocketAddr, reject: bool) -> io::Result<()> {
    let (blocked_tcp, allowed_tcp) = payloads(TCP, reject);
    let listener = TcpListener::bind(LOCAL).await?;
    let target = listener.local_addr()?;
    let mut blocked = open(proxy, target, blocked_tcp).await?;
    tokio::select! {
        result = check_closed(&mut blocked) => result?,
        result = listener.accept() => panic!("rejected stream dialed the destination: {result:?}"),
    }
    let mut allowed = open(proxy, target, allowed_tcp).await?;
    let (mut peer, _) = listener.accept().await?;
    let mut data = vec![0; allowed_tcp.len()];
    peer.read_exact(&mut data).await?;
    assert_eq!(data, allowed_tcp);
    peer.write_all(b"ok").await?;
    let mut reply = [0; 2];
    allowed.read_exact(&mut reply).await?;
    assert_eq!(&reply, b"ok");
    Ok(())
}

fn payloads(bytes: &[u8], reject: bool) -> (&[u8], &[u8]) {
    if reject {
        (bytes, ORDINARY)
    } else {
        (ORDINARY, bytes)
    }
}

async fn open(proxy: SocketAddr, target: SocketAddr, bytes: &[u8]) -> io::Result<TcpStream> {
    let mut client = connect(proxy, target).await?;
    client.set_nodelay(true)?;
    if bytes == TCP {
        client.write_all(&bytes[..7]).await?;
        tokio::task::yield_now().await;
        client.write_all(&bytes[7..]).await?;
    } else {
        client.write_all(bytes).await?;
    }
    Ok(client)
}

async fn check_closed(stream: &mut TcpStream) -> io::Result<()> {
    let mut byte = [0];
    match stream.read(&mut byte).await {
        Ok(0) => Ok(()),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
            ) =>
        {
            Ok(())
        }
        Err(error) => Err(error),
        Ok(_) => panic!("rejected stream carried data"),
    }
}

async fn datagrams(proxy: SocketAddr, blocked: &[u8], allowed: &[u8]) -> io::Result<()> {
    let origin = UdpSocket::bind(LOCAL).await?;
    let target = origin.local_addr()?;
    let denied = Socks5UdpAssociation::connect("127.0.0.1", proxy.port()).await?;
    send(&denied, target, blocked).await?;
    let mut buffer = [0; 128];
    assert!(
        timeout(Duration::from_millis(500), origin.recv_from(&mut buffer))
            .await
            .is_err()
    );
    allowed_datagram(proxy, &origin, allowed).await
}

async fn allowed_datagram(proxy: SocketAddr, origin: &UdpSocket, allowed: &[u8]) -> io::Result<()> {
    let target = origin.local_addr()?;
    let mut buffer = [0; 128];
    let permitted = Socks5UdpAssociation::connect("127.0.0.1", proxy.port()).await?;
    send(&permitted, target, allowed).await?;
    let (length, peer) = origin.recv_from(&mut buffer).await?;
    assert_eq!(&buffer[..length], allowed);
    origin.send_to(b"ok", peer).await?;
    let (length, _) = permitted.socket().recv_from(&mut buffer).await?;
    let expected = encode_udp_datagram(&SocksDestination::Ip(target), b"ok")?;
    assert_eq!(&buffer[..length], expected);
    Ok(())
}

async fn send(
    association: &Socks5UdpAssociation,
    target: SocketAddr,
    data: &[u8],
) -> io::Result<()> {
    let packet = encode_udp_datagram(&SocksDestination::Ip(target), data)?;
    association
        .socket()
        .send_to(&packet, association.relay_addr())
        .await?;
    Ok(())
}
