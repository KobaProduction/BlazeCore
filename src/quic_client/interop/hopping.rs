use super::*;
use std::net::SocketAddr;

#[tokio::test]
async fn hysteria2_sing_box_hopping_with_salamander_keeps_existing_flows() {
    let peer = peer_with_options(
        json!({"type": "hysteria2", "password": "test-password",
        "obfs": {"type": "salamander", "password": "obfs-password"},
        "hopping": {"ports": "peer", "interval_secs": 5}}),
        PeerOptions {
            // Random selection may repeat a port. Many live ports make a long
            // same-port run negligible without changing production randomness.
            relay_ports: 32,
            tls: TlsPolicy::Pinned,
            ..Default::default()
        },
    )
    .await;
    timeout(Duration::from_secs(40), hop(&peer)).await.unwrap();
}
async fn hop(peer: &Peer) {
    let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let target = loopback_target(listener.local_addr().unwrap().port());
    let echo_task = AbortOnDropHandle::new(tokio::spawn(echo(listener)));
    let mut stream = peer
        .chain
        .connect_tcp(target.into(), &peer.resolver)
        .await
        .unwrap()
        .client_stream;
    let udp = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let target = loopback_target(udp.local_addr().unwrap().port());
    let mut association = association(peer, target).await;
    exercise_paths(peer, &mut *stream, &mut *association, &udp).await;
    association.shutdown_message().await.unwrap();
    stream.shutdown().await.unwrap();
    assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
    drop(echo_task);
}
async fn exercise_paths(
    peer: &Peer,
    stream: &mut dyn AsyncStream,
    association: &mut dyn AsyncMessageStream,
    udp: &UdpSocket,
) {
    let mut original_source = None;
    let mut after_hops = 0;
    for sequence in 0u32.. {
        let (paths, ports) = peer.relay.as_ref().unwrap().paths_seen();
        let hopped = paths >= 3 && ports >= 2;
        tcp(stream, sequence, hopped).await;
        datagram(association, udp, sequence, hopped, &mut original_source).await;
        if hopped {
            after_hops += 1;
            if after_hops == 5 {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
async fn tcp(stream: &mut dyn AsyncStream, sequence: u32, hopped: bool) {
    let data = sequence
        .to_be_bytes()
        .repeat(if hopped { 16 * 1024 } else { 1 });
    let mut response = vec![0; data.len()];
    {
        let (mut read, mut write) = tokio::io::split(stream);
        tokio::try_join!(
            async {
                write.write_all(&data).await?;
                write.flush().await
            },
            read.read_exact(&mut response),
        )
        .unwrap();
    }
    assert_eq!(response, data);
}
async fn datagram(
    association: &mut dyn AsyncMessageStream,
    udp: &UdpSocket,
    sequence: u32,
    hopped: bool,
    original_source: &mut Option<SocketAddr>,
) {
    let data = sequence.to_be_bytes().repeat(if hopped { 1024 } else { 1 });
    let mut response = vec![0; data.len()];
    write_message(association, &data).await.unwrap();
    let (length, source) = udp.recv_from(&mut response).await.unwrap();
    assert_eq!(&response[..length], data);
    assert_eq!(
        *original_source.get_or_insert(source),
        source,
        "hopping must preserve the server's UDP association"
    );
    udp.send_to(&response[..length], source).await.unwrap();
    let mut buffer = ReadBuf::new(&mut response);
    read_message(association, &mut buffer).await.unwrap();
    assert_eq!(buffer.filled(), data);
}

async fn echo(listener: TcpListener) {
    let (mut stream, _) = listener.accept().await.unwrap();
    let (mut read, mut write) = stream.split();
    tokio::io::copy(&mut read, &mut write).await.unwrap();
    write.shutdown().await.unwrap();
}
