use super::{driver::PacketStack, udp::UdpConnection};
use crate::{async_stream::*, resources::PacketResourceLimits};
use std::{io, net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    task::JoinSet,
};

fn stack(inbound: bool, ip: &str) -> PacketStack {
    PacketStack::new(
        vec![ip.parse().unwrap()],
        1408,
        inbound,
        PacketResourceLimits {
            // Keeps the transfer fixture at WireGuard's buffer size.
            tcp_buffer_size: 32 * 1024,
            max_tcp_connections: Some(8),
            max_udp_sessions: Some(8),
            max_udp_queued_bytes: Some(65535),
            ..Default::default()
        },
    )
    .unwrap()
}
fn bridge(left: &mut PacketStack, right: &mut PacketStack) -> JoinSet<()> {
    let mut tasks = JoinSet::new();
    bridge_direction(&mut tasks, left, right);
    bridge_direction(&mut tasks, right, left);
    tasks
}
fn bridge_direction(tasks: &mut JoinSet<()>, from: &mut PacketStack, to: &PacketStack) {
    let mut input = from.output.take().unwrap();
    let output = to.input.clone();
    let wake = to.handle.wake.clone();
    tasks.spawn(async move {
        while let Some(packet) = input.recv().await {
            if output.send(packet).await.is_err() {
                break;
            }
            wake.notify();
        }
    });
}
async fn write_udp(stream: &mut UdpConnection, bytes: &[u8]) -> io::Result<()> {
    futures::future::poll_fn(|cx| std::pin::Pin::new(&mut *stream).poll_write_message(cx, bytes))
        .await
}
async fn read_udp(stream: &mut UdpConnection) -> io::Result<Vec<u8>> {
    let mut bytes = [0; 2048];
    let mut buf = tokio::io::ReadBuf::new(&mut bytes);
    futures::future::poll_fn(|cx| std::pin::Pin::new(&mut *stream).poll_read_message(cx, &mut buf))
        .await?;
    Ok(buf.filled().to_vec())
}

#[tokio::test]
async fn tcp_half_close_preserves_reply_and_large_transfer() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut client = stack(false, "10.77.0.2");
        let mut server = stack(true, "10.77.0.1");
        let mut tasks = bridge(&mut client, &mut server);
        respond_after_fin(&mut server, &mut tasks);
        let mut stream = client
            .handle
            .connect("198.18.0.1:443".parse().unwrap())
            .await
            .unwrap();
        stream.write_all(&vec![0x5a; 200_000]).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"after FIN");
    })
    .await
    .unwrap();
}

fn respond_after_fin(server: &mut PacketStack, tasks: &mut JoinSet<()>) {
    let mut incoming = server.tcp.take().unwrap();
    tasks.spawn(async move {
        let mut stream = incoming.recv().await.unwrap().connection;
        let mut data = Vec::new();
        stream.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, vec![0x5a; 200_000]);
        stream.write_all(b"after FIN").await.unwrap();
        stream.shutdown().await.unwrap();
    });
}

#[tokio::test]
async fn udp_empty_datagrams_boundaries_mtu_and_shutdown() {
    for (local, remote) in [("10.77.0.2", "10.77.0.1"), ("fd77::2", "fd77::1")] {
        tokio::time::timeout(Duration::from_secs(3), udp_roundtrip(local, remote))
            .await
            .unwrap();
    }
}
async fn udp_roundtrip(local: &str, remote: &str) {
    let mut client = stack(false, local);
    let mut server = stack(false, remote);
    let _bridge = bridge(&mut client, &mut server);
    let target = SocketAddr::new(remote.parse().unwrap(), 49152);
    let mut outbound = client.handle.open_udp(target).await.unwrap();
    let mut reverse = server
        .handle
        .open_udp(SocketAddr::new(local.parse().unwrap(), 49152))
        .await
        .unwrap();
    check_datagrams(&mut outbound, &mut reverse).await;
    check_limits(&client, &mut outbound, &mut reverse).await;
    drop(client);
    assert!(read_udp(&mut outbound).await.is_err());
    assert!(write_udp(&mut outbound, b"closed").await.is_err());
}
async fn check_datagrams(outbound: &mut UdpConnection, reverse: &mut UdpConnection) {
    for data in [&b"one"[..], &b""[..], &b"three"[..]] {
        write_udp(outbound, data).await.unwrap();
        assert_eq!(read_udp(reverse).await.unwrap(), data);
        write_udp(reverse, data).await.unwrap();
        assert_eq!(read_udp(outbound).await.unwrap(), data);
    }
}
async fn check_limits(
    client: &PacketStack,
    outbound: &mut UdpConnection,
    reverse: &mut UdpConnection,
) {
    write_udp(outbound, &[0; 1408]).await.unwrap();
    assert_eq!(client.drops.load(std::sync::atomic::Ordering::Relaxed), 1);
    write_udp(outbound, b"after oversize").await.unwrap();
    assert_eq!(read_udp(reverse).await.unwrap(), b"after oversize");
    let permit = outbound.control.lock().budget.acquire(65535).unwrap();
    write_udp(outbound, b"over budget").await.unwrap();
    assert_eq!(client.drops.load(std::sync::atomic::Ordering::Relaxed), 2);
    drop(permit);
    write_udp(outbound, b"after budget").await.unwrap();
    assert_eq!(read_udp(reverse).await.unwrap(), b"after budget");
}

#[tokio::test]
async fn canceled_connects_release_admission_and_stopped_handles_fail() {
    let mut client = stack(false, "10.77.0.2");
    cancel_pending(&client).await;
    let mut server = stack(true, "10.77.0.1");
    while client.output.as_mut().unwrap().try_recv().is_ok() {}
    let _bridge = bridge(&mut client, &mut server);
    let stream = tokio::time::timeout(
        Duration::from_secs(2),
        client.handle.connect("10.77.0.1:80".parse().unwrap()),
    )
    .await
    .unwrap()
    .unwrap();
    let handle = client.handle.clone();
    drop(stream);
    drop(client);
    expect_stopped(handle).await;
}

async fn expect_stopped(handle: super::driver::StackHandle) {
    let error = handle
        .open_udp("10.77.0.1:80".parse().unwrap())
        .await
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::NotConnected);
}
async fn cancel_pending(client: &PacketStack) {
    for _ in 0..16 {
        assert!(
            tokio::time::timeout(
                Duration::from_millis(10),
                client.handle.connect("10.77.0.1:80".parse().unwrap())
            )
            .await
            .is_err()
        );
    }
}

#[test]
fn adapters_have_the_required_traits() {
    fn tcp<T: AsyncStream>() {}
    fn udp<T: AsyncMessageStream>() {}
    tcp::<super::tcp_conn::TcpConnection>();
    udp::<UdpConnection>();
}

#[test]
fn shutdown_during_wake_acknowledgment_never_parks_the_worker() {
    let (sent, received) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for _ in 0..256 {
            let mut stack = stack(false, "10.77.0.2");
            let mut done = std::mem::replace(&mut stack.done, tokio::sync::oneshot::channel().1);
            let replies = stack.replies.clone();
            stack.handle.wake.notify();
            drop(stack);
            done.try_recv().expect("worker exited without completing");
            assert!(replies.is_closed(), "worker retained its reply receiver");
        }
        sent.send(()).unwrap();
    });
    received.recv_timeout(Duration::from_secs(5)).unwrap();
}

#[tokio::test]
async fn udp_receive_saturation_is_bounded_and_counted() {
    tokio::time::timeout(Duration::from_secs(3), saturate())
        .await
        .unwrap();
}
async fn saturate() {
    let stack = stack(false, "10.77.0.2");
    let remote = "10.77.0.1:53".parse().unwrap();
    let mut stream = stack.handle.open_udp(remote).await.unwrap();
    let local = stream.control.lock().local;
    for byte in 0..32 {
        inject(&stack, &[byte], remote, local).await;
    }
    wait_for_saturation(&stack).await;
    for byte in 0..8 {
        assert_eq!(read_udp(&mut stream).await.unwrap(), [byte]);
    }
    drop(stream);
    check_saturation_cleanup(stack).await;
}

async fn check_saturation_cleanup(stack: PacketStack) {
    use std::sync::atomic::Ordering;
    while stack.counts.outbound_udp.load(Ordering::Relaxed) != 0 {
        tokio::task::yield_now().await;
    }
    let counts = stack.counts.clone();
    drop(stack);
    assert_eq!(counts.tcp.load(Ordering::Relaxed), 0);
    assert_eq!(counts.outbound_udp.load(Ordering::Relaxed), 0);
}
async fn wait_for_saturation(stack: &PacketStack) {
    use std::sync::atomic::Ordering;
    while stack.drops.load(Ordering::Relaxed) != 24
        || stack.counts.outbound_udp.load(Ordering::Relaxed) != 1
    {
        tokio::task::yield_now().await;
    }
    assert_eq!(stack.counts.outbound_udp.load(Ordering::Relaxed), 1);
}
async fn inject(stack: &PacketStack, bytes: &[u8], source: SocketAddr, local: SocketAddr) {
    let packet = crate::ip_stack::udp_packet::build_udp_packet(bytes, source, local).unwrap();
    stack.input.send(packet).await.unwrap();
    stack.handle.wake.notify();
}

#[tokio::test]
async fn udp_admission_and_remote_tuple_isolation() {
    tokio::time::timeout(Duration::from_secs(3), exercise_isolation())
        .await
        .unwrap();
}
async fn exercise_isolation() {
    let mut stack = stack(false, "10.77.0.2");
    let remote: SocketAddr = "10.77.0.1:53".parse().unwrap();
    let mut streams = Vec::new();
    for _ in 0..8 {
        streams.push(stack.handle.open_udp(remote).await.unwrap());
    }
    assert!(stack.handle.open_udp(remote).await.is_err());
    check_spoofing(&stack, &mut streams[0], remote).await;
    assert!(stack.udp.as_mut().unwrap().try_recv().is_err());
    drop(streams);
    let connection = stack.handle.open_udp(remote).await.unwrap();
    drop(connection);
    drop(stack);
}
async fn check_spoofing(stack: &PacketStack, stream: &mut UdpConnection, remote: SocketAddr) {
    let local = stream.control.lock().local;
    for source in ["10.77.0.3:53", "10.77.0.1:54"] {
        inject(stack, b"spoofed", source.parse().unwrap(), local).await;
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(50), read_udp(stream))
            .await
            .is_err()
    );
    inject(stack, b"valid", remote, local).await;
    assert_eq!(read_udp(stream).await.unwrap(), b"valid");
}

#[tokio::test]
async fn udp_drop_releases_each_admission_limit_without_retrying() {
    tokio::time::timeout(Duration::from_secs(3), async {
        for (sessions, destinations) in [(Some(1), None), (None, Some(1)), (Some(1), Some(1))] {
            let stack = limited_stack(sessions, destinations);
            let remote = "10.77.0.1:53".parse().unwrap();
            let connection = stack.handle.open_udp(remote).await.unwrap();
            assert!(stack.handle.open_udp(remote).await.is_err());
            drop(connection);
            for _ in 0..128 {
                drop(stack.handle.open_udp(remote).await.unwrap());
            }
        }
    })
    .await
    .unwrap();
}

fn limited_stack(sessions: Option<usize>, destinations: Option<usize>) -> PacketStack {
    PacketStack::new(
        vec!["10.77.0.2".parse().unwrap()],
        1408,
        false,
        PacketResourceLimits {
            max_udp_sessions: sessions,
            max_udp_destinations: destinations,
            ..Default::default()
        },
    )
    .unwrap()
}
