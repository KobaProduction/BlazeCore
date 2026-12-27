use super::*;
pub(super) async fn reset(established: bool) {
    let mut stack = limited(1);
    let mut accepted = stack.tcp.take().unwrap();
    let mut output = stack.output.take().unwrap();
    let target = "198.18.0.1:443".parse().unwrap();
    let first = "10.77.0.2:40000".parse().unwrap();
    let second = next_source(first, established);
    let mut previous = open_first(
        &stack,
        &mut output,
        &mut accepted,
        first,
        target,
        established,
    )
    .await;
    restart(&stack, &mut output, first, second, target).await;
    verify_replacement(&stack, &mut accepted, second, target, &mut previous).await;
}
fn next_source(first: SocketAddr, established: bool) -> SocketAddr {
    if established {
        first
    } else {
        "10.77.0.3:50000".parse().unwrap()
    }
}
async fn verify_replacement(
    stack: &PacketStack,
    accepted: &mut mpsc::Receiver<AcceptedTcp>,
    second: SocketAddr,
    target: SocketAddr,
    previous: &mut Option<AcceptedTcp>,
) {
    let next = accepted.recv().await.unwrap();
    assert_eq!(next.source, second);
    assert_eq!(next.target, target);
    if let Some(previous) = previous {
        use tokio::io::AsyncReadExt;
        assert_eq!(previous.connection.read(&mut [0; 1]).await.unwrap(), 0);
    }
    queue::barriers(stack, target).await;
    assert_eq!(stack.counts.tcp.load(Ordering::Relaxed), 1);
    assert!(accepted.try_recv().is_err());
}
async fn open_first(
    stack: &PacketStack,
    output: &mut Output,
    accepted: &mut mpsc::Receiver<AcceptedTcp>,
    first: SocketAddr,
    target: SocketAddr,
    established: bool,
) -> Option<AcceptedTcp> {
    send_syn(stack, first, target, 1000).await;
    let reply = output.recv().await.unwrap();
    let ip = Ipv4Packet::new_checked(&*reply).unwrap();
    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
    assert!(tcp.syn() && tcp.ack());
    assert_eq!(tcp.ack_number().0, 1001);
    empty(accepted);
    if !established {
        return None;
    }
    let ack = (tcp.seq_number() + 1).0 as u32;
    send_ack(stack, first, target, Some(ack)).await;
    Some(accepted.recv().await.unwrap())
}
async fn restart(
    stack: &PacketStack,
    output: &mut Output,
    first: SocketAddr,
    second: SocketAddr,
    target: SocketAddr,
) {
    // An abandoned connect responds to SYN-ACK with RST and no ACK flag.
    stack
        .input
        .try_send(tcp_segment(first, target, 1001, TcpControl::Rst, None))
        .unwrap();
    stack
        .input
        .try_send(tcp_segment(second, target, 5000, TcpControl::Syn, None))
        .unwrap();
    stack.handle.wake.notify();
    let reply = output.recv().await.unwrap();
    let ip = Ipv4Packet::new_checked(&*reply).unwrap();
    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
    assert_eq!(tcp.dst_port(), second.port());
    assert!(tcp.syn() && tcp.ack());
    let ack = (tcp.seq_number() + 1).0 as u32;
    let packet = tcp_segment(second, target, 5001, TcpControl::None, Some(ack));
    send(stack, packet).await;
}
pub(super) async fn finish() {
    use tokio::io::AsyncWriteExt;
    let mut stack = test_stack("10.77.0.1".parse().unwrap(), true);
    let mut accepted = stack.tcp.take().unwrap();
    let mut output = stack.output.take().unwrap();
    let target = "198.18.0.1:443".parse().unwrap();
    let source = "10.77.0.2:40000".parse().unwrap();
    send_syn(&stack, source, target, 1000).await;
    let synack = output.recv().await.unwrap();
    let ip = Ipv4Packet::new_checked(&*synack).unwrap();
    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
    let ack = (tcp.seq_number() + 1).0 as u32;
    send_ack(&stack, source, target, Some(ack)).await;
    let mut flow = accepted.recv().await.unwrap();
    flow.connection.shutdown().await.unwrap();
    drop(flow);
    finish_peer(&stack, &mut output, source, target).await;
}
async fn finish_peer(
    stack: &PacketStack,
    output: &mut Output,
    source: SocketAddr,
    target: SocketAddr,
) {
    let fin = output.recv().await.unwrap();
    let ip = Ipv4Packet::new_checked(&*fin).unwrap();
    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
    assert!(tcp.fin() && !tcp.rst());
    let ack = (tcp.seq_number() + 1).0 as u32;
    send(
        stack,
        tcp_segment(source, target, 1001, TcpControl::Fin, Some(ack)),
    )
    .await;
    let reply = output.recv().await.unwrap();
    let ip = Ipv4Packet::new_checked(&*reply).unwrap();
    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
    assert!(tcp.ack() && !tcp.rst());
    assert_eq!(tcp.ack_number().0, 1002);
}
