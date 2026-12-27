use super::*;
pub(super) async fn full() {
    let mut stack = test_stack("10.77.0.1".parse().unwrap(), true);
    let mut accepted = stack.tcp.take().unwrap();
    let mut output = stack.output.take().unwrap();
    let mut inbound_udp = stack.udp.take().unwrap();
    let target = "198.18.0.1:443".parse().unwrap();
    let first_ack = fill(&stack, &mut output, target).await;
    empty(&mut accepted);
    let overflow = "10.77.0.2:50000".parse().unwrap();
    reject_overflow(&stack, &mut inbound_udp, &mut output, overflow, target).await;
    let first = "10.77.0.2:40000".parse().unwrap();
    send_ack(&stack, first, target, first_ack).await;
    let _first = accepted.recv().await.unwrap();
    send_syn(&stack, overflow, target, 2000).await;
    check_retry(&mut output, overflow).await;
}
async fn fill(stack: &PacketStack, output: &mut Output, target: SocketAddr) -> Option<u32> {
    let mut first_ack = None;
    for port in 40000..40000 + QUEUE_CAPACITY as u16 {
        let source = SocketAddr::new("10.77.0.2".parse().unwrap(), port);
        send(
            stack,
            tcp_segment(source, target, 1000, TcpControl::Syn, None),
        )
        .await;
        let reply = output.recv().await.unwrap();
        if first_ack.is_none() {
            let ip = Ipv4Packet::new_checked(&*reply).unwrap();
            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            first_ack = Some((tcp.seq_number() + 1).0 as u32);
        }
    }
    first_ack
}
async fn reject_overflow(
    stack: &PacketStack,
    inbound_udp: &mut Output,
    output: &mut Output,
    overflow: SocketAddr,
    target: SocketAddr,
) {
    let syn = tcp_segment(overflow, target, 1000, TcpControl::Syn, None);
    stack.input.send(syn).await.unwrap();
    // The UDP sentinel is delivered only after the preceding SYN has been processed.
    let barrier =
        crate::ip_stack::udp_packet::build_udp_packet(b"barrier", overflow, target).unwrap();
    send(stack, barrier).await;
    inbound_udp.recv().await.unwrap();
    while let Ok(packet) = output.try_recv() {
        let ip = Ipv4Packet::new_checked(&*packet).unwrap();
        assert_ne!(
            TcpPacket::new_checked(ip.payload()).unwrap().dst_port(),
            overflow.port()
        );
    }
}
async fn check_retry(output: &mut Output, overflow: SocketAddr) {
    loop {
        let packet = output.recv().await.unwrap();
        let ip = Ipv4Packet::new_checked(&*packet).unwrap();
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        if tcp.dst_port() == overflow.port() {
            assert!(tcp.syn() && tcp.ack());
            assert_eq!(tcp.ack_number().0, 2001);
            break;
        }
    }
}
pub(super) async fn configured_limit() {
    let mut stack = limited(128);
    let mut output = stack.output.take().unwrap();
    let mut accepted = stack.tcp.take().unwrap();
    let target = "198.18.0.1:443".parse().unwrap();
    let mut acknowledgments = Vec::new();
    for port in 40000..40096 {
        let pending = start_connection(&stack, &mut output, port, target).await;
        acknowledgments.push(pending);
        empty(&mut accepted);
    }
    let mut connections = Vec::new();
    for (source, ack) in acknowledgments {
        send_ack(&stack, source, target, Some(ack)).await;
        let connection = accepted.recv().await.unwrap();
        assert_eq!(connection.source, source);
        connections.push(connection);
    }
    assert_eq!(connections.len(), 96);
}

async fn start_connection(
    stack: &PacketStack,
    output: &mut Output,
    port: u16,
    target: SocketAddr,
) -> (SocketAddr, u32) {
    let source = SocketAddr::new("10.77.0.2".parse().unwrap(), port);
    send_syn(stack, source, target, 1000).await;
    let ack = next_ack(output, port).await;
    (source, ack)
}
async fn next_ack(output: &mut Output, port: u16) -> u32 {
    loop {
        let reply = output.recv().await.unwrap();
        let ip = Ipv4Packet::new_checked(&*reply).unwrap();
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        assert!(tcp.syn() && tcp.ack() && !tcp.rst());
        if tcp.dst_port() == port {
            return (tcp.seq_number() + 1).0 as u32;
        }
    }
}
pub(super) async fn dropped_receiver() {
    let mut stack = limited(1);
    let mut output = stack.output.take().unwrap();
    let source = "10.77.0.2:40000".parse().unwrap();
    let target = "198.18.0.1:443".parse().unwrap();
    let ack = open(&stack, &mut output, source, target).await;
    drop(stack.tcp.take());
    let packet = tcp_segment_with_data(
        source,
        target,
        1001,
        TcpControl::None,
        Some(ack),
        b"request",
    );
    send(&stack, packet).await;
    wait_reset(&mut output).await;
    barriers(&stack, target).await;
    assert_eq!(stack.counts.tcp.load(Ordering::Relaxed), 0);
}

async fn open(
    stack: &PacketStack,
    output: &mut Output,
    source: SocketAddr,
    target: SocketAddr,
) -> u32 {
    send_syn(stack, source, target, 1000).await;
    let reply = output.recv().await.unwrap();
    let ip = Ipv4Packet::new_checked(&*reply).unwrap();
    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
    assert!(tcp.syn() && tcp.ack());
    (tcp.seq_number() + 1).0 as u32
}
async fn wait_reset(output: &mut Output) {
    loop {
        let reply = output.recv().await.unwrap();
        let ip = Ipv4Packet::new_checked(&*reply).unwrap();
        if TcpPacket::new_checked(ip.payload()).unwrap().rst() {
            break;
        }
    }
}
pub(super) async fn barriers(stack: &PacketStack, target: SocketAddr) {
    // Commands run before ingress, so two barriers also observe post-egress cleanup.
    for port in [53, 54] {
        let _barrier = stack
            .handle
            .open_udp(SocketAddr::new(target.ip(), port))
            .await
            .unwrap();
    }
}
