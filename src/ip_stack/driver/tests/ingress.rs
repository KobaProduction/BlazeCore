use super::*;
pub(super) async fn publish(source: SocketAddr, target: SocketAddr, fin: bool) {
    let mut stack = test_stack(target.ip(), true);
    let mut accepted = stack.tcp.take().unwrap();
    let mut output = stack.output.take().unwrap();
    duplicate_syn(&stack, source, target).await;
    let ack = read_synack(&mut output).await;
    empty(&mut accepted);
    let flag = if fin {
        TcpControl::Fin
    } else {
        TcpControl::None
    };
    let packet = tcp_segment_with_data(source, target, 1001, flag, Some(ack), b"request");
    send(&stack, packet).await;
    let flow = accepted.recv().await.unwrap();
    assert!(flow.peer.0.is_none());
    assert_eq!((flow.source, flow.target), (source, target));
    exchange(flow, fin, &mut output).await;
    empty(&mut accepted);
}

#[tokio::test]
async fn reassigned_peer_cannot_finish_another_tcp_handshake() {
    tokio::time::timeout(Duration::from_secs(3), reassigned_ack())
        .await
        .unwrap();
}

#[tokio::test]
async fn queued_tcp_response_keeps_the_original_peer_lifetime() {
    tokio::time::timeout(Duration::from_secs(3), queued_reply())
        .await
        .unwrap();
}

async fn queued_reply() {
    let source = "10.77.0.2:40000".parse().unwrap();
    let target: SocketAddr = "10.77.0.1:443".parse().unwrap();
    let mut stack = test_stack(target.ip(), true);
    let mut output = stack.output.take().unwrap();
    let mut syn = tcp_segment(source, target, 1000, TcpControl::Syn, None);
    syn.peer.0 = Some(Arc::default());
    let owner = syn.peer.clone();
    send(&stack, syn).await;
    let ack = read_synack(&mut output).await;
    let mut packet = tcp_segment(source, target, 1001, TcpControl::None, Some(ack));
    packet.peer = owner.clone();
    send(&stack, packet).await;
    let flow = stack.tcp.as_mut().unwrap().recv().await.unwrap();
    let response = read_data_reply(flow, &mut output).await;
    owner.0.as_ref().unwrap().retired.cancel();
    assert!(response.peer.same_peer(&owner) && response.peer.retired());
}

async fn read_data_reply(mut flow: AcceptedTcp, output: &mut Output) -> PacketBuffer {
    use tokio::io::AsyncWriteExt;
    flow.connection.write_all(b"delayed").await.unwrap();
    loop {
        let reply = output.recv().await.unwrap();
        let info = packet_info(&reply).unwrap();
        let tcp = TcpPacket::new_checked(&reply[info.transport_offset..]).unwrap();
        if tcp.payload() == b"delayed" {
            return reply;
        }
    }
}

async fn reassigned_ack() {
    let source = "10.77.0.2:40000".parse().unwrap();
    let target: SocketAddr = "10.77.0.1:443".parse().unwrap();
    let mut stack = test_stack(target.ip(), true);
    let mut output = stack.output.take().unwrap();
    let mut syn = tcp_segment(source, target, 1000, TcpControl::Syn, None);
    syn.peer.0 = Some(Arc::default());
    send(&stack, syn).await;
    let ack = read_synack(&mut output).await;
    let mut packet = tcp_segment(source, target, 1001, TcpControl::None, Some(ack));
    packet.peer.0 = Some(Arc::default());
    send(&stack, packet).await;
    let reply = output.recv().await.unwrap();
    let info = packet_info(&reply).unwrap();
    let tcp = TcpPacket::new_checked(&reply[info.transport_offset..]).unwrap();
    assert!(tcp.rst());
    empty(stack.tcp.as_mut().unwrap());
}

async fn duplicate_syn(stack: &PacketStack, source: SocketAddr, target: SocketAddr) {
    let syn = tcp_segment(source, target, 1000, TcpControl::Syn, None);
    stack
        .input
        .send(PacketBuffer::copy_from_slice(&syn))
        .await
        .unwrap();
    stack.input.send(syn).await.unwrap();
    stack.handle.wake.notify();
}
async fn read_synack(output: &mut Output) -> u32 {
    let reply = output.recv().await.unwrap();
    let info = packet_info(&reply).unwrap();
    let tcp = TcpPacket::new_checked(&reply[info.transport_offset..info.length]).unwrap();
    assert!(tcp.syn() && tcp.ack() && !tcp.rst());
    (tcp.seq_number() + 1).0 as u32
}
async fn exchange(mut flow: AcceptedTcp, fin: bool, output: &mut Output) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut data = [0; 7];
    flow.connection.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"request");
    if fin {
        assert_eq!(flow.connection.read(&mut [0; 1]).await.unwrap(), 0);
    }
    flow.connection.write_all(b"response").await.unwrap();
    loop {
        let reply = output.recv().await.unwrap();
        let info = packet_info(&reply).unwrap();
        let tcp = TcpPacket::new_checked(&reply[info.transport_offset..info.length]).unwrap();
        assert!(!tcp.rst());
        if !tcp.payload().is_empty() {
            assert_eq!(tcp.payload(), b"response");
            break;
        }
    }
}
pub(super) async fn unknown(local: &str, source: &str, transparent: &str, inbound: bool) {
    let mut stack = test_stack(local.parse().unwrap(), inbound);
    let source = source.parse().unwrap();
    let target = SocketAddr::new(
        if inbound { transparent } else { local }.parse().unwrap(),
        49152,
    );
    let mut output = stack.output.take().unwrap();
    let mut accepted = stack.tcp.take().unwrap();
    let reset = tcp_segment(source, target, 5000, TcpControl::Rst, None);
    stack.input.send(reset).await.unwrap();
    for control in [TcpControl::None, TcpControl::Fin, TcpControl::Syn] {
        let packet = tcp_segment(source, target, 5000, control, Some(7000));
        send(&stack, packet).await;
        assert_reset(output.recv().await.unwrap(), target, source);
        empty(&mut accepted);
    }
    // FIFO processing makes the ACK reply a barrier for the preceding RST.
    empty(&mut output);
}
fn assert_reset(packet: PacketBuffer, target: SocketAddr, source: SocketAddr) {
    let info = packet_info(&packet).unwrap();
    assert_eq!(info.source, target);
    assert_eq!(info.target, source);
    let tcp = TcpPacket::new_checked(&packet[info.transport_offset..]).unwrap();
    assert!(tcp.rst());
    assert_eq!(tcp.seq_number().0, 7000);
    assert!(!tcp.ack());
}
pub(super) async fn reject_mapped() {
    let mut stack = test_stack("fd77::1".parse().unwrap(), true);
    let mut accepted = stack.tcp.take().unwrap();
    let mut inbound_udp = stack.udp.take().unwrap();
    let source: SocketAddr = "[fd77::2]:40000".parse().unwrap();
    let target: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
    let barrier =
        crate::ip_stack::udp_packet::build_udp_packet(b"barrier", source, target).unwrap();

    for mapped in ["::ffff:0.0.0.0", "::ffff:224.0.0.251", "::ffff:127.0.0.1"] {
        let mapped = mapped.parse().unwrap();
        for (source, target) in mapped_pairs(source, target, mapped) {
            send_mapped(&stack, source, target, &barrier).await;
            // Receiving the sentinel proves both preceding packets were processed.
            assert_eq!(&*inbound_udp.recv().await.unwrap(), &*barrier);
            empty(&mut accepted);
        }
    }
    assert_eq!(stack.drops.load(Ordering::Relaxed), 12);
}

fn mapped_pairs(
    source: SocketAddr,
    target: SocketAddr,
    mapped: IpAddr,
) -> [(SocketAddr, SocketAddr); 2] {
    [
        (source, SocketAddr::new(mapped, target.port())),
        (SocketAddr::new(mapped, source.port()), target),
    ]
}
async fn send_mapped(
    stack: &PacketStack,
    source: SocketAddr,
    target: SocketAddr,
    barrier: &PacketBuffer,
) {
    stack
        .input
        .send(tcp_segment(source, target, 1000, TcpControl::Syn, None))
        .await
        .unwrap();
    stack
        .input
        .send(crate::ip_stack::udp_packet::build_udp_packet(b"rejected", source, target).unwrap())
        .await
        .unwrap();
    send(stack, PacketBuffer::copy_from_slice(barrier)).await;
}
pub(super) async fn malformed() {
    let mut stack = limited(1);
    let mut accepted = stack.tcp.take().unwrap();
    let mut output = stack.output.take().unwrap();
    for malformed in 0..5 {
        send(&stack, syn(malformed)).await;
    }
    let ack = check_synack(&mut output).await;
    let source = "10.77.0.3:40000".parse().unwrap();
    let target = "198.18.0.1:443".parse().unwrap();
    let packet = tcp_segment(source, target, 1001, TcpControl::None, Some(ack));
    send(&stack, packet).await;
    let flow = accepted.recv().await.unwrap();
    assert_eq!(flow.source, "10.77.0.3:40000".parse().unwrap());
    assert_eq!(flow.target, "198.18.0.1:443".parse().unwrap());
    confirm_count(&stack).await;
    assert!(accepted.try_recv().is_err());
}
async fn confirm_count(stack: &PacketStack) {
    // A command is processed after the packet batch, making the count assertion deterministic.
    let _barrier = stack
        .handle
        .open_udp("10.77.0.2:53".parse().unwrap())
        .await
        .unwrap();
    assert_eq!(stack.counts.tcp.load(Ordering::Relaxed), 1);
}
async fn check_synack(output: &mut Output) -> u32 {
    let reply = output.recv().await.unwrap();
    let ip = Ipv4Packet::new_checked(&*reply).unwrap();
    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
    assert_eq!(
        ip.dst_addr(),
        "10.77.0.3".parse::<std::net::Ipv4Addr>().unwrap()
    );
    assert!(tcp.syn() && tcp.ack());
    (tcp.seq_number() + 1).0 as u32
}
fn syn(malformed: usize) -> PacketBuffer {
    let source = std::net::Ipv4Addr::new(10, 77, 0, if malformed < 4 { 2 } else { 3 });
    let target = "198.18.0.1".parse().unwrap();
    let mut packet = PacketBuffer::with_capacity(44);
    packet.resize(44);
    let mut ip = Ipv4Packet::new_unchecked(&mut *packet);
    smoltcp::wire::Ipv4Repr {
        src_addr: source,
        dst_addr: target,
        next_header: IpProtocol::Tcp,
        payload_len: 24,
        hop_limit: 64,
    }
    .emit(&mut ip, &Default::default());
    set_tcp(ip.payload_mut(), malformed, source, target);
    packet
}
fn set_tcp(
    payload: &mut [u8],
    malformed: usize,
    source: std::net::Ipv4Addr,
    target: std::net::Ipv4Addr,
) {
    let mut tcp = TcpPacket::new_unchecked(payload);
    tcp.set_header_len(24);
    tcp.set_src_port(if malformed == 2 { 0 } else { 40000 });
    tcp.set_dst_port(443);
    tcp.set_seq_number(smoltcp::wire::TcpSeqNumber(1000));
    tcp.set_syn(true);
    tcp.set_fin(malformed == 0);
    tcp.set_rst(malformed == 1);
    tcp.set_window_len(65535);
    if malformed == 3 {
        tcp.options_mut().copy_from_slice(&[2, 1, 0, 0]);
    }
    tcp.fill_checksum(&source.into(), &target.into());
}
