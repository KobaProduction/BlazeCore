use super::*;
use super::{
    flows::{
        FIRST_EPHEMERAL_PORT, LAST_EPHEMERAL_PORT, TcpEntry, UdpEntry, allocate_local,
        reconcile_tcp, tcp_socket,
    },
    frame::packet_info,
};
use crate::{
    ip_stack::{
        tcp_conn::{
            TcpConnectionControl,
            stack::{TCP_HANDSHAKE_TIMEOUT, TCP_PEER_SILENCE_TIMEOUT},
        },
        udp::UdpControl,
    },
    resources::Budget,
};
use parking_lot::Mutex;
use smoltcp::{
    iface::{Config, Interface, SocketSet},
    socket::tcp::{Socket as TcpSocket, State},
    wire::{HardwareAddress, IpCidr, IpProtocol, Ipv4Packet, TcpControl, TcpPacket},
};
use std::collections::HashMap;

mod allocation;
mod ingress;
mod queue;
mod shutdown;
mod timers;
async fn send_syn(stack: &PacketStack, source: SocketAddr, target: SocketAddr, seq: u32) {
    send(
        stack,
        tcp_segment(source, target, seq, TcpControl::Syn, None),
    )
    .await;
}
async fn send_ack(stack: &PacketStack, source: SocketAddr, target: SocketAddr, ack: Option<u32>) {
    send(
        stack,
        tcp_segment(source, target, 1001, TcpControl::None, ack),
    )
    .await;
}
type Output = mpsc::Receiver<PacketBuffer>;
fn test_stack(ip: IpAddr, inbound: bool) -> PacketStack {
    PacketStack::new(vec![ip], 1408, inbound, PacketResourceLimits::default()).unwrap()
}
fn limited(limit: usize) -> PacketStack {
    PacketStack::new(
        vec!["10.77.0.1".parse().unwrap()],
        1408,
        true,
        PacketResourceLimits {
            max_tcp_connections: Some(limit),
            ..Default::default()
        },
    )
    .unwrap()
}
fn empty<T>(queue: &mut mpsc::Receiver<T>) {
    assert!(matches!(
        queue.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}
async fn send(stack: &PacketStack, packet: PacketBuffer) {
    stack.input.send(packet).await.unwrap();
    stack.handle.wake.notify();
}
#[test]
fn local_allocation_preserves_family_order_wraps_and_skips_both_flow_types() {
    allocation::check();
}

#[tokio::test]
async fn canceled_commands_still_advance_the_local_port_cursor() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let stack = test_stack("10.77.0.1".parse().unwrap(), false);
        let target = "10.77.0.2:443".parse().unwrap();
        let (tcp, canceled) = oneshot::channel();
        drop(canceled);
        stack.handle.send(Command::Tcp(target, tcp)).await.unwrap();
        let (udp, canceled) = oneshot::channel();
        drop(canceled);
        stack.handle.send(Command::Udp(target, udp)).await.unwrap();
        let connection = stack.handle.open_udp(target).await.unwrap();
        assert_eq!(
            connection.control.lock().local.port(),
            FIRST_EPHEMERAL_PORT + 2
        );
    })
    .await
    .unwrap();
}

fn tcp_segment(
    source: SocketAddr,
    target: SocketAddr,
    sequence: u32,
    control: TcpControl,
    ack: Option<u32>,
) -> PacketBuffer {
    tcp_segment_with_data(source, target, sequence, control, ack, &[])
}

fn tcp_segment_with_data(
    source: SocketAddr,
    target: SocketAddr,
    sequence: u32,
    control: TcpControl,
    ack: Option<u32>,
    payload: &[u8],
) -> PacketBuffer {
    let mut tcp = etherparse::TcpHeader::new(source.port(), target.port(), sequence, 65535);
    tcp.syn = control == TcpControl::Syn;
    tcp.rst = control == TcpControl::Rst;
    tcp.fin = control == TcpControl::Fin;
    tcp.ack = ack.is_some();
    tcp.acknowledgment_number = ack.unwrap_or(0);
    let builder = match (source.ip(), target.ip()) {
        (IpAddr::V4(source), IpAddr::V4(target)) => {
            etherparse::PacketBuilder::ipv4(source.octets(), target.octets(), 64)
        }
        (IpAddr::V6(source), IpAddr::V6(target)) => {
            etherparse::PacketBuilder::ipv6(source.octets(), target.octets(), 64)
        }
        _ => unreachable!(),
    }
    .tcp_header(tcp);
    let mut packet = PacketBuffer::with_capacity(builder.size(payload.len()));
    packet.resize(builder.size(payload.len()));
    builder.write(&mut &mut packet[..], payload).unwrap();
    packet
}

#[tokio::test]
async fn inbound_publication_waits_for_handshake_and_preserves_final_ack_data_and_fin() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for (source, target) in [
            ("10.77.0.2:40000", "198.18.0.1:443"),
            ("[fd77::2]:40000", "[fd77::1]:443"),
        ] {
            for fin in [false, true] {
                ingress::publish(source.parse().unwrap(), target.parse().unwrap(), fin).await;
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn unknown_tcp_segments_receive_resets_without_admitting_flows() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for inbound in [false, true] {
            for (local, source, transparent) in [
                ("10.77.0.1", "10.77.0.2:40000", "198.18.0.1"),
                ("fd77::1", "[fd77::2]:40000", "2001:db8::1"),
            ] {
                ingress::unknown(local, source, transparent, inbound).await;
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn inbound_rejects_mapped_ipv4_packet_addresses() {
    tokio::time::timeout(Duration::from_secs(5), ingress::reject_mapped())
        .await
        .unwrap();
}

#[tokio::test]
async fn full_accept_queue_drops_syn_before_sending_synack() {
    tokio::time::timeout(Duration::from_secs(5), queue::full())
        .await
        .unwrap();
}

#[tokio::test]
async fn inbound_handshakes_use_the_configured_limit_not_the_packet_queue_limit() {
    tokio::time::timeout(Duration::from_secs(5), queue::configured_limit())
        .await
        .unwrap();
}

#[tokio::test]
async fn accept_receiver_dropped_during_handshake_resets_the_connection() {
    tokio::time::timeout(Duration::from_secs(5), queue::dropped_receiver())
        .await
        .unwrap();
}

#[test]
fn orphaned_fin_wait_releases_admission_even_when_peer_keeps_sending_acks() {
    for live_peer in [false, true] {
        timers::orphan(live_peer);
    }
}

#[tokio::test]
async fn reset_releases_half_open_and_established_flows_before_the_next_syn() {
    for established in [false, true] {
        tokio::time::timeout(Duration::from_secs(3), shutdown::reset(established))
            .await
            .unwrap();
    }
}

#[test]
fn inbound_handshake_timeout_is_lifted_only_after_establishment() {
    for complete in [false, true] {
        timers::handshake(complete);
    }
}

#[tokio::test]
async fn dropping_after_write_shutdown_finishes_the_fin_exchange_without_reset() {
    tokio::time::timeout(Duration::from_secs(3), shutdown::finish())
        .await
        .unwrap();
}

#[tokio::test]
async fn command_channel_waits_for_capacity_and_rejects_closed_stack() {
    let (handle, mut receiver, _wake_rx) = command_queue();
    let target = "10.77.0.1:53".parse().unwrap();
    let command = || Command::Udp(target, oneshot::channel().0);
    check_capacity(&handle, &mut receiver, target).await;
    handle.commands.try_send(command()).unwrap();
    let mut opening = Box::pin(handle.open_udp(target));
    assert!(futures::poll!(&mut opening).is_pending());
    drop(receiver);
    assert_eq!(
        opening.await.err().unwrap().kind(),
        io::ErrorKind::NotConnected
    );
    assert_eq!(
        handle.open_udp(target).await.err().unwrap().kind(),
        io::ErrorKind::NotConnected
    );
}
fn command_queue() -> (
    StackHandle,
    mpsc::Receiver<Command>,
    crate::ip_stack::wake::WakeReceiver,
) {
    let (commands, receiver) = mpsc::channel(1);
    let (wake, wake_rx) = Wake::new().unwrap();
    let handle = StackHandle {
        commands,
        probes: Arc::default(),
        replies: mpsc::channel(1).0,
        wake,
        running: Arc::new(AtomicBool::new(true)),
    };
    (handle, receiver, wake_rx)
}
async fn check_capacity(
    handle: &StackHandle,
    receiver: &mut mpsc::Receiver<Command>,
    target: SocketAddr,
) {
    let command = || Command::Udp(target, oneshot::channel().0);
    handle.commands.try_send(command()).unwrap();
    let mut opening = Box::pin(handle.open_udp(target));
    assert!(futures::poll!(&mut opening).is_pending());
    receiver.try_recv().unwrap();
    assert!(futures::poll!(&mut opening).is_pending());
    let Command::Udp(_, result) = receiver.try_recv().unwrap() else {
        panic!("expected UDP open");
    };
    let _ = result.send(Err(io::ErrorKind::AddrNotAvailable.into()));
    assert_eq!(
        opening.await.err().unwrap().kind(),
        io::ErrorKind::AddrNotAvailable
    );
}

#[tokio::test]
async fn refused_outbound_handshakes_report_connection_refused() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for (local, target) in [("10.77.0.1", "10.77.0.2:443"), ("fd77::1", "[fd77::2]:443")] {
            let target: SocketAddr = target.parse().unwrap();
            let mut stack = test_stack(local.parse().unwrap(), false);
            let mut output = stack.output.take().unwrap();
            let reject = reject_connect(&stack, &mut output, target);
            let (result, ()) = tokio::join!(stack.handle.connect(target), reject);
            assert_eq!(
                result.err().unwrap().kind(),
                io::ErrorKind::ConnectionRefused
            );
        }
    })
    .await
    .unwrap();
}
async fn reject_connect(stack: &PacketStack, output: &mut Output, target: SocketAddr) {
    let syn = output.recv().await.unwrap();
    let info = packet_info(&syn).unwrap();
    let tcp = TcpPacket::new_checked(&syn[info.transport_offset..info.length]).unwrap();
    assert!(tcp.syn() && !tcp.ack());
    stack
        .input
        .send(tcp_segment(
            target,
            info.source,
            0,
            TcpControl::Rst,
            Some((tcp.seq_number() + 1).0 as u32),
        ))
        .await
        .unwrap();
    stack.handle.wake.notify();
}

#[tokio::test(start_paused = true)]
async fn tcp_connect_timeout_includes_waiting_for_command_capacity() {
    let (handle, mut receiver, _wake_rx) = command_queue();
    let target = "10.77.0.1:443".parse().unwrap();
    handle
        .commands
        .try_send(Command::Tcp(target, oneshot::channel().0))
        .unwrap();
    let error = handle.connect(target).await.err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(error.to_string(), "WireGuard TCP connect timed out");
    receiver.try_recv().unwrap();
    assert!(matches!(
        receiver.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}

#[tokio::test]
async fn udp_open_bursts_respect_flow_limits_not_queue_capacity() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let limit = QUEUE_CAPACITY * 4;
        let stack = udp_stack(limit);
        let target = "10.77.0.2:53".parse().unwrap();
        let connections =
            futures::future::join_all((0..limit).map(|_| stack.handle.open_udp(target)))
                .await
                .into_iter()
                .collect::<io::Result<Vec<_>>>()
                .unwrap();
        assert_eq!(connections.len(), limit);
        assert_eq!(
            stack.handle.open_udp(target).await.err().unwrap().kind(),
            crate::resources::exhausted().kind()
        );
    })
    .await
    .unwrap();
}

fn udp_stack(limit: usize) -> PacketStack {
    PacketStack::new(
        vec!["10.77.0.1".parse().unwrap()],
        1408,
        false,
        PacketResourceLimits {
            max_udp_sessions: Some(limit),
            max_udp_destinations: Some(limit),
            ..Default::default()
        },
    )
    .unwrap()
}

#[tokio::test]
async fn malformed_syns_do_not_admit_flows_or_capture_later_peers() {
    tokio::time::timeout(Duration::from_secs(3), ingress::malformed())
        .await
        .unwrap();
}

#[test]
fn classification_tracks_transport_offset_and_length() {
    for (source, target, offset) in [
        ("10.0.0.1:1", "10.0.0.2:2", 20),
        ("[fd77::1]:1", "[fd77::2]:2", 40),
    ] {
        let source = source.parse().unwrap();
        let target = target.parse().unwrap();
        let packet =
            crate::ip_stack::udp_packet::build_udp_packet(b"data", source, target).unwrap();
        check_info(&packet, source, target, offset);

        if source.is_ipv4() {
            check_options(&packet, offset);
        }
    }
}

fn check_info(packet: &PacketBuffer, source: SocketAddr, target: SocketAddr, offset: usize) {
    let info = packet_info(packet).unwrap();
    assert_eq!(info.protocol, IpProtocol::Udp);
    assert_eq!(info.source, source);
    assert_eq!(info.target, target);
    assert!(!info.syn);
    assert_eq!(info.transport_offset, offset);
    assert_eq!(info.length, packet.len());
    assert_eq!(&packet[info.transport_offset + 8..info.length], b"data");
}

fn check_options(packet: &[u8], offset: usize) {
    let mut options = packet[..offset].to_vec();
    options.extend_from_slice(&[0; 4]);
    options.extend_from_slice(&packet[offset..]);
    let length = options.len();
    let mut ip = Ipv4Packet::new_unchecked(&mut options);
    ip.set_header_len(24);
    ip.set_total_len(length as u16);
    ip.fill_checksum();
    let info = packet_info(&options).unwrap();
    assert_eq!(info.transport_offset, 24);
    assert_eq!(info.length, length);
    assert_eq!(&options[info.transport_offset + 8..info.length], b"data");
}

#[test]
fn classification_rejects_fragments_extensions_and_bad_checksums() {
    assert!(packet_info(&packet()).is_some());
    for offset in [0, 1] {
        let mut bytes = packet();
        let mut ip = Ipv4Packet::new_unchecked(&mut *bytes);
        ip.set_more_frags(true);
        ip.set_frag_offset(offset);
        ip.fill_checksum();
        assert!(packet_info(&bytes).is_none());
    }
    let mut bytes = packet();
    bytes[31] ^= 1;
    assert!(packet_info(&bytes).is_none());
    let mut bytes = packet();
    bytes[10] ^= 1;
    assert!(packet_info(&bytes).is_none());
    check_extension();
}
fn packet() -> PacketBuffer {
    crate::ip_stack::udp_packet::build_udp_packet(
        b"data",
        "10.0.0.1:1".parse().unwrap(),
        "10.0.0.2:2".parse().unwrap(),
    )
    .unwrap()
}
fn check_extension() {
    let mut bytes = crate::ip_stack::udp_packet::build_udp_packet(
        b"data",
        "[fd77::1]:1".parse().unwrap(),
        "[fd77::2]:2".parse().unwrap(),
    )
    .unwrap();
    assert!(packet_info(&bytes).is_some());
    bytes[6] = 44;
    assert!(packet_info(&bytes).is_none());
}
