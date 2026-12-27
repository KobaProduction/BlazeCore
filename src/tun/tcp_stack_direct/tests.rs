use super::super::test_gate::{GateControl, TestGate};
use super::*;
use crate::tun::device::unix::{packet_header, write_framed_packet_with, write_packet_with};
use crate::tun::{
    TunServerConfig,
    device::unix::{Framing, UnixPacketIo, set_nonblocking},
};
use smoltcp::{
    phy::{Device, TxToken},
    socket::tcp::SocketBuffer as TcpSocketBuffer,
};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::io::IntoRawFd;
use std::os::unix::net::{UnixDatagram, UnixStream};
mod connections;
mod fixture;
mod framing;
mod handshake;
mod lifecycle;
mod protocols;
mod wakeup;

#[test]
fn dropped_framed_writes_are_not_counted_as_transmitted() {
    for error in [libc::EAGAIN, libc::ENOBUFS] {
        assert!(
            !write_framed_packet_with(b"packet", &[0; 10], |_, _| {
                Err(io::Error::from_raw_os_error(error))
            })
            .unwrap()
        );
    }
    assert!(
        write_framed_packet_with(b"packet", &[0; 10], |header, data| {
            Ok(header.len() + data.len())
        })
        .unwrap()
    );
}

#[test]
fn eio_writes_are_packet_drops_only_on_linux_kernels() {
    for header in [&[][..], &[0; 4][..], &[0; 10][..]] {
        let mut attempts = 0;
        let result = write_framed_packet_with(b"packet", header, |_, _| {
            attempts += 1;
            Err(io::Error::from_raw_os_error(libc::EIO))
        });
        if cfg!(any(target_os = "linux", target_os = "android")) {
            assert!(!result.unwrap());
        } else {
            assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::EIO));
        }
        assert_eq!(attempts, 1);
    }
}

#[test]
fn enospc_writes_are_packet_drops_only_on_apple_kernels() {
    for header in [&[][..], &[0; 4][..], &[0; 10][..]] {
        let mut attempts = 0;
        let result = write_framed_packet_with(b"packet", header, |_, _| {
            attempts += 1;
            Err(io::Error::from_raw_os_error(libc::ENOSPC))
        });
        if cfg!(any(target_os = "macos", target_os = "ios")) {
            assert!(!result.unwrap());
        } else {
            assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::ENOSPC));
        }
        assert_eq!(attempts, 1);
    }
}

#[test]
fn interface_forwards_ipv4_segmentation_and_keeps_ipv6_mtu() {
    for ipv6 in [false, true] {
        framing::check_segmentation(ipv6);
    }
}

#[test]
fn virtio_framing_is_present_on_udp_and_validated_on_ingress() {
    let (peer, tun) = UnixDatagram::pair().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let mut device = framing::offload_device(&tun);
    let packet = [0x45, 1, 2, 3];
    device.write_packet(&packet).unwrap();
    let mut frame = [0; 64];
    let n = peer.recv(&mut frame).unwrap();
    assert_eq!(n, 14);
    assert_eq!(&frame[..10], &[0; 10]);
    peer.send(&frame[..n]).unwrap();
    assert_eq!(&device.try_recv().unwrap().unwrap()[..], &packet);
    frame[0] = 1;
    peer.send(&frame[..n]).unwrap();
    assert!(device.try_recv().is_err());
}

fn stack_with_test_wake(tun: OwnedFd, wake: Wake, receiver: WakeReceiver) -> TcpStackDirect {
    let stack_config = StackConfig::from(&TunServerConfig::new());
    set_nonblocking(tun.as_raw_fd()).unwrap();
    let device = UnixPacketIo::new(tun, usize::from(stack_config.mtu), Framing::default());
    TcpStackDirect::with_device_and_wake(device, stack_config, None, (wake, receiver)).unwrap()
}

fn stack_at_wait(tun: OwnedFd) -> (TcpStackDirect, GateControl) {
    let (wake, mut receiver) = Wake::new().unwrap();
    let (gate, control) = TestGate::new();
    receiver.before_wait = Some(gate);
    let stack = stack_with_test_wake(tun, wake, receiver);
    control.wait();
    (stack, control)
}

#[tokio::test]
async fn hard_tcp_write_errors_fail_startup_and_running_workers() {
    for startup in [true, false] {
        let (peer, tun) = UnixDatagram::pair().unwrap();
        let syn = handshake::startup_syn();
        tun.shutdown(std::net::Shutdown::Write).unwrap();
        if startup {
            peer.send(&syn).unwrap();
        }
        let stack = TcpStackDirect::new(tun.into(), 1500);
        let error = handshake::write_error(stack, &peer, &syn, startup).await;
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    }
}

#[tokio::test]
async fn hard_udp_write_errors_reach_the_owner() {
    let (_peer, tun) = UnixDatagram::pair().unwrap();
    tun.shutdown(std::net::Shutdown::Write).unwrap();
    let mut stack = TcpStackDirect::new(tun.into(), 1500);
    stack.ready().await.unwrap();
    let (tx, rx) = mpsc::channel(1);
    tx.try_send(PacketBuffer::copy_from_slice(&[0x45, 1, 2, 3]))
        .unwrap();
    stack.set_udp_response_tx(rx);
    let error = tokio::time::timeout(Duration::from_secs(5), stack.finished())
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
}

#[tokio::test]
async fn queued_syn_survives_delayed_handler_setup() {
    for ipv6 in [false, true] {
        for framed in [false, true] {
            handshake::check_queued(handshake::endpoints(ipv6), framed).await;
        }
    }
}

#[tokio::test]
async fn reset_half_open_releases_admission_before_the_next_packet() {
    tokio::time::timeout(Duration::from_secs(5), handshake::check_reset())
        .await
        .unwrap();
}

#[tokio::test]
async fn malformed_syns_never_publish_connections() {
    handshake::malformed().await;
}

#[test]
fn handshake_timeout_is_lifted_only_when_the_connection_is_published() {
    for complete in [false, true] {
        lifecycle::check_timeout(complete);
    }
}

#[test]
fn transmit_storage_is_reused_and_initialized() {
    let (peer, tun) = UnixDatagram::pair().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let mut device = DirectDevice::new(tun.as_raw_fd(), 1500, false);
    let mut storage = None;
    for length in [1000, 100, 1500] {
        let token = device.transmit(stack_now()).unwrap();
        let result = token.consume(length, |buffer| {
            let pointer = buffer.as_ptr();
            assert_eq!(pointer, *storage.get_or_insert(pointer));
            assert!(buffer.iter().all(|&byte| byte == 0));
            buffer.fill(42);
            123
        });
        assert_eq!(result, 123);
        let mut received = [0; 1500];
        assert_eq!(peer.recv(&mut received).unwrap(), length);
        assert!(received[..length].iter().all(|&byte| byte == 42));
    }
}

#[test]
fn packet_writes_retry_only_interruptions_and_never_a_suffix() {
    let payload = [0x45, 1, 2, 3, 4];
    for framed in [false, true] {
        framing::check_write(payload, framed);
    }
}

#[test]
fn time_wait_cleanup_does_not_depend_on_egress_progress() {
    lifecycle::check_time_wait();
}

#[test]
fn closed_socket_keeps_its_pending_reset_until_a_complete_egress_sweep() {
    lifecycle::check_reset();
}

#[tokio::test]
async fn default_admission_preserves_bursts_beyond_old_queue_and_socket_caps() {
    let (peer, tun) = UnixDatagram::pair().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut stack = TcpStackDirect::new(tun.into(), 1500);
    let mut rx = stack.take_tcp_rx().unwrap();
    connections::burst(&peer);
    let connections = tokio::time::timeout(Duration::from_secs(5), async {
        let mut connections = Vec::new();
        for _ in 0..300 {
            connections.push(rx.recv().await.unwrap());
        }
        connections
    })
    .await
    .unwrap();
    drop(connections);
}

#[tokio::test]
async fn abandoned_connection_sends_reset_before_releasing_socket() {
    let (peer, tun) = UnixDatagram::pair().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let mut stack = TcpStackDirect::new(tun.into(), 1500);
    let mut rx = stack.take_tcp_rx().unwrap();
    connections::send_payload(&peer);
    connections::abandon(rx.recv().await.unwrap()).await;
    connections::check_reopened(&peer);
}

#[test]
fn mapped_ipv6_addresses_are_filtered_before_transport_dispatch() {
    for (source, target) in [
        ("::ffff:10.0.0.2", "2001:db8::1"),
        ("fd00::2", "::ffff:1.1.1.1"),
        ("fd00::2", "2001:db8::1"),
    ] {
        let source: std::net::Ipv6Addr = source.parse().unwrap();
        let target: std::net::Ipv6Addr = target.parse().unwrap();
        for tcp in [false, true] {
            connections::check_mapped(source, target, tcp);
        }
    }
}

#[test]
fn dropped_tcp_receiver_resets_established_connections() {
    let (peer, tun) = UnixDatagram::pair().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut stack = TcpStackDirect::new(tun.into(), 1500);
    drop(stack.take_tcp_rx());
    connections::dropped_receiver(&peer);
    assert!(stack.is_running());
}

#[test]
fn packet_information_roundtrips_ipv4_and_ipv6() {
    use std::os::unix::net::UnixDatagram;
    let (peer, tun) = UnixDatagram::pair().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    set_nonblocking(tun.as_raw_fd()).unwrap();
    let mut device = DirectDevice::new(tun.as_raw_fd(), 1500, true);
    for version in [0x45, 0x60] {
        let packet = [version, 1, 2, 3, 4, 5];
        let mut framed = packet_header(version).unwrap().to_vec();
        framed.extend_from_slice(&packet);
        peer.send(&framed).unwrap();
        assert_eq!(&device.try_recv().unwrap().unwrap()[..], &packet);
        device.write_packet(&packet).unwrap();
        let mut buf = [0; 64];
        let n = peer.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], &framed);
    }
}

#[test]
fn disabled_tcp_and_udp_do_not_reach_async_handlers() {
    for tcp in [false, true] {
        protocols::check_disabled(tcp);
    }
}

#[test]
fn udp_ingress_buffers_a_burst_before_the_async_reader_runs() {
    let (peer, tun) = UnixDatagram::pair().unwrap();
    // Keeps the fixture's kernel queue from limiting the ingress burst on macOS.
    socket2::SockRef::from(&tun)
        .set_recv_buffer_size(256 * 1024)
        .unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut stack = TcpStackDirect::new(tun.into(), 1500);
    let mut received = stack.take_udp_rx().unwrap();
    protocols::udp_burst(&peer);
    assert_eq!(received.len(), 128);
    for sequence in 0u16..128 {
        let packet = received.try_recv().unwrap();
        let ip = Ipv4Packet::new_checked(&*packet).unwrap();
        let udp = smoltcp::wire::UdpPacket::new_checked(ip.payload()).unwrap();
        assert_eq!(udp.payload(), &sequence.to_be_bytes());
    }
    assert!(received.is_empty());
}

#[test]
fn icmp_echo_replies_respect_protocol_switch() {
    for enabled in [true, false] {
        protocols::check_echo(enabled);
    }
}

#[test]
fn socket_owner_drop_wakes_readers_and_writers() {
    wakeup::drop_owner();
}

#[tokio::test]
async fn idle_stack_delivers_udp_output_without_inbound_traffic() {
    use crate::{ip_stack::udp_packet::build_udp_packet, routing::packet_udp::UdpHandler};
    let (peer, tun) = UnixDatagram::pair().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let (stack, tx, waiting) = wakeup::idle_stack(tun.into());
    let (_, from_tun) = mpsc::channel(1);
    let (_, writer) = UdpHandler::new(from_tun, tx, stack.wake_handle()).split();
    let src = "1.1.1.1:53".parse().unwrap();
    let dst = "10.0.0.2:10001".parse().unwrap();
    writer
        .send((PacketBuffer::copy_from_slice(b"reply"), src, dst))
        .await
        .unwrap();
    drop(waiting);
    let expected = build_udp_packet(b"reply", src, dst).unwrap();
    let mut reply = [0; 1500];
    let length = peer.recv(&mut reply).unwrap();
    assert_eq!(&reply[..length], &*expected);
}

#[test]
fn one_notification_drains_more_than_one_response_batch() {
    let (peer, tun) = UnixDatagram::pair().unwrap();
    // The entire burst must fit even if the receiving thread is not scheduled yet.
    socket2::SockRef::from(&peer)
        .set_recv_buffer_size(256 * 1024)
        .unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let mut stack = TcpStackDirect::new(tun.into(), 1500);
    let (tx, rx) = mpsc::channel(2 * MAX_PACKET_BATCH + 1);
    for index in 0..2 * MAX_PACKET_BATCH + 1 {
        tx.try_send(PacketBuffer::copy_from_slice(&[index as u8]))
            .unwrap();
    }
    stack.set_udp_response_tx(rx);
    wakeup::receive_burst(&peer);
}

#[test]
fn setup_published_after_the_snapshot_interrupts_the_idle_wait() {
    let (peer, tun) = UnixDatagram::pair().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let (mut stack, gate) = stack_at_wait(tun.into());
    let (tx, rx) = mpsc::channel(1);
    tx.try_send(PacketBuffer::copy_from_slice(b"reply"))
        .unwrap();
    stack.set_udp_response_tx(rx);
    drop(gate);
    let mut reply = [0; 5];
    assert_eq!(peer.recv(&mut reply).unwrap(), 5);
    assert_eq!(&reply, b"reply");
}

#[test]
fn retransmission_deadline_runs_without_new_input() {
    let (peer, tun) = UnixDatagram::pair().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut stack = TcpStackDirect::new(tun.into(), 1500);
    let rx = stack.take_tcp_rx().unwrap();
    let syn = handshake::startup_syn();
    peer.send(&syn).unwrap();
    let mut buf = [0; 1500];
    let mut sequence = None;
    for _ in 0..2 {
        let length = peer.recv(&mut buf).unwrap();
        let ip = Ipv4Packet::new_checked(&buf[..length]).unwrap();
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        assert!(tcp.syn() && tcp.ack());
        if let Some(sequence) = sequence {
            assert_eq!(tcp.seq_number(), sequence);
        }
        sequence = Some(tcp.seq_number());
    }
    assert!(rx.is_empty());
}

#[test]
fn test_stack_shutdown_on_eof() {
    let (server, client) = UnixStream::pair().expect("Failed to create socket pair");
    let stack = TcpStackDirect::new(client.into(), 1500);

    thread::sleep(Duration::from_millis(100));
    assert!(stack.is_running(), "Stack thread should be running");

    // Closing the writer end triggers EOF on the reader.
    drop(server);

    let start = std::time::Instant::now();
    let timeout = Duration::from_secs(2);

    while stack.is_running() {
        if start.elapsed() > timeout {
            panic!("Stack thread did not exit after EOF on FD");
        }
        thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn idle_stack_drop_does_not_require_incoming_io() {
    let (peer, client) = UnixStream::pair().unwrap();
    let (stack, gate) = stack_at_wait(client.into());
    let (tx, rx) = std::sync::mpsc::channel();
    let dropper = thread::spawn(move || {
        drop(stack);
        let _ = tx.send(());
    });
    drop(gate);
    let result = rx.recv_timeout(Duration::from_secs(5));
    drop(peer);
    dropper.join().unwrap();
    assert!(result.is_ok());
}

#[test]
fn test_stack_exits_promptly() {
    // Verifies the stack exits within 1 second of EOF, catching
    // regressions that would cause CPU spin on a dead fd.
    let (server, client) = UnixStream::pair().expect("Failed to create socket pair");
    let stack = TcpStackDirect::new(client.into(), 1500);

    thread::sleep(Duration::from_millis(100));
    assert!(stack.is_running());

    drop(server);

    let start = std::time::Instant::now();
    let timeout = Duration::from_secs(1);

    while stack.is_running() {
        if start.elapsed() > timeout {
            panic!("Stack thread took >1s to exit after EOF (possible spin)");
        }
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn test_write_packet_eagain() {
    // Fill a non-blocking socket's write buffer, then verify write_packet
    // treats EAGAIN the same as ENOBUFS (drops the packet, returns Ok).
    let (reader, writer) = UnixStream::pair().expect("Failed to create socket pair");
    let writer_fd = writer.into_raw_fd();

    set_nonblocking(writer_fd).expect("set_nonblocking");

    wakeup::fill_buffer(writer_fd);

    // Now write_packet should drop the packet gracefully
    let device = fixture::clone_device(writer_fd);
    let result = device.send_ip(&[1, 2, 3]);
    assert!(
        result.is_ok(),
        "write_packet should return Ok on EAGAIN, got {:?}",
        result
    );

    unsafe { libc::close(writer_fd) };
    drop(reader);
}
