use super::*;

pub(super) async fn exercise_flows(
    tun: Tun,
    echo_port: u16,
    echo_counter: &Counter,
) -> Result<(), Box<dyn std::error::Error>> {
    let dest: SocketAddr = format!("{}:{}", tun.target, echo_port).parse()?;

    let mut handles = Vec::new();

    for flow_id in 0..NUM_FLOWS {
        let tun_ip = tun.ip.to_string();

        let handle = tokio::spawn(stress_flow(flow_id, tun_ip, dest));

        handles.push(handle);
    }

    let mut total_received = 0;
    for handle in handles {
        total_received += handle.await??;
    }
    assert_statistics(total_received, echo_counter);
    Ok(())
}

fn assert_statistics(total_received: usize, echo_counter: &Counter) {
    let total_sent = NUM_FLOWS * PACKETS_PER_FLOW;
    let echo_count = echo_counter.load(std::sync::atomic::Ordering::Relaxed);

    eprintln!(
        "[TEST] Sent: {}, Echo received: {}, Responses received: {}",
        total_sent, echo_count, total_received
    );

    assert_eq!(echo_count, total_sent, "echo server missed UDP requests");
    assert_eq!(total_received, total_sent, "clients missed UDP responses");

    eprintln!("[TEST] ✓ SUCCESS: Stress test completed without packet loss");
}

async fn send_flow(
    test_socket: &UdpSocket,
    flow_id: usize,
    dest: std::net::SocketAddr,
) -> io::Result<()> {
    for pkt_id in 0..PACKETS_PER_FLOW {
        let msg = format!("Flow{}-Pkt{}", flow_id, pkt_id);
        let sent = test_socket.send_to(msg.as_bytes(), dest).await?;
        if sent != msg.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                format!("sent {sent} of {} UDP bytes", msg.len()),
            ));
        }
    }
    Ok(())
}

async fn collect_flow(
    test_socket: &UdpSocket,
    dest: std::net::SocketAddr,
    mut pending: HashSet<Vec<u8>>,
    mut response_buf: Vec<u8>,
) -> io::Result<()> {
    while !pending.is_empty() {
        let (length, source) = test_socket.recv_from(&mut response_buf).await?;
        if source != dest {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("response came from {source}, expected {dest}"),
            ));
        }
        let response = &response_buf[..length];
        if !pending.remove(response) {
            let message = format!("unexpected or duplicate stress response: {response:?}");
            return Err(io::Error::new(io::ErrorKind::InvalidData, message));
        }
    }
    Ok::<(), io::Error>(())
}

async fn stress_flow(
    flow_id: usize,
    tun_ip: String,
    dest: std::net::SocketAddr,
) -> io::Result<usize> {
    let test_socket = bind_socket(&tun_ip)?;

    let pending: HashSet<Vec<u8>> = (0..PACKETS_PER_FLOW)
        .map(|packet_id| format!("Flow{flow_id}-Pkt{packet_id} [STRESS]").into_bytes())
        .collect();
    let response_buf = vec![0u8; 65536];
    send_flow(&test_socket, flow_id, dest).await?;

    tokio::time::timeout(
        Duration::from_secs(10),
        collect_flow(&test_socket, dest, pending, response_buf),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "stress responses timed out"))??;

    Ok::<usize, io::Error>(PACKETS_PER_FLOW)
}
