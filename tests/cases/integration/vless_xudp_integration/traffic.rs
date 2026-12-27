use super::*;

pub(super) async fn concurrent_connection(
    proxy: RelayAddress,
    echo: RelayAddress,
    id: u64,
    reality: bool,
) -> Result<(), String> {
    if reality {
        sleep(Duration::from_millis(id * 500)).await;
    }
    let mut client = connect(&proxy, &echo)
        .await
        .map_err(|e| format!("Cannot connect to VLESS: {e}"))?;
    for packet in 1..=3 {
        let message = if reality {
            format!("REALITY-Conn-{id}-Packet-{packet}")
        } else {
            format!("Conn-{id} Packet-{packet}")
        };
        let wait = if reality { 15 } else { 3 };
        concurrent_packet(&mut client, message, wait).await?;
    }
    Ok(())
}

pub(super) async fn concurrent_packet(
    client: &mut Client,
    message: String,
    wait: u64,
) -> Result<(), String> {
    client
        .send_packet(message.as_bytes())
        .await
        .map_err(|e| format!("Write failed: {e}"))?;
    let payload = client
        .recv_packet(Duration::from_secs(wait))
        .await
        .map_err(|e| format!("Read failed for {message}: {e}"))?;
    if payload != [message.as_bytes(), b" [ECHO]"].concat() {
        return Err(format!("Wrong response for {message}: {payload:?}"));
    }
    Ok(())
}

pub(super) async fn concurrent(
    proxy: RelayAddress,
    echo: RelayAddress,
    count: u64,
    reality: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut handles = Vec::new();
    for id in 0..count {
        handles.push(tokio::spawn(concurrent_connection(
            proxy.clone(),
            echo.clone(),
            id,
            reality,
        )));
    }

    // Wait for all connections to complete
    for (i, handle) in handles.into_iter().enumerate() {
        match handle.await {
            Ok(Ok(())) => eprintln!("[TEST] Connection {} succeeded", i),
            Ok(Err(e)) => return Err(format!("Connection {} failed: {}", i, e).into()),
            Err(e) => return Err(format!("Connection {} panicked: {:?}", i, e).into()),
        }
    }
    Ok(())
}

pub(super) async fn receive_burst(
    client: &mut Client,
    count: usize,
    every: usize,
    seconds: u64,
    prefix: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut responses = std::collections::HashSet::new();

    for i in 1..=count {
        let payload = client.recv_packet(Duration::from_secs(seconds)).await?;
        if !responses.insert(payload.clone()) {
            return Err(format!("Duplicate response: {:?}", payload).into());
        }

        if i % every == 0 {
            eprintln!("[TEST] Received {} responses...", i);
        }
    }
    let expected = (1..=count)
        .map(|i| format!("{prefix}Burst-{i} [ECHO]").into_bytes())
        .collect();
    assert_eq!(responses, expected);
    Ok(())
}

pub(super) async fn check_round(
    clients: &mut [Client],
    round: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut expected = Vec::new();
    for (index, client) in clients.iter_mut().enumerate() {
        let id = index + 1;
        let msg = format!("Round-{round} to Server-{id}");
        client.send_packet(msg.as_bytes()).await?;
        expected.push(format!("{msg} [ECHO-{id}]").into_bytes());
    }
    let mut responses = Vec::new();
    for client in clients {
        responses.push(client.recv_packet(Duration::from_secs(3)).await?);
    }
    assert_eq!(responses, expected);
    Ok(())
}

pub(super) async fn verify_payload_sizes(
    mut client: Client,
) -> Result<(), Box<dyn std::error::Error>> {
    // Test with different payload sizes: 1KB, 3KB, 6KB
    // Note: UDP typically has ~65KB theoretical limit, but practical limits are lower
    // Keeping under 8KB to avoid fragmentation issues in testing
    for size in [1024, 3 * 1024, 6 * 1024] {
        // Create payload with recognizable pattern
        let test_message: Vec<u8> = (0..size).map(|i| (i % 256) as u8).collect();

        eprintln!("[TEST] Sending {} byte payload", size);
        client.send_packet(&test_message).await?;
        let response = client
            .recv_packet(Duration::from_secs(if size > 5000 { 10 } else { 5 }))
            .await?;
        assert_eq!(response, test_message);

        sleep(Duration::from_millis(200)).await;
    }
    Ok(())
}

pub(super) async fn exchange_packets(
    mut client: Client,
    prefix: &str,
    wait: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    // Send 10 sequential packets
    for i in 1..=10 {
        let test_message = format!("{prefix}Packet {}", i);
        eprintln!("[TEST] Sending packet {}: {:?}", i, test_message);
        client.send_packet(test_message.as_bytes()).await?;
        let payload = client
            .recv_packet(Duration::from_secs(wait))
            .await
            .map_err(|e| format!("Failed to read packet {}: {}", i, e))?;
        assert_eq!(payload, [test_message.as_bytes(), b" [ECHO]"].concat());

        // Small delay between packets
        sleep(Duration::from_millis(100)).await;
    }
    Ok(())
}
