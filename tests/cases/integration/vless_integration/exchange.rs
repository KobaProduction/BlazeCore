use super::*;

pub(super) async fn exchange_replies(proxy_port: u16, peer_port: u16) -> std::io::Result<()> {
    use common::vless::{VlessDestination, VlessUdpClient, parse_uuid};
    use std::time::Duration;
    use tokio::net::TcpStream;
    let stream = TcpStream::connect(("127.0.0.1", proxy_port)).await?;
    let mut client = VlessUdpClient::connect(
        stream,
        parse_uuid(TEST_UUID)?,
        VlessDestination::Ip(([127, 0, 0, 1], peer_port).into()),
    )
    .await?;
    client.send_packet(b"empty reply").await?;
    assert!(client.recv_packet(Duration::from_secs(2)).await?.is_empty());
    client.send_packet(b"next reply").await?;
    assert_eq!(
        client.recv_packet(Duration::from_secs(2)).await?,
        b"next reply"
    );
    std::io::Result::Ok(())
}

pub(super) async fn start_response_peer() -> std::io::Result<common::test_servers::TestServer> {
    use common::test_servers::start_udp_response_server;
    let peer = start_udp_response_server("0.0.0.0", 0, |payload, _| {
        if payload == b"empty reply" {
            vec![]
        } else {
            payload.to_vec()
        }
    })
    .await?;
    Ok(peer)
}

pub(super) fn udp_config(proxy_port: u16) -> String {
    format!(
        include_str!("fixed_target_udp_preserves_empty_reply_and_keeps_connection_open.json.in"),
        proxy_port = proxy_port,
        TEST_UUID = TEST_UUID
    )
}

pub(super) fn assert_curl_success(output: &std::process::Output) {
    assert!(
        output.status.success(),
        "curl failed with exit code: {:?}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
}

pub(super) fn check_upload_echo(output: std::process::Output, upload_data: Vec<u8>) {
    assert_curl_success(&output);

    // Verify echo response matches uploaded data
    assert_eq!(output.stdout.len(), 1024, "Expected 1024 bytes echoed back");
    assert_eq!(
        output.stdout, upload_data,
        "Echoed data doesn't match uploaded data"
    );
}

pub(super) fn check_validation(output: std::process::Output) {
    assert_curl_success(&output);

    // Parse JSON response
    let response = String::from_utf8_lossy(&output.stdout);
    eprintln!("[TEST] Server response: {}", response);

    assert!(
        response.contains(r#""received": 200000"#),
        "Expected 200000 bytes received"
    );
    assert!(
        response.contains(r#""valid": true"#),
        "Expected validation to pass"
    );
}

pub(super) async fn chain_body_size(
    (http_proxy_ip, http_proxy_port): RelayAddress,
    (local_https_ip, local_https_port): RelayAddress,
) -> std::io::Result<usize> {
    let url = format!("https://{}:{}/bytes/1000", local_https_ip, local_https_port);
    let output = common::curl::run_curl(
        &url,
        common::curl::CurlOptions::new()
            .proxy(format!("http://{}:{}", http_proxy_ip, http_proxy_port))
            .insecure(true)
            .timeout(30),
    )
    .await?;
    assert_curl_success(&output);
    Ok(output.stdout.len())
}

pub(super) async fn post_http(
    (ip, port): RelayAddress,
    (host, dest): RelayAddress,
    path: &str,
    data: Vec<u8>,
) -> std::io::Result<std::process::Output> {
    let url = format!("http://{host}:{dest}/{path}");
    common::curl::curl_post_via_proxy(&format!("http://{ip}:{port}"), &url, data).await
}

pub(super) async fn post_https(
    (ip, port): RelayAddress,
    (host, dest): RelayAddress,
    path: &str,
    data: Vec<u8>,
) -> std::io::Result<std::process::Output> {
    let url = format!("https://{host}:{dest}/{path}");
    common::curl::curl_post_https_via_proxy(&format!("http://{ip}:{port}"), &url, data).await
}
