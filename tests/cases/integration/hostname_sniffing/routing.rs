use super::*;

pub(super) async fn listener_cases(protocol: &str, kind: &str, bytes: &[u8]) {
    for (sniff, pipelined) in [
        (None, false),
        (Some(false), false),
        (Some(true), false),
        (Some(true), true),
    ] {
        let case = format!("{protocol}/{kind}/sniff={sniff:?}/pipelined={pipelined}");
        eprintln!("running {case}");
        timeout(
            Duration::from_secs(10),
            listener_config_case(protocol, bytes, sniff, pipelined),
        )
        .await
        .unwrap_or_else(|_| panic!("{case}: timed out"))
        .unwrap_or_else(|error| panic!("{case}: {error}"));
    }
}

pub(super) async fn listener_config_case(
    protocol: &str,
    bytes: &[u8],
    sniff: Option<bool>,
    pipelined: bool,
) -> io::Result<()> {
    let target = TcpListener::bind("0.0.0.0:0").await?;
    let target_port = target.local_addr()?.port();
    let mut ports = PortHelper::new();
    let (_, port) = ports.get_localhost_listener_port();
    let config = listener_settings(protocol, port, sniff);
    let (_process, _config) = start_blazecore_server(&config.to_string())?;
    ports.wait_for_all_ports().await?;
    test_listener(
        protocol,
        bytes,
        sniff,
        pipelined,
        (port, target_port, target),
    )
    .await
}

pub(super) async fn test_listener(
    protocol: &str,
    bytes: &[u8],
    sniff: Option<bool>,
    pipelined: bool,
    (port, target_port, target): (u16, u16, TcpListener),
) -> io::Result<()> {
    let mut client = TcpStream::connect(("127.0.0.1", port)).await?;
    let result = super::super::plain_tcp_relay::request(
        &mut client,
        protocol,
        target_port,
        if pipelined { bytes } else { &[] },
    )
    .await;
    if sniff != Some(true) {
        let error = result.expect_err("disabled sniff unexpectedly matched a hostname rule");
        return expect_disabled(error, protocol, target).await;
    }
    result?;
    assert_sniffed_tcp_relay(&mut client, &target, bytes, pipelined).await
}

pub(super) fn listener_settings(
    protocol: &str,
    port: u16,
    sniff: Option<bool>,
) -> serde_json::Value {
    let mut listener = serde_json::json!({
        "listen":format!("0.0.0.0:{port}"), "protocol":{"type":protocol}, "routing":"main"
    });
    if let Some(value) = sniff {
        listener["sniff"] = value.into();
    }
    serde_json::json!({
        "version":1,
        "inbounds":{"listener":listener},
        "routing":{"main":{
            "rules":[{"match":"sniff.invalid", "action":{"type":"route","target":"direct"}}],
            "default":{"type":"reject"}
        }}
    })
}

pub(super) async fn assert_sniffed_tcp_relay(
    client: &mut TcpStream,
    target: &TcpListener,
    bytes: &[u8],
    pipelined: bool,
) -> io::Result<()> {
    if !pipelined {
        client.write_all(bytes).await?;
    }
    client.write_all(b"tail").await?;
    client.shutdown().await?;
    let (mut upstream, _) = target.accept().await?;
    let mut received = Vec::new();
    upstream.read_to_end(&mut received).await?;
    let mut expected = bytes.to_vec();
    expected.extend_from_slice(b"tail");
    assert_eq!(received, expected);
    upstream.write_all(b"after half-close").await?;
    upstream.shutdown().await?;
    let mut response = Vec::new();
    client.read_to_end(&mut response).await?;
    assert_eq!(response, b"after half-close");
    Ok(())
}

pub(super) async fn expect_disabled(
    error: io::Error,
    protocol: &str,
    target: TcpListener,
) -> io::Result<()> {
    if protocol == "socks" {
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }
    assert!(
        timeout(Duration::from_millis(20), target.accept())
            .await
            .is_err()
    );
    Ok(())
}

pub(super) fn sniff_rules(sniff: bool, kind: &str) -> serde_json::Value {
    let route = serde_json::json!({"type":"route","target":"exit"});
    let reject = serde_json::json!({"type":"reject"});
    let (restored_action, sniff_action) = if sniff && matches!(kind, "tls" | "http") {
        (&reject, &route)
    } else {
        (&route, &reject)
    };
    serde_json::json!({
        "main":{
            "rules":[
                {"match":"0.0.0.0/0:53","action":reject},
                // DNS may synthesize a shared IP for HTTP. Only the rules below can admit port 443.
                {"match":"restored.invalid:80","action":route},
                {"match":"restored.invalid","action":restored_action},
                {"match":"sniff.invalid","action":sniff_action}
            ],
            "default":reject
        }
    })
}

pub(super) fn sniff_config(
    protocol: &str,
    sniff: bool,
    kind: &str,
    (port, dns_port, exit_port): (u16, u16, u16),
) -> serde_json::Value {
    serde_json::json!({
        "version":1,
        "inbounds":{
            "listener":{
                "listen":format!("0.0.0.0:{port}"), "protocol":{"type":protocol}, "sniff":sniff,
                "dns":{
                    "fake_ip":{"ipv4_range":"198.18.0.0/24","max_entries":64},
                    "servers":format!("udp://127.0.0.1:{dns_port}")
                },
                "routing":"main"
            }
        },
        "outbounds":{"exit":{"server":format!("127.0.0.1:{exit_port}"),"protocol":{"type":"socks"}}},
        "routing":sniff_rules(sniff,kind)
    })
}
