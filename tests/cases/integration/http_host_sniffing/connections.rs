use super::*;

pub(super) fn route_config(
    protocol: &str,
    port: u16,
    exit_a: &TcpListener,
    exit_b: &TcpListener,
) -> io::Result<serde_json::Value> {
    let mut rules = vec![
        json!({
            "mask": "a.invalid",
            "action": "allow",
            "override_address": format!("127.0.0.1:{}", exit_a.local_addr()?.port()),
        }),
        json!({
            "mask": "b.invalid",
            "action": "allow",
            "override_address": format!("127.0.0.1:{}", exit_b.local_addr()?.port()),
        }),
    ];
    rules.extend((0..20).map(|i| json!({"mask": format!("unused{i}.invalid"), "action": "block"})));
    let config = json!([{
        "address": format!("0.0.0.0:{port}"),
        "protocol": {"type": protocol},
        "sniff": true,
        "rules": rules,
    }]);
    Ok(config)
}

pub(super) async fn same_route(
    exit_a: &TcpListener,
    first: &[u8],
    second: &[u8],
) -> io::Result<()> {
    let (mut stream, _) = exit_a.accept().await?;
    for expected in [first, second] {
        let mut bytes = vec![0; expected.len()];
        stream.read_exact(&mut bytes).await?;
        assert_eq!(bytes, expected);
        stream.write_all(b"ok").await?;
    }
    assert_eq!(stream.read(&mut [0]).await?, 0);
    stream.shutdown().await
}

pub(super) async fn sequential_client(
    protocol: &str,
    port: u16,
    pipelined: bool,
    first: &[u8],
    second: &[u8],
) -> io::Result<()> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await?;
    let payload = if pipelined {
        [first, second].concat()
    } else {
        Vec::new()
    };
    super::super::plain_tcp_relay::request_to(
        &mut stream,
        protocol,
        "192.0.2.9:8080".parse().unwrap(),
        &payload,
    )
    .await?;
    complete_requests(stream, pipelined, first, second).await
}

async fn complete_requests(
    mut stream: tokio::net::TcpStream,
    pipelined: bool,
    first: &[u8],
    second: &[u8],
) -> io::Result<()> {
    for data in [first, second] {
        if !pipelined {
            stream.write_all(data).await?;
        }
        let mut reply = [0; 2];
        stream.read_exact(&mut reply).await?;
        assert_eq!(&reply, b"ok");
    }
    stream.shutdown().await?;
    assert_eq!(stream.read(&mut [0]).await?, 0);
    io::Result::Ok(())
}

pub(super) async fn persistent_case(
    protocol: &str,
    port: u16,
    pipelined: bool,
    exit_a: &TcpListener,
    exit_b: &TcpListener,
) -> io::Result<()> {
    let first = request("a.invalid");
    let second = request("b.invalid");
    let upstream = same_route(exit_a, &first, &second);
    let client = sequential_client(protocol, port, pipelined, &first, &second);
    tokio::try_join!(upstream, client)?;
    assert!(
        timeout(Duration::from_millis(20), exit_b.accept())
            .await
            .is_err()
    );
    Ok(())
}

pub(super) async fn new_route(exit_b: &TcpListener, bytes: &[u8]) -> io::Result<()> {
    let (mut stream, _) = exit_b.accept().await?;
    let mut received = vec![0; bytes.len()];
    stream.read_exact(&mut received).await?;
    assert_eq!(received, bytes);
    stream.write_all(b"route b").await?;
    stream.shutdown().await
}

pub(super) async fn fresh_client(protocol: &str, port: u16, bytes: &[u8]) -> io::Result<()> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await?;
    super::super::plain_tcp_relay::request_to(
        &mut stream,
        protocol,
        "192.0.2.9:8080".parse().unwrap(),
        bytes,
    )
    .await?;
    stream.shutdown().await?;
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).await?;
    assert_eq!(reply, b"route b");
    io::Result::Ok(())
}

pub(super) async fn fresh_connection(
    protocol: &str,
    port: u16,
    exit_a: &TcpListener,
    exit_b: &TcpListener,
) -> io::Result<()> {
    let bytes = request("b.invalid");
    let upstream = new_route(exit_b, &bytes);
    let client = fresh_client(protocol, port, &bytes);
    tokio::try_join!(upstream, client)?;
    assert!(
        timeout(Duration::from_millis(20), exit_a.accept())
            .await
            .is_err()
    );
    Ok(())
}
