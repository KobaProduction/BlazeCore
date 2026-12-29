use super::*;

#[tokio::test]
async fn reassigned_tunnels_never_forward_delayed_udp_to_the_next_peer() -> io::Result<()> {
    let directory = tempfile::tempdir()?;
    let path = control_path(directory.path());
    let sockets: [_; 2] = std::array::from_fn(|_| UdpSocket::bind("127.0.0.1:0").unwrap());
    let ports = sockets.each_ref().map(|s| s.local_addr().unwrap().port());
    let config = json!([{"clash_api_path":path,"secret":SECRET,"management_api":true},
        server(ports[0],false),server(ports[1],true)]);
    drop(sockets);
    let _server = support::start(&config)?;
    let listing = timeout(Duration::from_secs(10), discover(&path)).await?;
    let servers = listing["servers"].as_array().unwrap();
    assert_eq!(servers.len(), 2);
    for server in servers {
        let awg = server["protocol"] == "amneziawg";
        let test = reassign(&path, server, ports[usize::from(awg)], awg);
        timeout(Duration::from_secs(30), test).await??;
    }
    Ok(())
}

async fn reassign(path: &Path, server: &Value, port: u16, awg: bool) -> io::Result<()> {
    let uri = format!("{ROOT}/{}", server["server_id"].as_str().unwrap());
    let original = get(path, &uri).await;
    let add = json!([labeled(42, 2, "phone", "old")]);
    let state = post(path, &uri, change(&original, add, json!([])), 200).await;
    let mut logs = diagnostics::subscribe(path, server, "old", "info").await;
    let mut old = Flow::start(port, awg, 42, 2).await?;
    let origin = request_origin(&old, 1).await?;
    let add = json!([labeled(44, 2, "tablet", "new")]);
    let batch = change(&state, add, json!([config::public(42)]));
    post(path, &uri, batch, 200).await;
    old.assert_server_closed().await?;
    verify_closed(&mut logs).await;
    let new = Flow::start(port, awg, 44, 2).await?;
    late_reply(old, new, origin).await
}

async fn verify_closed(logs: &mut diagnostics::Stream) {
    let mut traces = std::collections::HashSet::new();
    for _ in 0..2 {
        let route = logs.read().await;
        assert_eq!(route["identity"]["peer_id"], "old");
        assert_eq!(route["data"]["event"], "route_selected");
        assert!(traces.insert(route["trace_id"].as_str().unwrap().to_owned()));
    }
    for _ in 0..2 {
        let closed = logs.read().await;
        assert_eq!(closed["data"]["event"], "flow_closed");
        assert_eq!(closed["data"]["cancelled"], true);
        assert_eq!(closed["data"]["close_reason"], "peer_retired");
        assert!(traces.remove(closed["trace_id"].as_str().unwrap()));
    }
}

async fn request_origin(flow: &Flow, n: u8) -> io::Result<std::net::SocketAddr> {
    flow.send_datagram(n).await?;
    let mut bytes = [0; 8];
    loop {
        match flow.sink.recv_from(&mut bytes).await {
            // Windows can surface ICMP from the preceding late send on this socket.
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => continue,
            Err(error) => return Err(error),
            Ok((size, origin)) => {
                assert_eq!(&bytes[..size], &[n]);
                return Ok(origin);
            }
        }
    }
}

async fn late_reply(mut old: Flow, mut new: Flow, origin: std::net::SocketAddr) -> io::Result<()> {
    // The new tunnel is live but has not opened the old UDP tuple yet.
    old.sink.send_to(b"late", origin).await?;
    std::mem::swap(&mut old.sink, &mut new.sink);
    let next = request_origin(&new, 2).await?;
    // If the OS reused the port, a fresh reply now belongs to the new socket.
    if origin != next {
        new.sink.send_to(b"late", origin).await?;
    }
    let mut buf = [0; 64];
    let socket = new.udp.socket();
    let result = timeout(Duration::from_millis(300), socket.recv_from(&mut buf)).await;
    assert!(result.is_err(), "late UDP reply reached the new peer");
    new.sink.send_to(b"current", next).await?;
    let (size, _) = socket.recv_from(&mut buf).await?;
    assert!(buf[..size].ends_with(b"current"));
    old.denied().await
}
