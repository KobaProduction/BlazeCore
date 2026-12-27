use super::*;

pub(super) async fn shutdown(options: ReloadOptions) -> io::Result<()> {
    let ReloadOptions { ipv6, offload } = options;
    let listener = TcpListener::bind(if ipv6 { "[::1]:0" } else { "127.0.0.1:0" }).await?;
    let tun = KernelTun::start_reloadable(ReloadOptions { ipv6, offload }).await?;
    let mut client = tun.connect_tcp(listener.local_addr()?.port()).await?;
    client.write_all(b"active").await?;
    let (mut upstream, _) = listener.accept().await?;
    let mut data = [0; 6];
    upstream.read_exact(&mut data).await?;
    assert_eq!(&data, b"active");
    upstream.write_all(b"reply").await?;
    client.read_exact(&mut data[..5]).await?;
    assert_eq!(&data[..5], b"reply");
    let address = replace_with_socks(&tun).await?;
    assert_upstream_closed(&mut upstream, "shutdown").await;
    test_replacement(address).await
}

pub(super) async fn replace_device(options: ReloadOptions) -> io::Result<()> {
    let ReloadOptions { ipv6, offload } = options;
    let listener = TcpListener::bind(if ipv6 { "[::]:0" } else { "0.0.0.0:0" }).await?;
    let tun = KernelTun::start_reloadable(ReloadOptions { ipv6, offload }).await?;
    let mut client = tun.connect_tcp(listener.local_addr()?.port()).await?;
    client.write_all(b"before").await?;
    let (mut upstream, _) = listener.accept().await?;
    let mut data = [0; 6];
    upstream.read_exact(&mut data).await?;
    assert_eq!(&data, b"before");
    replace_mtu(&tun).await?;
    assert_upstream_closed(&mut upstream, "TUN replacement").await;
    drop(client);
    restore_routes(&tun, ipv6, "add")?;
    check_replacement_traffic(&tun, ipv6).await
}
async fn check_replacement_traffic(tun: &KernelTun, ipv6: bool) -> io::Result<()> {
    let echo = start_tcp_stream_echo_server(if ipv6 { "::" } else { "0.0.0.0" }, 0).await?;
    bulk_echo(tun.connect_tcp(echo.local_addr().port()).await?, 65537, 9).await?;
    check_udp(tun, ipv6, b"after reload").await
}

async fn assert_upstream_closed(upstream: &mut TcpStream, reason: &str) {
    match upstream.read(&mut [0; 6]).await {
        Ok(0) => {}
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
        result => panic!("upstream not closed on {reason}: {result:?}"),
    }
}

async fn replace_with_socks(tun: &KernelTun) -> io::Result<SocketAddr> {
    let interface = std::path::Path::new("/sys/class/net").join(&tun.name);
    assert!(interface.try_exists()?);
    let reservation = std::net::TcpListener::bind("127.0.0.1:0")?;
    let address = reservation.local_addr()?;
    let replacement = format!(
        r#"{{"version":1,"inbounds":{{"entry":{{"listen":"{address}","protocol":{{"type":"socks"}},"routing":"main"}}}},"routing":{{"main":{{"default":{{"type":"route","target":"direct"}}}}}}}}"#
    );
    drop(reservation);
    std::fs::write(tun._config.path(), replacement)?;
    timeout(Duration::from_secs(10), async {
        while interface.try_exists()? {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        io::Result::Ok(())
    })
    .await??;
    Ok(address)
}

async fn test_replacement(address: SocketAddr) -> io::Result<()> {
    let mut replacement = timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(stream) = TcpStream::connect(address).await {
                return io::Result::Ok(stream);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await??;
    replacement.write_all(&[5, 1, 0]).await?;
    let mut greeting = [0; 2];
    replacement.read_exact(&mut greeting).await?;
    assert_eq!(greeting, [5, 0]);
    Ok(())
}

async fn replace_mtu(tun: &KernelTun) -> io::Result<()> {
    let before: serde_json::Value =
        serde_json::from_str(&run_ip(&["-j", "link", "show", "dev", &tun.name])?)?;
    let mut config: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(tun._config.path())?)
            .map_err(io::Error::other)?;
    config["inbounds"]["inbound-0000"]["tun"]["mtu"] = 1280.into();
    std::fs::write(
        tun._config.path(),
        serde_json::to_string(&config).map_err(io::Error::other)?,
    )?;

    timeout(Duration::from_secs(10), wait_replaced(tun, &before)).await??;
    Ok(())
}

async fn wait_replaced(tun: &KernelTun, before: &serde_json::Value) -> io::Result<()> {
    loop {
        if let Ok(addresses) = run_ip(&["-j", "-4", "address", "show", "dev", &tun.name]) {
            let devices: serde_json::Value = serde_json::from_str(&addresses)?;
            if is_replaced(&devices[0], before) {
                return io::Result::Ok(());
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn is_replaced(device: &serde_json::Value, before: &serde_json::Value) -> bool {
    device["ifindex"] != before[0]["ifindex"]
        && device["mtu"] == 1280
        && device["flags"]
            .as_array()
            .is_some_and(|flags| flags.iter().any(|flag| flag == "UP"))
        && device["addr_info"]
            .as_array()
            .is_some_and(|addresses| !addresses.is_empty())
}

fn restore_routes(tun: &KernelTun, ipv6: bool, operation: &str) -> io::Result<()> {
    // Both device replacement and link-down clear the test route and IPv6 address.
    if ipv6 {
        run_ip(&[
            "-6",
            "address",
            operation,
            &format!("{}/128", tun.source),
            "dev",
            &tun.name,
            "nodad",
        ])?;
    }
    run_ip(&[
        if ipv6 { "-6" } else { "-4" },
        "route",
        operation,
        &format!("{}/{}", tun.target, if ipv6 { 128 } else { 32 }),
        "dev",
        &tun.name,
    ])?;
    Ok(())
}

pub(super) async fn recover_link(options: ReloadOptions) -> io::Result<()> {
    let ReloadOptions { ipv6, offload } = options;
    let listener = TcpListener::bind(if ipv6 { "[::1]:0" } else { "127.0.0.1:0" }).await?;
    let tun = KernelTun::start_options(ipv6, Some(offload), 1500, 4096).await?;
    let mut client = tun.connect_tcp(listener.local_addr()?.port()).await?;
    let (mut upstream, _) = listener.accept().await?;
    upstream.write_all(b"before").await?;
    let mut data = [0; 6];
    client.read_exact(&mut data).await?;
    assert_eq!(&data, b"before");
    interrupt(&tun, &mut upstream).await?;
    restore_routes(&tun, ipv6, "replace")?;
    client.read_exact(&mut data).await?;
    assert_eq!(&data, b"during");
    client.write_all(b"after").await?;
    upstream.read_exact(&mut data[..5]).await?;
    assert_eq!(&data[..5], b"after");
    Ok(())
}

async fn interrupt(tun: &KernelTun, upstream: &mut TcpStream) -> io::Result<()> {
    let dropped_path = std::path::Path::new("/sys/class/net")
        .join(&tun.name)
        .join("statistics/rx_dropped");
    let dropped = || -> io::Result<u64> {
        std::fs::read_to_string(&dropped_path)?
            .trim()
            .parse()
            .map_err(io::Error::other)
    };
    let before = dropped()?;
    run_ip(&["link", "set", &tun.name, "down"])?;
    upstream.write_all(b"during").await?;
    // The kernel increments rx_dropped before returning EIO for a down TUN.
    timeout(Duration::from_secs(5), wait_dropped(dropped, before)).await??;
    run_ip(&["link", "set", &tun.name, "up"])?;
    Ok(())
}

async fn wait_dropped(dropped: impl Fn() -> io::Result<u64>, before: u64) -> io::Result<()> {
    while dropped()? == before {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    io::Result::Ok(())
}
