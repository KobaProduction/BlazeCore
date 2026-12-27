use super::server::{connect_success_response, send_rejection};
use super::*;

pub(super) async fn setup_udp_associate(
    udp_bind_ip: Option<IpAddr>,
    routing: &SocksRouting,
    resolver: &Arc<dyn Resolver>,
    mut server_stream: Box<dyn AsyncStream>,
    stream_reader: &mut StreamReader,
) -> std::io::Result<TcpServerSetupResult> {
    let bind_ip = match udp_bind_ip {
        Some(ip) => ip,
        None => {
            let response = build_error_response(REPLY_COMMAND_NOT_SUPPORTED);
            write_all(&mut server_stream, &response).await?;
            server_stream.flush().await?;
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "UDP ASSOCIATE not enabled",
            ));
        }
    };
    handle_udp_associate(bind_ip, routing, resolver, server_stream, stream_reader).await
}

pub(super) async fn setup_uot(
    host: &str,
    udp_bind_ip: Option<IpAddr>,
    routing: &SocksRouting,
    mut server_stream: Box<dyn AsyncStream>,
    stream_reader: StreamReader,
) -> io::Result<TcpServerSetupResult> {
    if udp_bind_ip.is_none() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "UDP-over-TCP not enabled",
        ));
    }
    write_all(&mut server_stream, connect_success_response()).await?;
    server_stream.flush().await?;
    if host == UOT_V1_MAGIC_ADDRESS {
        return Ok(uot_multidirectional(
            server_stream,
            &stream_reader,
            &routing.targeted_udp,
        ));
    }
    setup_uot_v2(routing, server_stream, stream_reader).await
}
async fn setup_uot_v2(
    routing: &SocksRouting,
    mut server_stream: Box<dyn AsyncStream>,
    mut stream_reader: StreamReader,
) -> io::Result<TcpServerSetupResult> {
    let is_connect = stream_reader.read_u8(&mut server_stream).await?;
    log::debug!("SOCKS UoT V2: is_connect = {}", is_connect);
    let destination = read_location(&mut server_stream, &mut stream_reader).await?;
    log::debug!("SOCKS UoT V2: destination = {:?}", destination);
    if is_connect == 1 {
        return fixed_stream(routing, server_stream, stream_reader, destination);
    }
    Ok(uot_multidirectional(
        server_stream,
        &stream_reader,
        &routing.targeted_udp,
    ))
}
fn fixed_stream(
    routing: &SocksRouting,
    server_stream: Box<dyn AsyncStream>,
    stream_reader: StreamReader,
    destination: NetLocation,
) -> io::Result<TcpServerSetupResult> {
    let unparsed_data = stream_reader.unparsed_data();
    let mut stream = UotV2Stream::new(server_stream);
    if !unparsed_data.is_empty() {
        stream.feed_initial_read_data(unparsed_data)?;
    }
    Ok(TcpServerSetupResult::FixedUdp {
        remote_location: destination,
        stream: Box::new(stream),
        need_initial_flush: false,
        ingress: routing.fixed_udp.clone(),
    })
}
fn uot_multidirectional(
    server_stream: Box<dyn AsyncStream>,
    stream_reader: &StreamReader,
    ingress: &TargetedUdpIngress,
) -> TcpServerSetupResult {
    let mut stream = UotV1ServerStream::new_uot(server_stream);
    let unparsed_data = stream_reader.unparsed_data();
    if !unparsed_data.is_empty() {
        log::debug!(
            "SOCKS UoT: feeding {} bytes of initial data",
            unparsed_data.len()
        );
        stream.feed_initial_data(unparsed_data);
    }
    TcpServerSetupResult::MultiDirectionalUdp {
        stream: Box::new(stream),
        need_initial_flush: false,
        ingress: ingress.clone(),
    }
}

/// Handle SOCKS5 UDP ASSOCIATE command.
///
/// Takes ownership of `server_stream` for use in the spawned UDP relay task.
async fn handle_udp_associate(
    bind_ip: IpAddr,
    routing: &SocksRouting,
    resolver: &Arc<dyn Resolver>,
    mut server_stream: Box<dyn AsyncStream>,
    stream_reader: &mut StreamReader,
) -> std::io::Result<TcpServerSetupResult> {
    // The request can carry a wildcard or a stale NAT mapping, so learn the port
    // from the first valid datagram sent by the TCP control peer.
    let _client_hint = read_location(&mut server_stream, stream_reader).await?;
    let (bind_ip, control_peer) = associate_peer(routing, bind_ip, &mut server_stream).await?;
    let udp_socket = bind_relay(routing, bind_ip, &mut server_stream).await?;
    let bound_addr = udp_socket.local_addr()?;
    log::info!("SOCKS5 UDP ASSOCIATE: bound UDP relay at {}", bound_addr);

    let response = build_udp_associate_response(bound_addr);
    write_all(&mut server_stream, &response).await?;
    server_stream.flush().await?;

    let relay_stream = Socks5UdpRelayStream::new(udp_socket, control_peer);
    Ok(session(server_stream, relay_stream, routing, resolver))
}
async fn associate_peer(
    routing: &SocksRouting,
    bind_ip: IpAddr,
    server_stream: &mut Box<dyn AsyncStream>,
) -> io::Result<(IpAddr, SocketAddr)> {
    let Some((bind_ip, control_peer)) =
        routing.udp_associate_addresses(bind_ip, server_stream.peer_addr())
    else {
        send_rejection(server_stream, &build_error_response(REPLY_GENERAL_FAILURE)).await?;
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SOCKS5 UDP ASSOCIATE requires a concrete control peer address",
        ));
    };
    Ok((bind_ip, control_peer))
}
fn bind_address(bind_ip: IpAddr, server_stream: &dyn AsyncStream) -> SocketAddr {
    let mut udp_bind_addr = if bind_ip.is_unspecified() {
        server_stream
            .local_addr()
            .filter(|address| address.is_ipv6() == bind_ip.is_ipv6())
            .map(|mut address| {
                address.set_port(0);
                address
            })
            .unwrap_or_else(|| SocketAddr::new(bind_ip, 0))
    } else {
        SocketAddr::new(bind_ip, 0)
    };
    udp_bind_addr.set_ip(udp_bind_addr.ip().to_canonical());
    udp_bind_addr
}
async fn bind_relay(
    routing: &SocksRouting,
    bind_ip: IpAddr,
    server_stream: &mut Box<dyn AsyncStream>,
) -> io::Result<tokio::net::UdpSocket> {
    // Uses 2MB buffer to prevent packet drops during bursts.
    const UDP_BUFFER_SIZE: usize = 2 * 1024 * 1024;
    let udp_bind_addr = bind_address(bind_ip, server_stream.as_ref());
    let udp_socket: std::net::UdpSocket =
        match routing
            .egress
            .udp_listener(udp_bind_addr, false, Some(UDP_BUFFER_SIZE))
        {
            Ok(s) => s.into(),
            Err(e) => {
                log::error!("Failed to bind UDP socket: {}", e);
                let response = build_error_response(REPLY_GENERAL_FAILURE);
                write_all(server_stream, &response).await?;
                server_stream.flush().await?;
                return Err(e);
            }
        };
    tokio::net::UdpSocket::from_std(udp_socket)
}
fn session(
    server_stream: Box<dyn AsyncStream>,
    relay_stream: Socks5UdpRelayStream,
    routing: &SocksRouting,
    resolver: &Arc<dyn Resolver>,
) -> TcpServerSetupResult {
    let resources = routing.resources.clone();
    let proxy_selector = routing.udp.clone();
    let resolver = resolver.clone();

    TcpServerSetupResult::Session(Box::pin(async move {
        if let Err(e) = run_udp_associate(
            server_stream,
            relay_stream,
            proxy_selector,
            resolver,
            resources,
        )
        .await
        {
            log::debug!("SOCKS5 UDP ASSOCIATE ended: {}", e);
        }
    }))
}
/// Build a SOCKS5 UDP ASSOCIATE success response.
fn build_udp_associate_response(bound_addr: SocketAddr) -> Vec<u8> {
    let mut response = vec![VER_SOCKS5, REPLY_SUCCESS, 0x00];

    match SocketAddr::new(bound_addr.ip().to_canonical(), bound_addr.port()) {
        SocketAddr::V4(v4) => {
            response.push(ADDR_TYPE_IPV4);
            response.extend_from_slice(&v4.ip().octets());
            response.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            response.push(ADDR_TYPE_IPV6);
            response.extend_from_slice(&v6.ip().octets());
            response.extend_from_slice(&v6.port().to_be_bytes());
        }
    }

    response
}

/// Run the UDP ASSOCIATE relay.
///
/// This function:
/// 1. Uses per-destination routing for UDP packets
/// 2. Monitors the TCP connection for termination
///
/// When the TCP connection closes, the UDP relay is terminated.
async fn run_udp_associate(
    mut tcp_stream: Box<dyn AsyncStream>,
    relay_stream: Socks5UdpRelayStream,
    proxy_selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    resources: Arc<crate::resources::ResourceScope>,
) -> std::io::Result<()> {
    let server_stream: Box<dyn crate::async_stream::AsyncTargetedMessageStream> =
        Box::new(relay_stream);

    // Runs per-destination routing in parallel with TCP monitoring.
    tokio::select! {
        _result = run_udp_routing(ServerStream::Targeted(server_stream), proxy_selector, resolver, false, &resources) => {
            _result
        }
        _ = monitor_tcp_close(&mut tcp_stream) => {
            log::debug!("SOCKS5 UDP ASSOCIATE: TCP connection closed, terminating relay");
            Ok(())
        }
    }
}

/// Monitor the TCP connection for closure.
///
/// Per RFC 1928, the UDP association terminates when the TCP connection closes.
/// We read and discard any data until EOF or error.
async fn monitor_tcp_close(stream: &mut Box<dyn AsyncStream>) -> std::io::Result<()> {
    let mut buf = [0u8; 1024];
    loop {
        match stream.read(&mut buf).await {
            Ok(0) => return Ok(()),  // EOF
            Ok(_) => continue,       // Discard data
            Err(_) => return Ok(()), // Error = close
        }
    }
}
