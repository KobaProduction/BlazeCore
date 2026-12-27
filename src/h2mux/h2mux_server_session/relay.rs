use super::*;
/// Handle a single h2mux stream
pub(super) async fn handle_h2mux_stream(
    inbound: InboundStream,
    udp_enabled: bool,
    routes: H2MuxRoutes,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
) -> io::Result<()> {
    let InboundStream {
        _permit,
        _local_permit,
        stream,
        request,
    } = inbound;
    log_request(&request);
    if !request.is_udp() {
        return handle_h2mux_tcp(stream, request.destination, routes.selector, resolver).await;
    }
    if !udp_enabled {
        return reject_udp(stream).await;
    }
    if request.packet_addr {
        handle_h2mux_udp_packet_addr(stream, routes.targeted_udp, resolver, resources).await
    } else {
        handle_h2mux_udp(stream, request.destination, routes.fixed_udp, resolver).await
    }
}
fn log_request(request: &StreamRequest) {
    let is_udp = request.is_udp();
    let packet_addr = request.packet_addr;
    let destination = &request.destination;

    info!(
        "H2MUX stream: {} -> {} (udp={}, packet_addr={})",
        if is_udp { "UDP" } else { "TCP" },
        destination,
        is_udp,
        packet_addr
    );
}
async fn reject_udp(mut stream: H2MuxServerStream) -> io::Result<()> {
    reject_h2mux_stream(&mut stream, "UDP not enabled").await;
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "UDP not enabled",
    ))
}
async fn reject_h2mux_stream(stream: &mut H2MuxServerStream, message: &str) {
    let _ = timeout(SHUTDOWN_TIMEOUT, stream.write_error_response(message)).await;
    shutdown_stream(stream).await;
}

/// Handle TCP stream from h2mux
pub(super) async fn handle_h2mux_tcp(
    mut stream: H2MuxServerStream,
    destination: crate::address::NetLocation,
    proxy_selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
) -> io::Result<()> {
    let service = IngressCapability::from(proxy_selector).bind(resolver);
    let peer = stream.peer;
    let connected = implicit::setup(
        &mut stream,
        service,
        |service| {
            service
                .prepare(destination.clone(), Vec::new())
                .map(|route| route.with_source(peer))
        },
        |target| debug!("H2MUX TCP: connected to {} via chain", target),
    )
    .await?;

    let Some(routed) = connected else {
        return reject_tcp(&mut stream, &destination).await;
    };
    relay(stream, routed).await
}
async fn reject_tcp(
    stream: &mut H2MuxServerStream,
    destination: &crate::address::NetLocation,
) -> io::Result<()> {
    debug!("H2MUX TCP: blocked by rules: {}", destination);
    reject_h2mux_stream(stream, "Connection blocked by rules").await;
    Err(io::Error::new(
        io::ErrorKind::ConnectionRefused,
        format!("Connection to {} blocked", destination),
    ))
}
async fn relay(
    mut stream: H2MuxServerStream,
    routed: crate::tcp::ingress::RoutedTcp,
) -> io::Result<()> {
    let mut client_stream = routed
        .setup
        .expect("acquired routes have a stream")
        .client_stream;
    let result = copy_bidirectional(&mut stream, &mut *client_stream, false, false).await;
    crate::util::shutdown_stream_pair(&mut stream, &mut client_stream).await;
    result
}

/// Handle UDP stream with fixed destination
async fn handle_h2mux_udp(
    mut stream: H2MuxServerStream,
    destination: crate::address::NetLocation,
    ingress: FixedUdpIngress,
    resolver: Arc<dyn Resolver>,
) -> io::Result<()> {
    debug!("H2MUX UDP fixed: {}", destination);

    let request = udp_request(destination, stream.peer);
    let mut inbound =
        crate::routing::ingress::fixed::DeferredVless::new(&mut stream, H2DatagramAck);
    let setup = match ingress.setup(&mut inbound, &resolver, request).await {
        Ok(setup) => setup,
        Err(failure) => {
            drop(inbound);
            return Err(h2_udp_setup_error(&mut stream, failure).await);
        }
    };
    run_udp_copy(inbound.into_framed(), setup.outbound.stream, false).await
}
fn udp_request(
    destination: crate::address::NetLocation,
    peer: Option<std::net::SocketAddr>,
) -> crate::routing::ingress::fixed::FixedRequest {
    use crate::routing::ingress::fixed::{DeadlineProfile, EarlyAction, FixedRequest};
    FixedRequest {
        destination,
        source: peer,
        early_action: EarlyAction::Acknowledge,
        deadlines: DeadlineProfile::RouteAndAcquire,
    }
}
struct H2DatagramAck;

impl crate::routing::ingress::fixed::Acknowledge<&mut H2MuxServerStream> for H2DatagramAck {
    async fn acknowledge(&mut self, stream: &mut &mut H2MuxServerStream) -> io::Result<()> {
        timeout_stream_setup(async {
            // An empty write emits status; write_all(&[]) would skip poll_write.
            let _written = stream.write(&[]).await?;
            stream.flush().await
        })
        .await
    }
}

async fn h2_udp_setup_error(
    stream: &mut H2MuxServerStream,
    failure: crate::routing::ingress::fixed::FixedError,
) -> io::Error {
    use crate::routing::ingress::fixed::{into_io_error, route_permission_denial};
    if !route_permission_denial(&failure) {
        return into_io_error(failure);
    }
    if failure.reply.may_fail() {
        reject_h2mux_stream(stream, "Connection blocked by rules").await;
    } else {
        shutdown_stream(stream).await;
    }
    io::Error::new(
        io::ErrorKind::ConnectionRefused,
        "UDP connection blocked by rules",
    )
}

/// Handle UDP stream with per-packet addressing (packet_addr mode)
async fn handle_h2mux_udp_packet_addr(
    stream: H2MuxServerStream,
    ingress: TargetedUdpIngress,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
) -> io::Result<()> {
    debug!("H2MUX UDP packet_addr mode - entering");

    // Uses the sing-mux SOCKS packet serializer for h2mux `packet_addr`.
    let packet_stream = SocksPacketAddrStream::new_socks(Box::new(stream));

    debug!("H2MUX UDP packet_addr mode - starting routing");
    let result = ingress
        .run(Box::new(packet_stream), resolver, false, resources)
        .await;

    debug!("H2MUX UDP packet_addr mode - routing ended: {:?}", result);
    result
}
