use super::*;
pub(super) async fn run_naive_tunnel<S: AsyncStream + 'static>(
    stream: S,
    target: TunnelTarget,
    route: NaiveFlowRoute,
    username: &str,
    padding: PaddingType,
) -> io::Result<()> {
    let TunnelTarget {
        destination,
        prepared,
    } = target;
    if padding == PaddingType::None {
        handle_naive_stream(stream, destination, prepared, route, username).await
    } else {
        let stream = NaivePaddingStream::new(stream, PaddingDirection::Server, padding);
        handle_naive_stream(stream, destination, prepared, route, username).await
    }
}

pub(super) async fn handle_naive_stream<S: AsyncStream + 'static>(
    stream: S,
    remote_location: NetLocation,
    prepared: Option<crate::tcp::ingress::PreparedTcp>,
    route: NaiveFlowRoute,
    user_name: &str,
) -> io::Result<()> {
    // Keep both transport futures out of the H2 reset and permit wrappers.
    if let Address::Hostname(host) = remote_location.address()
        && matches!(host.as_str(), UOT_V1_MAGIC_ADDRESS | UOT_V2_MAGIC_ADDRESS)
    {
        let version_two = host.as_str() == UOT_V2_MAGIC_ADDRESS;
        return Box::pin(handle_naive_uot(stream, version_two, route, user_name)).await;
    }
    Box::pin(forward_naive_tcp(
        stream,
        remote_location,
        prepared,
        route,
        user_name,
    ))
    .await
}

async fn forward_naive_tcp<S: AsyncStream + 'static>(
    mut stream: S,
    remote_location: NetLocation,
    prepared: Option<crate::tcp::ingress::PreparedTcp>,
    route: NaiveFlowRoute,
    user_name: &str,
) -> io::Result<()> {
    debug!(
        "NaiveProxy stream (user: {}): TCP -> {}",
        user_name, remote_location
    );

    let prepared = prepared.expect("TCP destination must be prepared before upgrade");
    let service = IngressCapability::from(route.proxy_selector).bind(route.resolver);
    let connected = implicit::setup(&mut stream, service, |_| Ok(prepared), |_| {}).await?;
    let Some(routed) = connected else {
        debug!("NaiveProxy: connection blocked by rules");
        return Ok(());
    };
    let result = copy_tcp(stream, routed).await;
    record_result(user_name, result)
}
fn record_result(user_name: &str, result: io::Result<()>) -> io::Result<()> {
    match result {
        Ok(()) => {
            debug!("NaiveProxy stream (user: {}): done", user_name);
            Ok(())
        }
        Err(e) => {
            debug!("NaiveProxy stream (user: {}): error: {}", user_name, e);
            Err(e)
        }
    }
}
async fn copy_tcp<S: AsyncStream + 'static>(
    mut stream: S,
    routed: crate::tcp::ingress::RoutedTcp,
) -> io::Result<()> {
    let mut client_stream = routed
        .setup
        .expect("acquired routes have a stream")
        .client_stream;
    // Use larger buffers for better throughput (default 8KB is too small)
    const COPY_BUF_SIZE: usize = 32 * 1024;
    let result = copy_bidirectional_with_sizes(
        &mut stream,
        &mut client_stream,
        false,
        false,
        COPY_BUF_SIZE,
        COPY_BUF_SIZE,
    )
    .await;

    crate::util::shutdown_stream_pair(&mut stream, &mut client_stream).await;
    result
}
async fn handle_naive_uot<S: AsyncStream + 'static>(
    stream: S,
    version_two: bool,
    route: NaiveFlowRoute,
    user_name: &str,
) -> io::Result<()> {
    if !route.udp_enabled {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "UDP-over-TCP not enabled",
        ));
    }
    if version_two {
        return handle_naive_uot_v2(stream, route, user_name).await;
    }
    debug!("NaiveProxy stream (user: {}): UoT V1 mode", user_name);
    route_naive_datagrams(stream, route).await
}

async fn route_naive_datagrams<S: AsyncStream + 'static>(
    stream: S,
    route: NaiveFlowRoute,
) -> io::Result<()> {
    run_udp_routing(
        ServerStream::Targeted(Box::new(UotV1ServerStream::new_uot(stream))),
        route.proxy_selector,
        route.resolver,
        false,
        &route.resources,
    )
    .await
}

async fn handle_naive_uot_v2<S: AsyncStream + 'static>(
    mut stream: S,
    route: NaiveFlowRoute,
    user_name: &str,
) -> io::Result<()> {
    let (is_connect, destination) = crate::util::timeout_stream_setup(async {
        let is_connect = stream.read_u8().await?;
        let destination = read_location_direct(&mut stream).await?;
        Ok((is_connect, destination))
    })
    .await?;
    debug!(
        "NaiveProxy stream (user: {}): UoT V2 connect={} -> {}",
        user_name, is_connect, destination
    );
    if is_connect != 1 {
        return route_naive_datagrams(stream, route).await;
    }
    fixed_datagrams(stream, route, destination).await
}
async fn fixed_datagrams<S: AsyncStream + 'static>(
    stream: S,
    route: NaiveFlowRoute,
    destination: NetLocation,
) -> io::Result<()> {
    use crate::routing::ingress::fixed::{SetupTimeout, setup_fixed};
    let peer = stream.peer_addr();
    let mut stream = crate::routing::ingress::PeekMessageStream::new(UotV2Stream::new(stream));
    let request = fixed_request(destination, peer);
    let setup = setup_fixed(
        &mut stream,
        &route.proxy_selector,
        &route.resolver,
        SetupTimeout::STANDARD,
        request,
    )
    .await
    .map_err(setup_error)?;
    run_udp_copy(stream, setup.outbound.stream, false).await
}
fn fixed_request(
    destination: NetLocation,
    peer: Option<std::net::SocketAddr>,
) -> crate::routing::ingress::fixed::FixedRequest {
    use crate::routing::ingress::fixed::{DeadlineProfile, EarlyAction, FixedRequest};
    FixedRequest {
        destination,
        source: peer,
        early_action: EarlyAction::None,
        deadlines: DeadlineProfile::RouteAndAcquire,
    }
}
fn setup_error(failure: crate::routing::ingress::fixed::FixedError) -> io::Error {
    use crate::routing::ingress::fixed::{into_io_error, route_permission_denial};
    if route_permission_denial(&failure) {
        io::Error::new(io::ErrorKind::ConnectionRefused, "UDP blocked by rules")
    } else {
        into_io_error(failure)
    }
}
