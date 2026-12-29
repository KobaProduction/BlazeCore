use super::*;
use crate::address::ResolvedLocation;
use datagram_setup::Routed;
pub(crate) enum UdpRoute<'a> {
    Local(UdpSetup),
    Forward {
        chain: &'a ClientChainGroup,
        target: ResolvedLocation,
        reply_identity: NetLocation,
        info: Box<crate::control::flows::FlowInfo>,
    },
}

impl UdpRoute<'_> {
    pub(crate) async fn connect(self, resolver: &Arc<dyn Resolver>) -> io::Result<UdpSetup> {
        match self {
            Self::Local(setup) => Ok(setup),
            Self::Forward {
                chain,
                target,
                reply_identity,
                info,
            } => Ok(UdpSetup {
                stream: chain.connect_udp_with_info(resolver, target, *info).await?,
                reply_identity,
                disposition: Disposition::Forwarding,
            }),
        }
    }
}

pub(crate) async fn route_udp<'a>(
    selector: &'a ClientProxySelector,
    destination: NetLocation,
    resolver: &'a Arc<dyn Resolver>,
) -> io::Result<UdpRoute<'a>> {
    route_prepared_udp(
        selector,
        selector.prepare(destination.into())?,
        resolver,
        false,
    )
    .await
}

pub(crate) async fn connect_udp(
    selector: &ClientProxySelector,
    destination: NetLocation,
    resolver: &Arc<dyn Resolver>,
    source: Option<SocketAddr>,
) -> io::Result<Box<dyn AsyncMessageStream>> {
    connect_udp_packet(selector, destination, resolver, source, &[]).await
}

pub(super) async fn connect_udp_packet(
    selector: &ClientProxySelector,
    destination: NetLocation,
    resolver: &Arc<dyn Resolver>,
    source: Option<SocketAddr>,
    packet: &[u8],
) -> io::Result<Box<dyn AsyncMessageStream>> {
    DatagramCapability::new(selector, resolver)
        .connect_packet(destination, source, packet)
        .await
}

fn existing_target(target: IngressTarget) -> DatagramTarget {
    let hint = match &target {
        IngressTarget::Forward(target) => target.traffic.protocol,
        IngressTarget::LocalDns { .. } => None,
    };
    let hint = hint.map(|protocol| DatagramHint {
        protocol,
        hostname: None,
        pending_initial: None,
        auto_initial: None,
    });
    DatagramTarget {
        buffered: BufferedTarget::new(split_target(target), hint),
        first: None,
        attempt: Attempt::default(),
    }
}

pub(crate) async fn connect_prepared_udp(
    selector: &ClientProxySelector,
    target: IngressTarget,
    resolver: &Arc<dyn Resolver>,
    require_ip_reply: bool,
    source: Option<SocketAddr>,
) -> io::Result<UdpSetup> {
    DatagramCapability::new(selector, resolver)
        .connect(existing_target(target), require_ip_reply, source)
        .await
}

pub(super) async fn route_prepared_udp<'a>(
    selector: &'a ClientProxySelector,
    target: IngressTarget,
    resolver: &'a Arc<dyn Resolver>,
    require_ip_reply: bool,
) -> io::Result<UdpRoute<'a>> {
    let mut context = DatagramCapability::new(selector, resolver).context(None);
    let routed = datagram_setup::route_buffered(
        &mut context,
        existing_target(target).buffered,
        reply_format(require_ip_reply),
    )
    .await
    .map_err(fixed::into_io_error)?;
    Ok(adapt(routed))
}
fn adapt<'a>(routed: Routed<AddressedContext<'a>>) -> UdpRoute<'a> {
    match routed {
        Routed::Local(stream, reply) => local(stream, reply, Disposition::Forwarding),
        Routed::Rejected(stream, reply) => local(stream, reply, Disposition::Rejected),
        Routed::Forward {
            route,
            target,
            reply_identity,
        } => UdpRoute::Forward {
            chain: route.chain,
            info: Box::new(route.info),
            target: target.into(),
            reply_identity,
        },
    }
}

fn local(
    stream: Box<dyn AsyncMessageStream>,
    reply_identity: NetLocation,
    disposition: Disposition,
) -> UdpRoute<'static> {
    UdpRoute::Local(UdpSetup {
        stream,
        reply_identity,
        disposition,
    })
}
