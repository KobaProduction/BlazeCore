use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

#[cfg(any(test, feature = "flow-stack", not(target_os = "linux")))]
use blazecore_application::datagram_setup::Disposition;
use blazecore_application::datagram_setup::{
    self, BufferedTarget, Context, Forward, PeekRead, Preparation, Prepared, SelectionResult,
};
use blazecore_domain::datagram_association::{BlockCache, ReplyRoute};
#[cfg(test)]
use blazecore_domain::datagram_setup::ReplyFormat;
use blazecore_domain::datagram_setup::{EarlyAction, PeekLimit};
use blazecore_domain::endpoint::ResolvedEndpoint;

use crate::address::NetLocation;
use crate::anti_dpi::UdpFirstProtocol;
use crate::async_stream::AsyncMessageStream;
use crate::client_proxy_chain::ClientChainGroup;
use crate::client_proxy_selector::{
    ClientProxySelector, ConnectDecision, IngressTarget, PreparedDestination,
};
use crate::control::connection_notes::{self, Phase};
use crate::control::flows::attempt::Attempt;
use crate::dns::DnsContext;
use crate::resolver::{Resolver, resolve_single_address};
use crate::sniff::udp::{self, AutoAuthority, Hint as DatagramHint};

pub(crate) mod fixed;
mod peek;
pub(crate) mod session;
pub(crate) mod targeted;
pub(crate) use peek::PeekMessageStream;

type AddressedBufferedTarget =
    BufferedTarget<Prepared<NetLocation, Arc<DnsContext>, PreparedDestination>, DatagramHint>;

pub(crate) struct DatagramTarget {
    buffered: AddressedBufferedTarget,
    first: Option<UdpFirstProtocol>,
    attempt: Attempt,
}

impl DatagramTarget {
    #[cfg(all(
        any(unix, windows),
        any(test, feature = "flow-stack", not(target_os = "linux"))
    ))]
    pub(super) fn attempt(&self) -> Attempt {
        self.attempt.clone()
    }

    pub(super) fn hint_mut(&mut self) -> Option<&mut DatagramHint> {
        self.buffered.hint_mut()
    }
}

/// Bind addressing and resolution for an association owner.
pub(crate) struct DatagramCapability<'a> {
    selector: &'a ClientProxySelector,
    resolver: &'a Arc<dyn Resolver>,
}

impl<'a> DatagramCapability<'a> {
    pub(crate) fn new(selector: &'a ClientProxySelector, resolver: &'a Arc<dyn Resolver>) -> Self {
        Self { selector, resolver }
    }

    fn context(&self, source: Option<SocketAddr>) -> AddressedContext<'a> {
        AddressedContext {
            selector: self.selector,
            resolver: self.resolver,
            source,
            retain_partial_quic: false,
            auto_authority: None,
            first: None,
            attempt: Attempt::default(),
        }
    }

    #[cfg(test)]
    pub(crate) fn prepare(
        &self,
        destination: NetLocation,
        packet: &[u8],
    ) -> io::Result<DatagramTarget> {
        self.prepare_buffered(destination, packet, false)
    }

    pub(super) fn prepare_association(
        &self,
        destination: NetLocation,
        packet: &[u8],
    ) -> io::Result<DatagramTarget> {
        self.prepare_buffered(destination, packet, true)
    }

    fn prepare_buffered(
        &self,
        destination: NetLocation,
        packet: &[u8],
        retain_partial_quic: bool,
    ) -> io::Result<DatagramTarget> {
        let mut context = self.context(None);
        context.retain_partial_quic = retain_partial_quic;
        let buffered = datagram_setup::prepare_buffered(&mut context, destination, packet)?;
        let first = (self.selector.can_reject_buffered_udp()
            && matches!(buffered.prepared(), Prepared::Forward(_)))
        .then(|| UdpFirstProtocol::detect(packet));
        Ok(DatagramTarget {
            buffered,
            first,
            attempt: context.attempt,
        })
    }
    pub(crate) fn block_cache(&self, target: &DatagramTarget) -> BlockCache {
        let (route, auto_authority) = match target.buffered.prepared() {
            Prepared::Forward(target) if !target.is_fake_dns() => (
                ReplyRoute::Forward,
                self.selector.quic_auto_authority(target),
            ),
            Prepared::Forward(_) => (ReplyRoute::FakeAddress, None),
            Prepared::LocalDns { .. } => (ReplyRoute::LocalDns, None),
        };
        BlockCache::select(
            route,
            needs_datagram_classification(self.selector, auto_authority),
        )
    }

    pub(crate) async fn connect(
        &self,
        target: DatagramTarget,
        require_ip_reply: bool,
        source: Option<SocketAddr>,
    ) -> io::Result<UdpSetup> {
        let mut context = self.context(source);
        context.first = target.first;
        context.attempt = target.attempt;
        let completed = datagram_setup::setup_buffered(
            &mut context,
            target.buffered,
            self.selector.udp_reply_format(require_ip_reply),
        )
        .await
        .map_err(fixed::into_io_error)
        .inspect_err(|e| context.attempt.fail(e.kind()))?;
        Ok(UdpSetup {
            stream: completed.outbound,
            reply_identity: completed.reply_identity,
            #[cfg(any(test, feature = "flow-stack", not(target_os = "linux")))]
            disposition: completed.disposition,
        })
    }

    #[cfg(test)]
    pub(crate) async fn connect_packet(
        &self,
        destination: NetLocation,
        source: Option<SocketAddr>,
        packet: &[u8],
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        let target = self.prepare(destination, packet)?;
        Ok(self.connect(target, false, source).await?.stream)
    }
}

fn needs_datagram_classification(
    selector: &ClientProxySelector,
    auto_authority: Option<AutoAuthority>,
) -> bool {
    selector.has_protocol_rules() || auto_authority.is_some()
}

#[cfg(test)]
fn reply_format(require_ip_reply: bool) -> ReplyFormat {
    if require_ip_reply {
        ReplyFormat::Ip
    } else {
        ReplyFormat::Wire
    }
}

fn split_target(
    target: IngressTarget,
) -> Prepared<NetLocation, Arc<DnsContext>, PreparedDestination> {
    match target {
        IngressTarget::LocalDns {
            wire_destination,
            context,
        } => Prepared::LocalDns {
            wire: wire_destination,
            service: context,
        },
        IngressTarget::Forward(target) => Prepared::Forward(target),
    }
}

struct AddressedContext<'a> {
    selector: &'a ClientProxySelector,
    resolver: &'a Arc<dyn Resolver>,
    source: Option<SocketAddr>,
    retain_partial_quic: bool,
    auto_authority: Option<AutoAuthority>,
    first: Option<UdpFirstProtocol>,
    attempt: Attempt,
}

impl<'a> Context for AddressedContext<'a> {
    type Requested = NetLocation;
    type Endpoint = NetLocation;
    type LocalDns = Arc<DnsContext>;
    type Prepared = PreparedDestination;
    type Hint = DatagramHint;
    type Replay = [u8; 0];
    type Route = ForwardRoute<'a>;
    type Connected = Box<dyn AsyncMessageStream>;
    type Error = io::Error;

    fn prepare(&mut self, requested: NetLocation) -> io::Result<Preparation<Self>> {
        let (target, attempt) = self.selector.prepare_ingress("udp", requested)?;
        self.attempt = attempt;
        let prepared = split_target(target);
        self.retain_partial_quic &= matches!(
            &prepared,
            Prepared::Forward(target) if self.selector.should_sniff(target)
        );
        self.auto_authority = match &prepared {
            Prepared::Forward(target) => self.selector.quic_auto_authority(target),
            Prepared::LocalDns { .. } => None,
        };
        Ok(prepared)
    }

    fn has_protocol_rules(&self) -> bool {
        needs_datagram_classification(self.selector, self.auto_authority)
    }

    async fn early_action(&mut self, _: EarlyAction) -> io::Result<()> {
        unreachable!("addressed setup has no framed handshake")
    }

    fn ready_for_route(&mut self) {}

    async fn peek_first(&mut self, _: PeekLimit) -> io::Result<PeekRead<Self::Replay>> {
        unreachable!("addressed setup already owns the first datagram")
    }

    fn classify(&self, datagram: &[u8]) -> Option<Self::Hint> {
        udp::inspect_for_route(
            datagram,
            self.selector.wants_hostname_hint(),
            self.retain_partial_quic.into(),
            self.auto_authority,
        )
    }

    async fn select(
        &mut self,
        prepared: PreparedDestination,
        hint: Option<Self::Hint>,
    ) -> SelectionResult<Self> {
        select_udp_target(self.selector, self.resolver, prepared, hint, &self.attempt).await
    }

    fn reject_buffered(&mut self, route: &Self::Route) -> Option<Self::Connected> {
        let rejected = route.chain.reject_buffered_udp(self.first.take()?)?;
        self.attempt.phase("inspect");
        self.attempt.fail(io::ErrorKind::PermissionDenied);
        Some(rejected)
    }

    async fn resolve_local_reply(&mut self, wire: &NetLocation) -> io::Result<SocketAddr> {
        resolve_single_address(self.resolver, wire).await
    }

    fn pin_reply_address(&self, route: &Self::Route) -> bool {
        route
            .selection
            .as_deref()
            .map_or_else(|| route.chain.fixed_direct_udp(), |path| path.direct())
    }

    async fn resolve_forward_reply(
        &mut self,
        route: &mut Self::Route,
        target: &mut ResolvedEndpoint<NetLocation>,
    ) -> io::Result<SocketAddr> {
        let selection = route.chain.select_udp(&route.info)?;
        self.attempt.phase("dns");
        let (resolver, peer) = selection
            .reply_target(&route.routing_resolver, target.clone().into(), &route.info)
            .await?;
        let address = if selection.direct() {
            self.selector
                .resolve_direct_udp_peer(&resolver, &peer, selection.family())
                .await?
        } else {
            resolve_single_address(&resolver, peer.location()).await?
        };
        *target = peer.into();
        route.selection = Some(Box::new(selection));
        Ok(address)
    }

    fn open_local_dns(&mut self, service: Arc<DnsContext>) -> Self::Connected {
        service.udp_stream()
    }

    async fn acquire(
        &mut self,
        route: Self::Route,
        target: ResolvedEndpoint<NetLocation>,
    ) -> io::Result<Self::Connected> {
        let ForwardRoute {
            chain,
            mut info,
            routing_resolver,
            selection,
        } = route;
        drop(routing_resolver);
        info.source = self.source;
        chain
            .connect_selected_udp(self.resolver, target.into(), info, selection)
            .await
    }
}

pub(crate) struct UdpSetup {
    pub stream: Box<dyn AsyncMessageStream>,
    pub reply_identity: NetLocation,
    #[cfg(any(test, feature = "flow-stack", not(target_os = "linux")))]
    pub disposition: Disposition,
}

#[derive(Debug)]
struct PolicyBlock;

impl std::fmt::Display for PolicyBlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Destination blocked by routing rules")
    }
}

impl std::error::Error for PolicyBlock {}

fn policy_error() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, PolicyBlock)
}

pub(crate) fn is_policy_block(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|cause| cause.is::<PolicyBlock>())
}

#[cfg(test)]
mod support;
#[cfg(test)]
use support::{UdpRoute, connect_prepared_udp, connect_udp_packet, route_prepared_udp};
#[cfg(test)]
pub(crate) use support::{connect_udp, route_udp};

struct ForwardRoute<'a> {
    chain: &'a ClientChainGroup,
    selection: Option<Box<crate::client_proxy_chain::UdpSelection<'a>>>,
    info: crate::control::flows::FlowInfo,
    routing_resolver: Arc<dyn Resolver>,
}

async fn select_udp_target<'a>(
    selector: &'a ClientProxySelector,
    resolver: &Arc<dyn Resolver>,
    mut target: PreparedDestination,
    hint: Option<DatagramHint>,
    attempt: &Attempt,
) -> io::Result<Option<Forward<NetLocation, ForwardRoute<'a>>>> {
    target.traffic.network = crate::rules::Network::Udp;
    target.traffic.protocol = hint.as_ref().map(|hint| hint.protocol);
    let hostname = hint
        .as_ref()
        .and_then(|hint| hint.hostname.as_deref())
        .filter(|_| selector.should_sniff(&target));
    let mut info = flow_info(selector, &target, hostname);
    attempt.routing(target.traffic.protocol);
    info.attempt = attempt.clone();
    let routing_resolver =
        connection_notes::resolver(resolver, info.notes.as_ref(), Phase::Routing);
    let routed = selector
        .judge_prepared_with_notes(target, hostname, &routing_resolver, info.notes.as_deref())
        .await?;
    routed.decision.observe(attempt, hostname);
    forward_route(routed, hint, info, routing_resolver)
}

fn flow_info(
    selector: &ClientProxySelector,
    target: &PreparedDestination,
    hostname: Option<&str>,
) -> crate::control::flows::FlowInfo {
    let mut info = if selector.tracks_flows() {
        let mut info = target.flow_info();
        info.sniff_host = hostname.map(str::to_owned);
        info
    } else {
        Default::default()
    };
    info.sniff_protocol = target.traffic.protocol;
    info.original
        .get_or_insert_with(|| target.wire_destination().clone());
    info.notes = selector.start_notes();
    info
}

fn forward_route<'a>(
    routed: crate::client_proxy_selector::RoutedDestination<'a>,
    hint: Option<DatagramHint>,
    info: crate::control::flows::FlowInfo,
    routing_resolver: Arc<dyn Resolver>,
) -> io::Result<Option<Forward<NetLocation, ForwardRoute<'a>>>> {
    let ConnectDecision::Allow {
        chain_group,
        remote_location,
    } = routed.decision
    else {
        return Ok(None);
    };
    info.attempt.phase("inspect");
    verify_initial(chain_group, hint)?;
    Ok(Some(Forward {
        wire: routed.wire_destination,
        target: remote_location.into(),
        route: ForwardRoute {
            chain: chain_group,
            selection: None,
            info,
            routing_resolver,
        },
    }))
}

fn verify_initial(
    chain_group: &ClientChainGroup,
    mut hint: Option<DatagramHint>,
) -> io::Result<()> {
    if let Some((authority, version)) = chain_group.auto_quic_target()
        && !hint
            .as_mut()
            .is_some_and(|hint| hint.auto_initial_verified(authority, version))
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "anti_dpi_auto http3 requires verified QUIC Initial evidence for its configured version and authority",
        ));
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests;
