pub(crate) mod deadline;
pub(crate) mod implicit;
pub(crate) mod native_quic;
pub(crate) mod raw;
mod service;
pub use service::IngressCapability;
pub(crate) use service::IngressService;

use std::io;
use std::sync::Arc;

use blazecore_domain::anti_dpi::{TcpInspectionBudget, TcpInspectionSettings, TcpProtocol};
use tokio::io::AsyncRead;

use crate::address::NetLocation;
use crate::client_proxy_chain::{DialedTcp, TcpPrefix};
use crate::client_proxy_selector::{
    ClientProxySelector, ConnectDecision, IngressTarget, TcpInspection,
};
use crate::control::connection_notes::{self, ConnectionNotes, Phase};
use crate::resolver::Resolver;
use crate::sniff::{HttpHeadFields, SNIFF_TIMEOUT, StreamProbe, ValidatedTls};

use super::tcp_handler::TcpClientSetupResult;

use crate::client_proxy_chain::ConnectedTcp;
use crate::control::flows::{FlowInfo, attempt::Attempt};
use crate::sniff::SniffResult;
pub(crate) struct PreparedTcp {
    target: IngressTarget,
    prefix: Vec<u8>,
    probe: Option<(StreamProbe, bool)>,
    selected_profile: Option<TcpInspectionSettings>,
    source: Option<std::net::SocketAddr>,
    notes: Option<Arc<ConnectionNotes>>,
    attempt: Attempt,
}

pub(crate) struct InspectedTcp {
    target: IngressTarget,
    prefix: Vec<u8>,
    hostname: Option<String>,
    http_head_fields: Option<HttpHeadFields>,
    tls: Option<ValidatedTls>,
    source: Option<std::net::SocketAddr>,
    notes: Option<Arc<ConnectionNotes>>,
    attempt: Attempt,
}

pub(crate) struct RoutedTcp {
    pub wire_destination: NetLocation,
    pub is_local_dns: bool,
    pub setup: Option<TcpClientSetupResult>,
    pub prefix: Vec<u8>,
    direct_bound_addr: Option<std::net::SocketAddr>,
}

impl RoutedTcp {
    fn setup_failed(&self, attempt: &Attempt, phase: &'static str, error: &io::Error) {
        attempt.phase(phase);
        attempt.fail(error.kind());
        if let Some(entry) = self
            .setup
            .as_ref()
            .and_then(|setup| setup.client_stream.flow())
        {
            entry.mark_setup_failed();
        }
    }
}

pub(crate) struct TcpRoute<'a> {
    wire_destination: NetLocation,
    prefix: Vec<u8>,
    http_head_fields: Option<HttpHeadFields>,
    tls: Option<ValidatedTls>,
    protocol: Option<TcpProtocol>,
    target: TcpRouteTarget<'a>,
    info: crate::control::flows::FlowInfo,
}

enum TcpRouteTarget<'a> {
    LocalDns(Arc<crate::dns::DnsContext>),
    Forward(ConnectDecision<'a>),
}

impl TcpRoute<'_> {
    pub(crate) fn disposition(&self) -> blazecore_domain::ingress::Disposition {
        use blazecore_domain::ingress::Disposition;
        match &self.target {
            TcpRouteTarget::LocalDns(_) => Disposition::LocalDns,
            TcpRouteTarget::Forward(ConnectDecision::Block) => Disposition::Blocked,
            TcpRouteTarget::Forward(ConnectDecision::Allow { .. }) => Disposition::Forward,
        }
    }

    pub(crate) async fn connect(self, resolver: &Arc<dyn Resolver>) -> io::Result<RoutedTcp> {
        let is_local_dns = matches!(&self.target, TcpRouteTarget::LocalDns(_));
        let mut prefix = self.prefix;
        let data = TcpPrefix {
            bytes: &mut prefix,
            http_head_fields: self.http_head_fields,
            tls: self.tls,
            protocol: self.protocol,
        };
        let connected = self.target.acquire(resolver, self.info, data).await?;
        let direct_bound_addr = connected.as_ref().and_then(|tcp| tcp.direct_bound_addr);
        Ok(RoutedTcp {
            wire_destination: self.wire_destination,
            is_local_dns,
            setup: connected.map(|connection| connection.setup),
            prefix,
            direct_bound_addr,
        })
    }
}
impl TcpRouteTarget<'_> {
    async fn acquire(
        self,
        resolver: &Arc<dyn Resolver>,
        info: FlowInfo,
        prefix: TcpPrefix<'_>,
    ) -> io::Result<Option<ConnectedTcp>> {
        match self {
            Self::LocalDns(context) => Ok(Some(ConnectedTcp {
                setup: TcpClientSetupResult {
                    client_stream: context.tcp_stream(),
                    early_data: None,
                },
                direct_bound_addr: None,
            })),
            Self::Forward(ConnectDecision::Allow {
                chain_group,
                remote_location,
            }) => chain_group
                .connect_tcp_with_info(remote_location, resolver, info, Some(prefix))
                .await
                .map(Some),
            Self::Forward(ConnectDecision::Block) => Ok(None),
        }
    }
}
impl<'a> TcpRoute<'a> {
    async fn dial_for_profile(
        self,
        resolver: &Arc<dyn Resolver>,
    ) -> io::Result<(NetLocation, DialedTcp<'a>)> {
        debug_assert!(self.prefix.is_empty());
        match self.target {
            TcpRouteTarget::Forward(ConnectDecision::Allow {
                chain_group,
                remote_location,
            }) if chain_group.is_direct_only() && chain_group.needs_tcp_inspection() => {
                let outbound = chain_group
                    .dial_tcp(remote_location, resolver, self.info)
                    .await?;
                Ok((self.wire_destination, outbound))
            }
            _ => Err(io::Error::other(
                "deferred profile requires a selected Direct route",
            )),
        }
    }
}

impl PreparedTcp {
    pub(crate) fn new(
        selector: &ClientProxySelector,
        target: NetLocation,
        prefix: Vec<u8>,
    ) -> io::Result<Self> {
        let notes = selector.start_notes();
        if let Some(notes) = &notes {
            notes.event(Phase::Prepare, format_args!("destination {target}"));
        }
        let (target, attempt) = selector.prepare_ingress("tcp", target)?;
        let notes = notes.filter(|_| matches!(target, IngressTarget::Forward(_)));
        let mut prepared = Self {
            target,
            prefix,
            probe: None,
            selected_profile: None,
            source: None,
            notes,
            attempt,
        };
        prepared.plan_probe(selector);
        Ok(prepared)
    }
    fn plan_probe(&mut self, selector: &ClientProxySelector) {
        let IngressTarget::Forward(target) = &self.target else {
            return;
        };
        let use_hostname = selector.should_sniff(target);
        let inspection = if use_hostname {
            TcpInspection::BeforeRoute
        } else {
            selector.tcp_inspection(target)
        };
        if matches!(inspection, TcpInspection::Unneeded) {
            return;
        }
        let prefix = std::mem::take(&mut self.prefix);
        let probe = if let TcpInspection::SelectedProfile(settings) = inspection {
            self.selected_profile = Some(settings);
            StreamProbe::from_prefix_with_limit(prefix, settings.limit)
        } else {
            StreamProbe::from_prefix(prefix)
        };
        self.probe = Some((probe, use_hostname));
    }

    pub(crate) fn with_source(mut self, source: Option<std::net::SocketAddr>) -> Self {
        self.source = source;
        self
    }

    pub(crate) fn needs_sniff_read(&self) -> bool {
        self.probe
            .as_ref()
            .is_some_and(|(probe, _)| probe.needs_more())
    }

    fn inspection_timeout(&self) -> std::time::Duration {
        self.selected_profile
            .map_or(SNIFF_TIMEOUT, |settings| settings.timeout.as_duration())
    }

    fn take_selected_profile_probe(&mut self) -> Option<(StreamProbe, TcpInspectionBudget)> {
        let settings = self.selected_profile?;
        if !settings.reject_before_dial && self.needs_sniff_read() {
            return self
                .probe
                .take()
                .map(|(probe, _)| (probe, settings.timeout));
        }
        None
    }

    #[cfg(test)]
    pub(crate) async fn connect<R: AsyncRead + Unpin + ?Sized>(
        self,
        inbound: &mut R,
        selector: &ClientProxySelector,
        resolver: &Arc<dyn Resolver>,
    ) -> io::Result<RoutedTcp> {
        self.route(inbound, selector, resolver)
            .await?
            .connect(resolver)
            .await
    }

    #[cfg(test)]
    pub(crate) async fn route<'a, R: AsyncRead + Unpin + ?Sized>(
        self,
        inbound: &mut R,
        selector: &'a ClientProxySelector,
        resolver: &Arc<dyn Resolver>,
    ) -> io::Result<TcpRoute<'a>> {
        self.inspect(inbound)
            .await?
            .evaluate(selector, resolver)
            .await
    }

    pub(crate) async fn inspect<R: AsyncRead + Unpin + ?Sized>(
        self,
        inbound: &mut R,
    ) -> io::Result<InspectedTcp> {
        let timeout = self.inspection_timeout();
        let mut inspected = InspectedTcp {
            target: self.target,
            prefix: self.prefix,
            source: self.source,
            notes: self.notes,
            attempt: self.attempt,
            hostname: None,
            http_head_fields: None,
            tls: None,
        };
        if let Some((probe, use_hostname)) = self.probe {
            let result = probe.finish(inbound, timeout).await;
            let result = result.inspect_err(|e| inspected.attempt.fail(e.kind()))?;
            inspected.apply(result, use_hostname);
        }
        Ok(inspected)
    }
}

impl InspectedTcp {
    fn apply(&mut self, result: SniffResult, use_hostname: bool) {
        self.tls = result.validated_tls();
        if let IngressTarget::Forward(target) = &mut self.target {
            target.traffic.protocol = result.protocol;
        }
        if use_hostname {
            self.hostname = result.hostname;
        }
        self.prefix = result.prefix;
        self.http_head_fields = result.http_head_fields;
    }

    fn flow_info(&mut self, selector: &ClientProxySelector) -> FlowInfo {
        let mut info = FlowInfo::default();
        if selector.tracks_flows()
            && let IngressTarget::Forward(target) = &self.target
        {
            info = target.flow_info();
            info.source = self.source;
            info.sniff_host = self.hostname.clone();
        }
        info.notes = self.notes.take();
        info.attempt = std::mem::take(&mut self.attempt);
        info.attempt.routing(info.sniff_protocol);
        info
    }
    fn protocol(&self) -> Option<TcpProtocol> {
        match &self.target {
            IngressTarget::Forward(target) => crate::sniff::tcp_protocol(target.traffic.protocol),
            IngressTarget::LocalDns { .. } => None,
        }
    }
    pub(crate) async fn evaluate<'a>(
        mut self,
        selector: &'a ClientProxySelector,
        resolver: &Arc<dyn Resolver>,
    ) -> io::Result<TcpRoute<'a>> {
        let info = self.flow_info(selector);
        let protocol = self.protocol();
        let hostname = self.hostname.as_deref();
        let (wire_destination, target) =
            select_target(self.target, hostname, selector, resolver, &info).await?;
        Ok(TcpRoute {
            wire_destination,
            target,
            prefix: self.prefix,
            http_head_fields: self.http_head_fields,
            tls: self.tls,
            protocol,
            info,
        })
    }
}
async fn select_target<'a>(
    target: IngressTarget,
    hostname: Option<&str>,
    selector: &'a ClientProxySelector,
    resolver: &Arc<dyn Resolver>,
    info: &FlowInfo,
) -> io::Result<(NetLocation, TcpRouteTarget<'a>)> {
    let target = match target {
        IngressTarget::Forward(target) => target,
        IngressTarget::LocalDns {
            wire_destination,
            context,
        } => return Ok((wire_destination, TcpRouteTarget::LocalDns(context))),
    };
    let resolver = connection_notes::resolver(resolver, info.notes.as_ref(), Phase::Routing);
    let routed = selector
        .judge_prepared_with_notes(target, hostname, &resolver, info.notes.as_deref())
        .await
        .inspect_err(|e| info.attempt.fail(e.kind()))?;
    routed.decision.observe(&info.attempt, hostname);
    Ok((
        routed.wire_destination,
        TcpRouteTarget::Forward(routed.decision),
    ))
}
#[cfg(test)]
pub(crate) mod tests;
