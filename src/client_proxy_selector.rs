use blazecore_application::route_preparation::{
    self, MatchFacts, PrepareEffects, RouteEffects, RoutingDecision, TargetEffects,
};
use blazecore_domain::anti_dpi::TcpInspectionSettings;
use blazecore_domain::endpoint::DirectIpFamily;
use blazecore_domain::route_preparation::{
    CachePolicy, CacheRules, DestinationError, DestinationOrigin, HostInspection, RuleAction,
    RuleKey,
};
use blazecore_domain::routing::{DomainStrategy, Outcome, RuleEvaluation, RuleStep};
use log::debug;

#[cfg(test)]
#[path = "../benches/selector_measurement.rs"]
mod measurement_bench;
use lru::LruCache;
use parking_lot::RwLock;
use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::Arc;

#[cfg(test)]
use crate::address::NetLocationMask;
use crate::address::{Address, NetLocation, ResolvedLocation};
use crate::client_proxy_chain::ClientChainGroup;
use crate::control::connection_notes::{ConnectionNotes, Phase};
use crate::control::flows::{FlowContext, FlowRegistry, attempt::Attempt};
use crate::dns::DnsContext;
use crate::resolver::Resolver;
#[cfg(test)]
use crate::rules::Compiler;
use crate::rules::{Predicate, Protocol, Traffic, domain};

mod cache;
mod dns_policy;
mod effects;
mod inspection;
mod preparation;
pub use cache::RoutingCache;
#[cfg(test)]
use cache::RoutingCacheKey;
use inspection::Inspection;
#[derive(Debug)]
pub struct ConnectRule {
    pub predicate: Arc<Predicate>,
    pub no_resolve: bool,
    pub(crate) policy_default: Option<DomainStrategy>,
    pub action: ConnectAction,
}

impl ConnectRule {
    #[cfg(test)]
    pub fn new(masks: Vec<NetLocationMask>, action: ConnectAction) -> Self {
        Self::compiled(
            Compiler::default()
                .legacy(masks)
                .expect("trusted built-in/test masks"),
            false,
            action,
        )
    }

    pub fn compiled(predicate: Arc<Predicate>, no_resolve: bool, action: ConnectAction) -> Self {
        Self {
            predicate,
            no_resolve,
            policy_default: None,
            action,
        }
    }

    fn profile_needs_tcp_inspection(&self) -> bool {
        matches!(&self.action, ConnectAction::Allow { chain_group, .. }
            if chain_group.needs_tcp_inspection())
    }

    fn auto_quic_target(&self) -> Option<&NetLocation> {
        match &self.action {
            ConnectAction::Allow { chain_group, .. } => {
                chain_group.auto_quic_target().map(|(target, _)| target)
            }
            ConnectAction::Block => None,
        }
    }

    fn profile_tcp_inspection_settings(&self) -> Option<TcpInspectionSettings> {
        match &self.action {
            ConnectAction::Allow { chain_group, .. } => chain_group.tcp_inspection_settings(),
            ConnectAction::Block => None,
        }
    }

    fn tcp_preflight_step(
        &self,
        hostname: Option<&str>,
        ip: Option<IpAddr>,
        port: u16,
    ) -> Option<RuleStep> {
        let step = self.evaluate(hostname, ip, port, Traffic::TCP).step();
        if step == RuleStep::ResolveSameRule {
            return None;
        }
        if !self.predicate.dependencies.tcp_protocol {
            return Some(step);
        }
        // Check every classification the stream probe can produce against the unknown case.
        [Protocol::Tls, Protocol::Http, Protocol::BitTorrent]
            .into_iter()
            .all(|protocol| {
                let traffic = Traffic {
                    protocol: Some(protocol),
                    ..Traffic::TCP
                };
                self.evaluate(hostname, ip, port, traffic).step() == step
            })
            .then_some(step)
    }

    fn evaluate(
        &self,
        hostname: Option<&str>,
        ip: Option<IpAddr>,
        port: u16,
        traffic: Traffic,
    ) -> RuleEvaluation {
        RuleEvaluation {
            outcome: self
                .predicate
                .evaluate_with_traffic(hostname, ip, port, Some(traffic)),
            no_resolve: self.no_resolve,
        }
    }
}

#[derive(Debug)]
pub enum ConnectAction {
    Allow {
        override_address: Option<NetLocation>,
        /// The chain group for this rule - multiple chains for round-robin selection.
        chain_group: ClientChainGroup,
    },
    Block,
}

impl ConnectAction {
    pub fn new_allow(override_address: Option<NetLocation>, chain_group: ClientChainGroup) -> Self {
        ConnectAction::Allow {
            override_address,
            chain_group,
        }
    }

    pub fn new_block() -> Self {
        ConnectAction::Block
    }
}

#[derive(Debug)]
pub struct ClientProxySelector {
    #[cfg(all(
        any(unix, windows),
        any(feature = "flow-stack", not(target_os = "linux"))
    ))]
    pub(crate) live_route: Option<crate::routing::live::Route>,
    egress: crate::socket_util::EgressSockets,
    rules: Vec<ConnectRule>,
    strategy: DomainStrategy,
    /// LRU cache for routing decisions. Speeds up repeated lookups for the same destination.
    /// Traffic-dependent rules disable it; DNS-dependent and sniffed routes bypass it.
    cache: Option<RoutingCache>,
    cache_policy: CachePolicy,
    inspection: Inspection,
    sniff_enabled: bool,
    flow_context: Option<Arc<FlowContext>>,
    notes_registry: Option<Arc<FlowRegistry>>,
    fake_dns: Option<Arc<DnsContext>>,
    dns_interception: Option<Arc<DnsContext>>,
}

#[derive(Debug)]
pub(crate) enum IngressTarget {
    LocalDns {
        wire_destination: NetLocation,
        context: Arc<DnsContext>,
    },
    Forward(PreparedDestination),
}

#[derive(Debug, Clone)]
pub(crate) struct PreparedDestination {
    destination: route_preparation::PreparedDestination<NetLocation>,
    pub(crate) traffic: Traffic,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TcpInspection {
    Unneeded,
    BeforeRoute,
    SelectedProfile(TcpInspectionSettings),
}

impl PreparedDestination {
    pub(crate) fn flow_info(&self) -> crate::control::flows::FlowInfo {
        crate::control::flows::FlowInfo {
            original: Some(self.destination.wire_destination().clone()),
            route_input: Some(Box::new(self.clone())),
            restored_host: self
                .destination
                .connection_target()
                .endpoint()
                .address()
                .hostname()
                .map(str::to_owned),
            fake_dns: self.is_fake_dns(),
            sniff_protocol: self.traffic.protocol,
            ..Default::default()
        }
    }

    pub(crate) fn wire_destination(&self) -> &NetLocation {
        self.destination.wire_destination()
    }

    pub(crate) fn is_fake_dns(&self) -> bool {
        self.destination.origin() == DestinationOrigin::FakeDns
    }
}

#[derive(Debug)]
pub(crate) struct RoutedDestination<'a> {
    pub wire_destination: NetLocation,
    pub decision: ConnectDecision<'a>,
}

#[derive(Debug)]
pub enum ConnectDecision<'a> {
    Allow {
        chain_group: &'a ClientChainGroup,
        remote_location: ResolvedLocation,
    },
    Block,
}

fn policy_strategy(rules: &[ConnectRule]) -> DomainStrategy {
    rules
        .last()
        .and_then(|rule| rule.policy_default)
        .unwrap_or_default()
}

impl ClientProxySelector {
    pub fn new(rules: Vec<ConnectRule>) -> Self {
        Self::with_options(rules, false)
    }

    /// Optionally force caching even below the rule-count threshold.
    pub fn with_options(rules: Vec<ConnectRule>, force_cache: bool) -> Self {
        Self::with_options_and_cache_size(rules, force_cache, RoutingCache::DEFAULT_CAPACITY)
    }

    /// A zero capacity or traffic-dependent rules disable caching.
    /// DNS-dependent and sniffed decisions always bypass it.
    pub fn with_options_and_cache_size(
        rules: Vec<ConnectRule>,
        force_cache: bool,
        cache_capacity: usize,
    ) -> Self {
        let cache_policy = cache::policy(&rules, force_cache, cache_capacity);
        Self {
            strategy: policy_strategy(&rules),
            inspection: Inspection::new(&rules),
            flow_context: rules.iter().find_map(ConnectRule::flow_context),
            notes_registry: rules.iter().find_map(ConnectRule::notes_registry),
            cache: cache_policy.capacity().map(|n| RoutingCache::new(n.get())),
            cache_policy,
            egress: crate::socket_util::EgressSockets::Standalone,
            rules,
            sniff_enabled: false,
            #[cfg(all(
                any(unix, windows),
                any(feature = "flow-stack", not(target_os = "linux"))
            ))]
            live_route: None,
            fake_dns: None,
            dns_interception: None,
        }
    }

    #[cfg(all(
        any(unix, windows),
        any(feature = "flow-stack", not(target_os = "linux"))
    ))]
    pub(crate) fn with_live_route(
        mut self,
        factory: &crate::tcp::chain_builder::ClientTransportFactory<'_>,
        name: Option<&str>,
    ) -> Self {
        self.live_route = factory
            .routes
            .as_ref()
            .zip(name)
            .map(|(table, name)| table.route(name));
        self
    }

    #[cfg(all(
        any(unix, windows),
        any(feature = "flow-stack", not(target_os = "linux"))
    ))]
    pub(crate) fn current_route(&self) -> Option<crate::routing::live::Snapshot> {
        self.live_route.as_ref()?.current()
    }

    pub(crate) fn with_egress(mut self, egress: &crate::socket_util::EgressSockets) -> Self {
        self.egress = egress.clone();
        self
    }

    pub(crate) fn udp_reply_format(
        &self,
        require_ip: bool,
    ) -> blazecore_domain::datagram_setup::ReplyFormat {
        use blazecore_domain::datagram_setup::ReplyFormat;
        match (require_ip, self.fake_dns.is_some()) {
            (true, _) => ReplyFormat::Ip,
            (false, true) => ReplyFormat::Wire,
            (false, false) => ReplyFormat::DirectIp,
        }
    }

    pub(crate) async fn resolve_direct_udp_peer(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: &ResolvedLocation,
        family: Option<DirectIpFamily>,
    ) -> std::io::Result<std::net::SocketAddr> {
        self.egress
            .resolve_direct_udp_target(resolver, target, family)
            .await
    }

    pub(crate) fn with_sniff(mut self, enabled: bool) -> Self {
        self.sniff_enabled = enabled;
        self
    }

    pub(crate) fn tracks_flows(&self) -> bool {
        self.flow_context.is_some()
    }

    pub(crate) fn start_notes(&self) -> Option<Arc<ConnectionNotes>> {
        self.notes_registry.as_ref()?.start_notes()
    }

    pub(crate) fn inherit_inbound_policy(mut self, parent: &Self) -> std::io::Result<Self> {
        self.sniff_enabled = parent.sniff_enabled;
        let mut selector = self.with_fake_dns_context(parent.fake_dns.clone())?;
        selector.dns_interception = parent
            .dns_interception
            .as_ref()
            .map(|context| selector.routed_dns(context));
        Ok(selector)
    }

    #[cfg(any(
        test,
        all(
            any(unix, windows),
            any(feature = "flow-stack", not(target_os = "linux"))
        )
    ))]
    pub(crate) fn with_dns_interception(
        mut self,
        resolver: Arc<dyn Resolver>,
        enabled: bool,
    ) -> Self {
        self.dns_interception = enabled.then(|| {
            let context = self
                .fake_dns
                .clone()
                .unwrap_or_else(|| Arc::new(DnsContext::real(resolver)));
            self.routed_dns(&context)
        });
        self
    }

    pub(crate) fn with_fake_dns_context(
        mut self,
        context: Option<Arc<DnsContext>>,
    ) -> std::io::Result<Self> {
        self.dns_interception = context.as_ref().map(|context| self.routed_dns(context));
        self.fake_dns = context;
        let effects = SelectorEffects {
            selector: &self,
            resolver: (),
        };
        for rule in &self.rules {
            if let ConnectAction::Allow {
                override_address: Some(target),
                ..
            } = &rule.action
            {
                route_preparation::validate_target_endpoint(&effects, target)?;
            }
        }
        Ok(self)
    }

    /// Judge a connection request, using the cache for faster repeated lookups.
    ///
    /// Takes ownership of `location` because:
    /// 1. Rule matching may resolve the hostname and cache it in the location
    /// 2. Rules may override the destination entirely
    ///
    /// The returned `ConnectDecision` contains the (possibly resolved/modified) location.
    ///
    /// By default caching is enabled only above 16 rules.
    #[cfg(test)]
    #[inline]
    pub async fn judge<'a>(
        &'a self,
        location: ResolvedLocation,
        resolver: &Arc<dyn Resolver>,
    ) -> std::io::Result<ConnectDecision<'a>> {
        match self.prepare(location)? {
            IngressTarget::Forward(target) => {
                Ok(self.judge_prepared(target, None, resolver).await?.decision)
            }
            IngressTarget::LocalDns { .. } => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "local DNS request bypassed ingress dispatch",
            )),
        }
    }

    #[cfg(test)]
    fn cache_size(&self) -> usize {
        self.cache.as_ref().map_or(0, |c| c.len())
    }

    #[cfg(test)]
    fn clear_cache(&self) {
        if let Some(cache) = &self.cache {
            cache.clear();
        }
    }

    #[cfg(test)]
    fn is_cache_enabled(&self) -> bool {
        self.cache.is_some()
    }
}

#[inline]
pub(crate) fn matches_domain(base_domain: &str, hostname: &str) -> bool {
    let base_domain = base_domain.strip_suffix('.').unwrap_or(base_domain);
    let hostname = hostname.strip_suffix('.').unwrap_or(hostname);
    if hostname.len() >= base_domain.len()
        && hostname
            .get(hostname.len() - base_domain.len()..)
            .is_some_and(|suffix| suffix.eq_ignore_ascii_case(base_domain))
    {
        let hostname_len = hostname.len();
        let base_domain_len = base_domain.len();
        if hostname_len == base_domain_len {
            true
        } else {
            // hostname_len > base_domain_len since hostname ends with base_domain.
            hostname.as_bytes()[hostname_len - base_domain_len - 1] == b'.'
        }
    } else {
        false
    }
}

struct SelectorEffects<'a, R> {
    selector: &'a ClientProxySelector,
    resolver: R,
}

// Helper function for testing - exposed for unit tests
#[cfg(test)]
pub fn matches_domain_for_test(base_domain: &str, hostname: &str) -> bool {
    matches_domain(base_domain, hostname)
}

#[cfg(test)]
mod tests;
