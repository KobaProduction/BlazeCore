//! Outbound address selection, after the route has been chosen.
//! The connection to the proxy has a distinct resolver from the application target.
use super::*;
use crate::{
    config::client::TargetStrategy,
    dns::{DnsRoute, resolver_for},
};
use rand::RngExt;
use std::{io, net::SocketAddr};

pub(super) fn bootstrap(resolver: &Arc<dyn Resolver>) -> Arc<dyn Resolver> {
    resolver
        .proxy_bootstrap()
        .unwrap_or_else(|| resolver.clone())
}

impl SelectedPath {
    pub(super) fn destination_dns(&self, resolver: &Arc<dyn Resolver>) -> Arc<dyn Resolver> {
        let route = if self.is_direct_only() {
            DnsRoute::Direct
        } else {
            DnsRoute::Proxy
        };
        resolver_for(resolver, route)
    }

    pub(super) fn hop_dns(&self, next: usize, resolver: &Arc<dyn Resolver>) -> Arc<dyn Resolver> {
        if next == self.subsequent.len() {
            resolver.clone()
        } else {
            bootstrap(resolver)
        }
    }

    fn udp_strategy(&self) -> TargetStrategy {
        if let Some(proxy) = self.subsequent.last() {
            return proxy.target_strategy();
        }
        match self.initial.as_ref() {
            InitialHopEntry::Proxy { proxy, .. } => proxy.target_strategy(),
            InitialHopEntry::Direct(socket) | InitialHopEntry::Wireguard(socket) => {
                socket_strategy(socket.as_ref())
            }
        }
    }

    pub(super) async fn datagram_target(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: ResolvedLocation,
        original: Option<&NetLocation>,
    ) -> io::Result<ResolvedLocation> {
        let original = original.and_then(NetLocation::to_socket_addr_nonblocking);
        let strategy = self.udp_strategy().for_datagram(original);
        destination(strategy, target, resolver).await
    }
}

pub(super) fn socket_strategy(socket: &dyn SocketConnector) -> TargetStrategy {
    use TargetStrategy::*;
    use blazecore_domain::endpoint::DirectIpFamily::{Ipv4Only, Ipv6Only};
    let strategy = socket.target_strategy();
    match (strategy, socket.direct_ip_family()) {
        (UseIP | UseIPv4v6 | UseIPv6v4, Some(Ipv4Only)) => UseIPv4,
        (UseIP | UseIPv4v6 | UseIPv6v4, Some(Ipv6Only)) => UseIPv6,
        (ForceIP | ForceIPv4v6 | ForceIPv6v4, Some(Ipv4Only)) => ForceIPv4,
        (ForceIP | ForceIPv4v6 | ForceIPv6v4, Some(Ipv6Only)) => ForceIPv6,
        _ => strategy,
    }
}

// A mixed selector must defer Direct DNS until it actually chooses a Direct path.
pub(super) async fn constrain_route(
    mut target: ResolvedLocation,
    resolver: &Arc<dyn Resolver>,
    direct: bool,
) -> io::Result<ResolvedLocation> {
    let Some(filter) = target.route_filter() else {
        return Ok(target);
    };
    if direct {
        let eligible = eligible_direct(resolver, target.location(), filter).await?;
        if eligible.is_empty() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        target.set_route_candidates(eligible);
    }
    target.clear_route_filter();
    Ok(target)
}

async fn eligible_direct(
    resolver: &Arc<dyn Resolver>,
    location: &NetLocation,
    filter: &[SocketAddr],
) -> io::Result<Vec<SocketAddr>> {
    let direct = resolver.route_resolver(DnsRoute::Direct);
    if direct.is_none() && resolver.route_resolver(DnsRoute::Unknown).is_none() {
        return Ok(filter.to_vec());
    }
    let approved: std::collections::HashSet<_> = filter
        .iter()
        .map(|address| address.ip().to_canonical())
        .collect();
    let mut answers = direct
        .as_ref()
        .unwrap_or(resolver)
        .resolve_location(location)
        .await?;
    answers.retain(|address| approved.contains(&address.ip().to_canonical()));
    Ok(answers)
}

pub(super) async fn stream_target(
    proxy: &dyn ProxyConnector,
    target: ResolvedLocation,
    resolver: &Arc<dyn Resolver>,
) -> io::Result<ResolvedLocation> {
    let target = destination(proxy.target_strategy(), target, resolver).await?;
    proxy.prepare_target(target, resolver).await
}

pub(super) async fn direct_tcp(
    strategy: TargetStrategy,
    mut target: ResolvedLocation,
    resolver: &Arc<dyn Resolver>,
) -> io::Result<ResolvedLocation> {
    if strategy == TargetStrategy::AsIs
        || target.address().hostname().is_none()
        || target.resolved_addr().is_some()
        || target.route_candidates().is_some()
    {
        return destination(strategy, target, resolver).await;
    }
    match strategy.lookup(resolver, target.location()).await {
        Ok(addresses) => target.set_route_candidates(addresses),
        Err(error) if strategy.required() || policy_denial(&error) => return Err(error),
        Err(_) => {}
    }
    Ok(target)
}

fn choose_target(addresses: &[SocketAddr], port: u16) -> ResolvedLocation {
    let address = addresses[rand::rng().random_range(0..addresses.len())];
    NetLocation::from_ip_addr(address.ip(), port).into()
}

pub(super) async fn destination(
    strategy: TargetStrategy,
    target: ResolvedLocation,
    resolver: &Arc<dyn Resolver>,
) -> io::Result<ResolvedLocation> {
    validate_pin(&target)?;
    if strategy == TargetStrategy::AsIs || target.address().hostname().is_none() {
        return Ok(target);
    }
    if let Some(address) = target.resolved_addr() {
        return strategy.pinned(address);
    }
    if target.route_candidates().is_some() {
        return strategy.routed(target);
    }
    let location = target.location();
    match strategy.lookup(resolver, location).await {
        Ok(addresses) => Ok(choose_target(&addresses, location.port())),
        Err(error) if strategy.required() || policy_denial(&error) => Err(error),
        Err(_) => Ok(target),
    }
}

impl TargetStrategy {
    fn pinned(self, address: SocketAddr) -> io::Result<ResolvedLocation> {
        if self.excludes(address) {
            return Err(io::ErrorKind::NotFound.into());
        }
        Ok(NetLocation::from_ip_addr(address.ip(), address.port()).into())
    }

    fn excludes(self, address: SocketAddr) -> bool {
        matches!(self, Self::ForceIPv4 | Self::ForceIPv6)
            && self.first_family() != Some(address.ip().to_canonical().is_ipv6())
    }

    // Only the addresses approved by routing may reach the Direct dialer.
    fn routed(self, mut target: ResolvedLocation) -> io::Result<ResolvedLocation> {
        let Some(ipv6) = self.first_family() else {
            return Ok(target);
        };
        let approved = target.route_candidates().expect("checked by caller");
        let preferred: Vec<_> = approved
            .iter()
            .copied()
            .filter(|address| address.ip().to_canonical().is_ipv6() == ipv6)
            .collect();
        if !preferred.is_empty() {
            target.set_route_candidates(preferred);
        } else if self.required() && !self.has_fallback() {
            return Err(io::ErrorKind::NotFound.into());
        }
        Ok(target)
    }

    fn required(self) -> bool {
        matches!(
            self,
            Self::ForceIP
                | Self::ForceIPv4
                | Self::ForceIPv6
                | Self::ForceIPv4v6
                | Self::ForceIPv6v4
        )
    }

    fn for_datagram(self, original: Option<SocketAddr>) -> Self {
        match (self, original.map(|address| address.is_ipv6())) {
            (Self::UseIP, Some(false)) => Self::UseIPv4v6,
            (Self::UseIP, Some(true)) => Self::UseIPv6v4,
            (Self::ForceIP, Some(false)) => Self::ForceIPv4v6,
            (Self::ForceIP, Some(true)) => Self::ForceIPv6v4,
            _ => self,
        }
    }

    fn first_family(self) -> Option<bool> {
        match self {
            Self::UseIPv4 | Self::ForceIPv4 | Self::UseIPv4v6 | Self::ForceIPv4v6 => Some(false),
            Self::UseIPv6 | Self::ForceIPv6 | Self::UseIPv6v4 | Self::ForceIPv6v4 => Some(true),
            _ => None,
        }
    }

    fn has_fallback(self) -> bool {
        matches!(
            self,
            Self::UseIPv4v6 | Self::UseIPv6v4 | Self::ForceIPv4v6 | Self::ForceIPv6v4
        )
    }

    async fn lookup(
        self,
        resolver: &Arc<dyn Resolver>,
        location: &NetLocation,
    ) -> io::Result<Vec<SocketAddr>> {
        let Some(ipv6) = self.first_family() else {
            return nonempty(resolver.resolve_location(location).await?);
        };
        let first = resolver
            .resolve_family(location, ipv6)
            .await
            .and_then(nonempty);
        if self.has_fallback() && first.as_ref().is_err_and(|error| !policy_denial(error)) {
            return nonempty(resolver.resolve_family(location, !ipv6).await?);
        }
        first
    }
}

fn validate_pin(target: &ResolvedLocation) -> io::Result<()> {
    if let Some(approved) = target.route_candidates()
        && let Some(pin) = target.resolved_addr()
        && !approved.contains(&pin)
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

fn policy_denial(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::PermissionDenied
        || error
            .get_ref()
            .is_some_and(|cause| cause.is::<crate::dns::SyntheticDnsAnswer>())
}

fn nonempty(addresses: Vec<SocketAddr>) -> io::Result<Vec<SocketAddr>> {
    if addresses.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "target DNS returned no usable IP",
        ));
    }
    Ok(addresses)
}

#[cfg(test)]
mod tests;
