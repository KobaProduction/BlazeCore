//! Prepares ingress destinations and selects an action over caller-owned route effects.
use core::future::Future;
use core::net::{IpAddr, SocketAddr};

use blazecore_domain::endpoint::{Address, Endpoint, ResolvedEndpoint};
use blazecore_domain::route_preparation::{
    CachePolicy, DestinationError, DestinationOrigin, HostInspection, RequestedAddress,
    RouteEndpoint, RuleAction, RuleKey, intercept_local_dns, override_target,
};
use blazecore_domain::routing::{DomainStrategy, RuleEvaluation};

use crate::routing::{RouteContext, match_rule};

pub trait TargetEffects {
    type Error;

    fn normalize<'a>(&self, hostname: &'a str) -> Result<impl AsRef<str> + Send + 'a, Self::Error>;
    fn check_outbound(&self, address: IpAddr) -> Result<(), Self::Error>;
    fn is_synthetic(&self, address: IpAddr) -> bool;
    fn destination_error(&self, error: DestinationError) -> Self::Error;
}

pub trait PrepareEffects: TargetEffects {
    fn intercepts_dns(&self) -> bool;
    fn restore_fake(&self, address: IpAddr) -> Result<Option<String>, Self::Error>;
}

#[derive(Debug)]
pub enum IngressTarget<L> {
    LocalDns { wire_destination: L },
    Forward(PreparedDestination<L>),
}

#[derive(Debug, Clone)]
pub struct PreparedDestination<L> {
    original: Option<L>,
    target: ResolvedEndpoint<L>,
    origin: DestinationOrigin,
}

impl<L> PreparedDestination<L> {
    pub fn wire_destination(&self) -> &L {
        self.original
            .as_ref()
            .unwrap_or_else(|| self.target.endpoint())
    }

    pub fn connection_target(&self) -> &ResolvedEndpoint<L> {
        &self.target
    }

    pub fn origin(&self) -> DestinationOrigin {
        self.origin
    }

    pub fn should_sniff(&self, inspection: HostInspection) -> bool {
        self.origin.should_sniff(inspection)
    }
}

pub fn prepare<L: RouteEndpoint, E: PrepareEffects>(
    effects: &E,
    requested: ResolvedEndpoint<L>,
) -> Result<IngressTarget<L>, E::Error> {
    let endpoint = requested.endpoint().as_endpoint();
    let address = RequestedAddress::from_endpoint(endpoint);
    validate_hostname(effects, address)?;
    let port = endpoint.port();
    if intercept_local_dns(port, effects.intercepts_dns()) {
        return Ok(IngressTarget::LocalDns {
            wire_destination: requested.into_endpoint(),
        });
    }
    if let Some((replacement, origin)) = replacement(effects, address, port)? {
        return Ok(replace_target(requested, replacement, origin));
    }
    let origin = address.origin();
    prepare_real(effects, requested, origin)
}

type Replacement = Option<(Endpoint, DestinationOrigin)>;

fn replacement<E: PrepareEffects>(
    effects: &E,
    address: RequestedAddress<'_>,
    port: u16,
) -> Result<Replacement, E::Error> {
    if let Some(ip) = address.ip()
        && let Some(name) = effects.restore_fake(ip)?
    {
        let fake = Endpoint::new(Address::Hostname(name), port);
        return Ok(Some((fake, DestinationOrigin::FakeDns)));
    }
    if let RequestedAddress::NumericHostname(ip) = address {
        validate_address(effects, ip)?;
        return Ok(Some((Endpoint::from_ip_addr(ip, port), address.origin())));
    }
    Ok(None)
}
fn validate_hostname<E: TargetEffects>(
    effects: &E,
    address: RequestedAddress<'_>,
) -> Result<(), E::Error> {
    if let RequestedAddress::Hostname(name) = address {
        effects.normalize(name)?;
    }
    Ok(())
}

fn prepare_real<L: RouteEndpoint, E: TargetEffects>(
    effects: &E,
    requested: ResolvedEndpoint<L>,
    origin: DestinationOrigin,
) -> Result<IngressTarget<L>, E::Error> {
    validate_real_target(effects, &requested)?;
    Ok(IngressTarget::Forward(PreparedDestination {
        original: None,
        target: requested,
        origin,
    }))
}

fn replace_target<L: RouteEndpoint>(
    requested: ResolvedEndpoint<L>,
    endpoint: Endpoint,
    origin: DestinationOrigin,
) -> IngressTarget<L> {
    IngressTarget::Forward(PreparedDestination {
        original: Some(requested.into_endpoint()),
        target: ResolvedEndpoint::new(endpoint.into()),
        origin,
    })
}

fn validate_real_target<L: RouteEndpoint, E: TargetEffects>(
    effects: &E,
    target: &ResolvedEndpoint<L>,
) -> Result<(), E::Error> {
    validate_target_endpoint(effects, target.endpoint().as_endpoint())?;
    if let Some(address) = target.resolved_addr() {
        validate_address(effects, address.ip())?;
    }
    Ok(())
}

pub fn validate_target_endpoint<E: TargetEffects>(
    effects: &E,
    target: &Endpoint,
) -> Result<(), E::Error> {
    if let Some(address) = target.socket_addr() {
        validate_address(effects, address.ip())?;
    }
    Ok(())
}

fn validate_address<E: TargetEffects>(effects: &E, ip: IpAddr) -> Result<(), E::Error> {
    effects.check_outbound(ip)?;
    if effects.is_synthetic(ip) {
        return Err(effects.destination_error(DestinationError::SyntheticOutbound));
    }
    Ok(())
}

pub struct MatchFacts<'a, T> {
    pub hostname: Option<&'a str>,
    pub ips: &'a [IpAddr],
    pub connection_target: &'a Endpoint,
    pub traffic: T,
}

pub trait RouteEffects<L, T>: TargetEffects + Sync {
    fn rule_count(&self) -> usize;
    fn strategy(&self) -> DomainStrategy;
    fn fallback(&self) -> Option<usize>;
    fn evaluate_rule(&self, index: usize, facts: MatchFacts<'_, T>) -> RuleEvaluation;
    fn resolve_target<'a>(
        &'a self,
        target: &'a L,
    ) -> impl Future<Output = Result<Vec<SocketAddr>, Self::Error>> + Send + 'a;
    fn mixed_route(&self, _rule: usize) -> bool {
        false
    }
    fn direct_answers(
        &self,
        _rule: usize,
        _target: &L,
        _traffic: T,
        _hint: Option<&str>,
        _answers: Vec<SocketAddr>,
    ) -> impl Future<Output = Result<Option<Vec<SocketAddr>>, Self::Error>> + Send {
        async { Ok(None) }
    }

    fn cached_rule(&self, endpoint: &L) -> Option<RuleKey>;
    fn remember_rule(&self, endpoint: &L, rule: RuleKey);
    fn action(&self, rule_index: usize) -> RuleAction<'_>;
}

#[derive(Debug)]
pub enum RoutingDecision<L> {
    Block,
    Forward {
        rule_index: usize,
        target: ResolvedEndpoint<L>,
    },
}

#[derive(Debug)]
pub struct RoutedDestination<L> {
    pub wire_destination: L,
    pub decision: RoutingDecision<L>,
}

pub async fn route<L, T, E>(
    effects: &E,
    cache: CachePolicy,
    prepared: PreparedDestination<L>,
    hostname_hint: Option<&str>,
    traffic: T,
) -> Result<RoutedDestination<L>, E::Error>
where
    L: RouteEndpoint + Send + Sync,
    T: Copy + Send,
    E: RouteEffects<L, T>,
{
    let hint = hostname_hint.and_then(|name| effects.normalize(name).ok());
    if hint.is_some() && !prepared.origin.allows_hostname_hint() {
        return Err(effects.destination_error(DestinationError::SniffedHostnameRequiresIpOrigin));
    }
    let PreparedDestination {
        original,
        mut target,
        ..
    } = prepared;
    let key = select(
        effects,
        cache,
        &mut target,
        hint.as_ref().map(AsRef::as_ref),
        traffic,
    )
    .await?;
    apply_action(effects, key, original, target)
}

async fn select<L, T, E>(
    effects: &E,
    cache: CachePolicy,
    target: &mut ResolvedEndpoint<L>,
    hint: Option<&str>,
    traffic: T,
) -> Result<RuleKey, E::Error>
where
    L: RouteEndpoint + Sync,
    T: Copy + Send,
    E: RouteEffects<L, T>,
{
    let endpoint = target.endpoint();
    let cacheable = cache.use_for(endpoint.as_endpoint(), hint.is_some());
    if cacheable && let Some(key) = effects.cached_rule(endpoint) {
        return Ok(key);
    }
    let (key, answers) = select_uncached(effects, target, hint, traffic).await?;
    if cacheable {
        effects.remember_rule(endpoint, key);
    }
    if let (RuleKey::Match(index), Some(answers)) = (key, answers) {
        constrain_direct(effects, target, traffic, hint, index, answers).await?;
    }
    Ok(key)
}

async fn constrain_direct<L, T, E>(
    effects: &E,
    target: &mut ResolvedEndpoint<L>,
    traffic: T,
    hint: Option<&str>,
    index: usize,
    answers: Vec<SocketAddr>,
) -> Result<(), E::Error>
where
    L: RouteEndpoint + Sync,
    T: Copy + Send,
    E: RouteEffects<L, T>,
{
    if let Some(eligible) = effects
        .direct_answers(index, target.endpoint(), traffic, hint, answers)
        .await?
    {
        if effects.mixed_route(index) {
            target.set_route_filter(eligible);
        } else {
            target.set_route_candidates(eligible);
        }
    }
    Ok(())
}

fn normalize_target<'a, E: TargetEffects>(
    effects: &E,
    endpoint: &'a Endpoint,
    hint: Option<&str>,
) -> Result<Option<impl AsRef<str> + Send + 'a>, E::Error> {
    if hint.is_some() {
        return Ok(None);
    }
    endpoint
        .address()
        .hostname()
        .map(|name| effects.normalize(name))
        .transpose()
}

async fn select_uncached<L, T, E>(
    effects: &E,
    target: &ResolvedEndpoint<L>,
    hint: Option<&str>,
    traffic: T,
) -> Result<(RuleKey, Option<Vec<SocketAddr>>), E::Error>
where
    L: RouteEndpoint + Sync,
    T: Copy + Send,
    E: RouteEffects<L, T>,
{
    let endpoint = target.endpoint();
    let normalized = normalize_target(effects, endpoint.as_endpoint(), hint)?;
    let hostname = hint.or_else(|| normalized.as_ref().map(AsRef::as_ref));
    let ip = target
        .resolved_addr()
        .or_else(|| endpoint.as_endpoint().socket_addr())
        .map(|address| address.ip().to_canonical());
    let mut attempt = RuleAttempt {
        effects,
        endpoint,
        hostname,
        known: ip,
        answers: None,
        sockets: None,
        traffic,
    };
    let key = match_rule(&mut attempt).await?.into();
    Ok((key, attempt.sockets))
}

struct RuleAttempt<'a, L, E, T> {
    effects: &'a E,
    endpoint: &'a L,
    hostname: Option<&'a str>,
    known: Option<IpAddr>,
    answers: Option<Vec<IpAddr>>,
    sockets: Option<Vec<SocketAddr>>,
    traffic: T,
}

impl<L, E, T> RouteContext for RuleAttempt<'_, L, E, T>
where
    L: RouteEndpoint + Sync,
    E: RouteEffects<L, T>,
    T: Copy + Send,
{
    type Error = E::Error;

    fn strategy(&self) -> DomainStrategy {
        self.effects.strategy()
    }

    fn fallback(&self) -> Option<usize> {
        self.effects.fallback()
    }

    fn rule_count(&self) -> usize {
        self.effects.rule_count()
    }

    fn evaluate_rule(&mut self, index: usize) -> RuleEvaluation {
        let endpoint = self.endpoint.as_endpoint();
        self.effects.evaluate_rule(
            index,
            MatchFacts {
                hostname: self.hostname,
                ips: self.answers.as_deref().unwrap_or(self.known.as_slice()),
                connection_target: endpoint,
                traffic: self.traffic,
            },
        )
    }

    async fn resolve_target(&mut self) -> Result<(), Self::Error> {
        if self.answers.is_some() || self.known.is_some() {
            return Ok(());
        }
        let resolved = self.effects.resolve_target(self.endpoint).await?;
        let mut ips = Vec::with_capacity(resolved.len());
        for address in &resolved {
            let ip = address.ip().to_canonical();
            validate_address(self.effects, ip)?;
            ips.push(ip);
        }
        self.sockets = Some(resolved);
        self.answers = Some(ips);
        Ok(())
    }
}

fn forward_target<L: RouteEndpoint>(
    original: Option<L>,
    target: ResolvedEndpoint<L>,
    replacement: Option<&Endpoint>,
) -> (L, ResolvedEndpoint<L>) {
    match replacement {
        Some(replacement) => {
            let destination = override_target(target.endpoint(), replacement);
            (
                original.unwrap_or_else(|| target.into_endpoint()),
                destination,
            )
        }
        None => (
            original.unwrap_or_else(|| target.endpoint().clone()),
            target,
        ),
    }
}
fn apply_action<L: RouteEndpoint, T, E: RouteEffects<L, T>>(
    effects: &E,
    key: RuleKey,
    original: Option<L>,
    target: ResolvedEndpoint<L>,
) -> Result<RoutedDestination<L>, E::Error> {
    if let RuleKey::Match(rule_index) = key
        && let RuleAction::Forward {
            override_target: replacement,
        } = effects.action(rule_index)
    {
        let (wire_destination, target) = forward_target(original, target, replacement);
        validate_real_target(effects, &target)?;
        return Ok(RoutedDestination {
            wire_destination,
            decision: RoutingDecision::Forward { rule_index, target },
        });
    }
    Ok(RoutedDestination {
        wire_destination: original.unwrap_or_else(|| target.into_endpoint()),
        decision: RoutingDecision::Block,
    })
}

#[cfg(test)]
mod tests;
