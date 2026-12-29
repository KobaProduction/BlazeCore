use super::*;
impl<R> TargetEffects for SelectorEffects<'_, R> {
    type Error = std::io::Error;

    fn normalize<'a>(&self, hostname: &'a str) -> std::io::Result<impl AsRef<str> + Send + 'a> {
        domain::normalize(hostname)
    }

    fn check_outbound(&self, address: IpAddr) -> std::io::Result<()> {
        self.selector.egress.check_outbound_address(address)
    }

    fn is_synthetic(&self, address: IpAddr) -> bool {
        self.selector
            .fake_dns
            .as_ref()
            .is_some_and(|context| context.contains(address))
    }

    fn destination_error(&self, error: DestinationError) -> std::io::Error {
        let message = match error {
            DestinationError::SyntheticOutbound => "synthetic address cannot be an outbound target",
            DestinationError::SniffedHostnameRequiresIpOrigin => {
                "sniffed hostname requires a prepared IP-origin destination"
            }
        };
        std::io::Error::new(std::io::ErrorKind::InvalidInput, message)
    }
}

impl PrepareEffects for SelectorEffects<'_, ()> {
    fn intercepts_dns(&self) -> bool {
        self.selector.dns_interception.is_some()
    }

    fn restore_fake(&self, address: IpAddr) -> std::io::Result<Option<String>> {
        self.selector
            .fake_dns
            .as_ref()
            .map_or(Ok(None), |context| context.restore(address))
    }
}

impl RouteEffects<NetLocation, Traffic> for SelectorEffects<'_, &Arc<dyn Resolver + '_>> {
    fn strategy(&self) -> DomainStrategy {
        self.selector.strategy
    }

    fn fallback(&self) -> Option<usize> {
        self.selector.rules.last()?.policy_default?;
        self.selector.rules.len().checked_sub(1)
    }

    fn rule_count(&self) -> usize {
        self.selector.rules.len()
    }

    fn evaluate_rule(&self, index: usize, facts: MatchFacts<'_, Traffic>) -> RuleEvaluation {
        let rule = &self.selector.rules[index];
        let evaluation = RuleEvaluation {
            outcome: rule.predicate.evaluate_addresses(
                facts.hostname,
                facts.ips,
                facts.connection_target.port(),
                Some(facts.traffic),
            ),
            no_resolve: rule.no_resolve,
        };
        if evaluation.outcome == Outcome::Match {
            debug!(
                "Matched routing rule {index} for {}",
                facts.connection_target
            );
        }
        evaluation
    }

    async fn resolve_target(&self, target: &NetLocation) -> std::io::Result<Vec<SocketAddr>> {
        if let Some(routing) = self.resolver.route_resolver(crate::dns::DnsRoute::Unknown) {
            let answers = routing.resolve_location(target).await?;
            if answers.is_empty() {
                return Err(std::io::ErrorKind::NotFound.into());
            }
            return Ok(answers);
        }
        match self.resolver.resolve_location(target).await {
            Ok(addresses) => Ok(addresses),
            Err(error) if fatal_lookup_error(&error) => Err(error),
            Err(error) => {
                debug!("routing DNS unavailable for {target}: {error}");
                Ok(Vec::new())
            }
        }
    }

    fn mixed_route(&self, index: usize) -> bool {
        matches!(&self.selector.rules[index].action, ConnectAction::Allow { chain_group, .. }
            if chain_group.may_connect_directly() && !chain_group.is_direct_only())
    }

    async fn direct_answers(
        &self,
        index: usize,
        target: &NetLocation,
        traffic: Traffic,
        hint: Option<&str>,
        answers: Vec<SocketAddr>,
    ) -> std::io::Result<Option<Vec<SocketAddr>>> {
        let action = &self.selector.rules[index].action;
        let ConnectAction::Allow {
            override_address: None,
            chain_group,
        } = action
        else {
            return Ok(None);
        };
        let answers = if chain_group.is_direct_only() {
            self.direct_lookup(target, answers).await?
        } else if chain_group.may_connect_directly() {
            answers
        } else {
            return Ok(None);
        };
        self.eligible_answers(index, target, traffic, hint, answers)
            .map(Some)
    }

    fn cached_rule(&self, endpoint: &NetLocation) -> Option<RuleKey> {
        self.selector.cache.as_ref()?.get(endpoint)
    }

    fn remember_rule(&self, endpoint: &NetLocation, key: RuleKey) {
        if let Some(cache) = &self.selector.cache {
            cache.insert(endpoint, key);
        }
    }

    fn action(&self, rule_index: usize) -> RuleAction<'_> {
        match &self.selector.rules[rule_index].action {
            ConnectAction::Allow {
                override_address, ..
            } => RuleAction::Forward {
                override_target: override_address.as_deref(),
            },
            ConnectAction::Block => RuleAction::Block,
        }
    }
}
impl SelectorEffects<'_, &Arc<dyn Resolver + '_>> {
    async fn direct_lookup(
        &self,
        target: &NetLocation,
        shared: Vec<SocketAddr>,
    ) -> std::io::Result<Vec<SocketAddr>> {
        use crate::dns::DnsRoute;
        if let Some(resolver) = self.resolver.route_resolver(DnsRoute::Direct) {
            return resolver.resolve_location(target).await;
        }
        if shared.is_empty() || self.resolver.route_resolver(DnsRoute::Unknown).is_some() {
            return self.resolver.resolve_location(target).await;
        }
        Ok(shared)
    }

    fn eligible_answers(
        &self,
        index: usize,
        target: &NetLocation,
        traffic: Traffic,
        hint: Option<&str>,
        mut answers: Vec<SocketAddr>,
    ) -> std::io::Result<Vec<SocketAddr>> {
        let host = hint
            .or_else(|| target.address().hostname())
            .map(domain::normalize)
            .transpose()?;
        answers.retain(|address| {
            let ip = address.ip().to_canonical();
            !self.is_synthetic(ip)
                && self.check_outbound(ip).is_ok()
                && self.matches_direct(index, host.as_deref(), target.port(), traffic, ip)
        });
        if answers.is_empty() && !self.mixed_route(index) {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
        Ok(answers)
    }

    fn matches_direct(
        &self,
        index: usize,
        host: Option<&str>,
        port: u16,
        traffic: Traffic,
        ip: IpAddr,
    ) -> bool {
        let first = self.selector.rules[..=index].iter().position(|rule| {
            rule.predicate
                .evaluate_addresses(host, &[ip], port, Some(traffic))
                == Outcome::Match
        });
        first == Some(index)
    }
}

fn fatal_lookup_error(error: &std::io::Error) -> bool {
    use std::io::ErrorKind::{Interrupted, InvalidData, PermissionDenied};
    matches!(error.kind(), Interrupted | InvalidData | PermissionDenied)
}

impl ConnectRule {
    pub(super) fn flow_context(&self) -> Option<Arc<FlowContext>> {
        match &self.action {
            ConnectAction::Allow { chain_group, .. } => chain_group.tracking()?.0.context.clone(),
            ConnectAction::Block => None,
        }
    }
    pub(super) fn notes_registry(&self) -> Option<Arc<FlowRegistry>> {
        match &self.action {
            ConnectAction::Allow { chain_group, .. } => {
                let (_, context) = chain_group.tracking()?;
                context
                    .registry
                    .notes_enabled()
                    .then(|| context.registry.clone())
            }
            ConnectAction::Block => None,
        }
    }
}
