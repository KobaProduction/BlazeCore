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
    fn rule_count(&self) -> usize {
        self.selector.rules.len()
    }

    fn evaluate_rule(&self, index: usize, facts: MatchFacts<'_, Traffic>) -> RuleEvaluation {
        let rule = &self.selector.rules[index];
        let evaluation = rule.evaluate(
            facts.hostname,
            facts.ip,
            facts.connection_target.port(),
            facts.traffic,
        );
        if evaluation.outcome == Outcome::Match {
            debug!(
                "Matched routing rule {index} for {}",
                facts.connection_target
            );
        }
        evaluation
    }

    async fn resolve_target(&self, target: &NetLocation) -> std::io::Result<SocketAddr> {
        resolve_single_address(self.resolver, target).await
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
impl ConnectRule {
    pub(super) fn tracks_flows(&self) -> bool {
        match &self.action {
            ConnectAction::Allow { chain_group, .. } => chain_group.tracks_flows(),
            ConnectAction::Block => false,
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
