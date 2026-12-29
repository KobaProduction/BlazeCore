use super::*;

impl ConnectDecision<'_> {
    pub(crate) fn observe(&self, attempt: &Attempt, hostname: Option<&str>) {
        match self {
            Self::Block => attempt.fail(std::io::ErrorKind::PermissionDenied),
            Self::Allow {
                remote_location, ..
            } => attempt.routed(remote_location, hostname),
        }
    }
}

impl ClientProxySelector {
    // All-block configurations have no outbound chain to carry the inbound identity.
    pub(crate) fn with_flow_context(mut self, context: Option<Arc<FlowContext>>) -> Self {
        self.flow_context = context;
        self
    }

    pub(crate) fn prepare_ingress(
        &self,
        network: &'static str,
        target: NetLocation,
    ) -> std::io::Result<(IngressTarget, Attempt)> {
        let attempt = self
            .flow_context
            .as_ref()
            .map_or_else(Attempt::default, |flow| {
                Attempt::start(flow, network, &target)
            });
        let target = self
            .prepare(target.into())
            .inspect_err(|err| attempt.fail(err.kind()))?;
        if matches!(&target, IngressTarget::LocalDns { .. }) {
            attempt.finish();
            return Ok((target, Attempt::default()));
        }
        attempt.phase("inspect");
        Ok((target, attempt))
    }

    pub(crate) fn prepare(&self, location: ResolvedLocation) -> std::io::Result<IngressTarget> {
        let effects = SelectorEffects {
            selector: self,
            resolver: (),
        };
        use route_preparation::IngressTarget as Target;
        let target = route_preparation::prepare(&effects, location.into())?;
        Ok(match target {
            Target::LocalDns { wire_destination } => self.local_dns(wire_destination),
            Target::Forward(destination) => IngressTarget::Forward(PreparedDestination {
                destination,
                traffic: Traffic::TCP,
            }),
        })
    }
    fn local_dns(&self, wire_destination: NetLocation) -> IngressTarget {
        let context = self
            .dns_interception
            .as_ref()
            .expect("local DNS route requires an interception context")
            .clone();
        IngressTarget::LocalDns {
            wire_destination,
            context,
        }
    }

    pub(crate) async fn judge_prepared<'a>(
        &'a self,
        target: PreparedDestination,
        hostname: Option<&str>,
        resolver: &Arc<dyn Resolver>,
    ) -> std::io::Result<RoutedDestination<'a>> {
        self.route_target(target, hostname, resolver, self.cache_policy)
            .await
    }

    pub(super) async fn route_target<'a>(
        &'a self,
        target: PreparedDestination,
        hostname: Option<&str>,
        resolver: &Arc<dyn Resolver>,
        cache: CachePolicy,
    ) -> std::io::Result<RoutedDestination<'a>> {
        let effects = SelectorEffects {
            selector: self,
            resolver,
        };
        let route = route_preparation::route(
            &effects,
            cache,
            target.destination,
            hostname,
            target.traffic,
        )
        .await?;
        Ok(RoutedDestination {
            wire_destination: route.wire_destination,
            decision: self.decision(route.decision),
        })
    }
    fn decision(&self, decision: RoutingDecision<NetLocation>) -> ConnectDecision<'_> {
        match decision {
            RoutingDecision::Block => ConnectDecision::Block,
            RoutingDecision::Forward { rule_index, target } => {
                let ConnectAction::Allow { chain_group, .. } = &self.rules[rule_index].action
                else {
                    unreachable!("route action changed during lookup");
                };
                ConnectDecision::Allow {
                    chain_group,
                    remote_location: target.into(),
                }
            }
        }
    }

    pub(crate) async fn judge_prepared_with_notes<'a>(
        &'a self,
        target: PreparedDestination,
        hostname: Option<&str>,
        resolver: &Arc<dyn Resolver>,
        notes: Option<&ConnectionNotes>,
    ) -> std::io::Result<RoutedDestination<'a>> {
        if let Some(notes) = notes {
            self.note_target(&target, hostname, notes);
        }
        let routed = self.judge_prepared(target, hostname, resolver).await?;
        if let Some(notes) = notes {
            note_decision(notes, &routed.decision)
        }
        Ok(routed)
    }
    fn note_target(
        &self,
        target: &PreparedDestination,
        hostname: Option<&str>,
        notes: &ConnectionNotes,
    ) {
        let endpoint = target.destination.connection_target().endpoint();
        notes.event(
            Phase::Routing,
            format_args!("target {}; fake-ip {}", endpoint, target.is_fake_dns()),
        );
        if let Some(hostname) = hostname {
            notes.event(Phase::Routing, format_args!("sniff hint {hostname}"));
        }
        if self.has_protocol_rules() && target.traffic.network == crate::rules::Network::Udp {
            let protocol = target.traffic.protocol.map_or("unknown", |p| p.as_str());
            notes.event(Phase::Routing, format_args!("UDP protocol {protocol}"));
        } else if target.traffic.network == crate::rules::Network::Tcp
            && let Some(protocol) = target.traffic.protocol
        {
            notes.event(
                Phase::Routing,
                format_args!("TCP protocol {}", protocol.as_str()),
            );
        }
    }
}
fn note_decision(notes: &ConnectionNotes, decision: &ConnectDecision<'_>) {
    let ConnectDecision::Allow {
        chain_group,
        remote_location,
    } = decision
    else {
        return;
    };
    if let Some((description, _)) = chain_group.tracking() {
        notes.event(
            Phase::Routing,
            format_args!("selected rule: {}", description.payload),
        );
    }
    note_effective(notes, remote_location);
}
fn note_effective(notes: &ConnectionNotes, remote_location: &ResolvedLocation) {
    notes.event(
        Phase::Routing,
        format_args!(
            "effective target {}; pinned {:?}",
            remote_location.location(),
            remote_location.resolved_addr()
        ),
    );
}
