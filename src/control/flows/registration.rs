use super::*;
impl FlowContext {
    pub fn register(
        &self,
        network: &str,
        target: &ResolvedLocation,
        chains: Vec<String>,
        rule_payload: &str,
        info: FlowInfo,
    ) -> FlowGuard {
        let (id, attempt) = match info.attempt.finish() {
            Some((id, ctx)) => (id, Some(ctx)),
            None => (crate::uuid_util::generate_uuid(), None),
        };
        let mut entry = self.entry(network, target, chains, rule_payload, (id, info));
        entry.counters = accounting_counters(self, &entry, attempt);
        let entry = Arc::new(entry);
        self.registry
            .state
            .lock()
            .entries
            .insert(entry.id.clone(), entry.clone());
        FlowGuard {
            bindings: Vec::new(),
            registry: self.registry.clone(),
            entry,
        }
    }

    fn entry(
        &self,
        network: &str,
        target: &ResolvedLocation,
        chains: Vec<String>,
        rule_payload: &str,
        (id, mut info): (String, FlowInfo),
    ) -> FlowEntry {
        let policy = self
            .registry
            .track_live_policy
            .then(|| info.route_input.take().zip(info.policy_target.take()))
            .flatten();
        let metadata = self.metadata(network, target, &mut info);
        FlowEntry {
            scope: self.scope.clone(),
            policy,
            id,
            generation: self.generation,
            start: chrono::Utc::now().to_rfc3339(),
            metadata,
            chains: normalize(chains),
            rule_payload: format!("{} ({}): {}", self.inbound, self.scope, rule_payload),
            counters: FlowCounters::default(),
            cancel: CancellationToken::new(),
            notes: info.notes,
            auto_selection: info.auto_selection,
        }
    }

    fn metadata(
        &self,
        network: &str,
        target: &ResolvedLocation,
        info: &mut FlowInfo,
    ) -> FlowMetadata {
        let destination: &NetLocation = target.location();

        let source = info.source;
        FlowMetadata {
            network: network.into(),
            source_ip: source.map(|s| s.ip().to_string()).unwrap_or_default(),
            source_port: source.map(|s| s.port().to_string()).unwrap_or_default(),
            protocol: self.protocol.clone(),
            destination_ip: destination_ip(target),
            destination_port: destination.port().to_string(),
            host: restored_host(info, destination),
            sniff_host: info.sniff_host.take().unwrap_or_default(),
            sniff_protocol: info.sniff_protocol.map_or("", |p| p.as_str()).into(),
            remote_destination: destination.to_string(),
            blazecore_original_destination: original_destination(info),
            inbound_name: self.inbound.clone(),
            dns_mode: if info.fake_dns { "fake-ip" } else { "normal" }.into(),
            ..Default::default()
        }
    }
}
fn original_destination(info: &FlowInfo) -> String {
    info.original
        .as_ref()
        .map(ToString::to_string)
        .unwrap_or_default()
}
fn restored_host(info: &mut FlowInfo, destination: &NetLocation) -> String {
    let hostname = destination.address().hostname();
    info.restored_host
        .take()
        .unwrap_or_else(|| hostname.unwrap_or("").to_owned())
}
fn accounting_counters(
    context: &FlowContext,
    entry: &FlowEntry,
    attempt: Option<Arc<crate::traffic::diagnostics::Context>>,
) -> FlowCounters {
    let access = crate::inbound_access::accounting();
    let mut counters = FlowCounters {
        subject: access.as_ref().map(|session| session.totals.clone()),
        ..FlowCounters::default()
    };
    if let Some(registry) = context.registry.traffic.get() {
        let hub = &registry.diagnostics;
        if context.scope != "wireguard" || hub.enabled(log::Level::Info) {
            let key = dimensions(context, access.as_deref(), registry);
            counters.span = diagnostics::Span::open(hub, entry, &key, attempt, access);
            counters.traffic = register_traffic(context, registry, key);
        }
    }
    counters
}

fn register_traffic(
    context: &FlowContext,
    registry: &crate::traffic::Registry,
    key: crate::traffic::query::Dimensions,
) -> Option<Arc<crate::traffic::Counters>> {
    if context.scope == "wireguard" {
        return None;
    }
    let row = registry.counters(key)?;
    row.connect();
    Some(row)
}

pub(super) fn dimensions(
    context: &FlowContext,
    access: Option<&crate::inbound_access::Attribution>,
    registry: &crate::traffic::Registry,
) -> crate::traffic::query::Dimensions {
    #[cfg(any(unix, windows))]
    if context.scope == "wireguard"
        && let Some(key) = crate::wireguard::flow_dimensions()
    {
        return key;
    }
    let mut key = crate::traffic::query::Dimensions {
        inbound_tag: Some(context.inbound.clone()),
        protocol: Some(context.protocol.to_ascii_lowercase()),
        ..Default::default()
    };
    if let Some(session) = access {
        session.dimensions(&mut key);
    } else if context.protocol == "Shadowsocks" {
        key.subject_id = registry.shared_subject(context.generation, &context.inbound);
    }
    key
}
fn normalize(chains: Vec<String>) -> Vec<String> {
    if chains.is_empty() {
        vec!["DIRECT".into()]
    } else {
        chains
    }
}
fn destination_ip(target: &ResolvedLocation) -> String {
    let destination: &NetLocation = target.location();
    let hostname = destination.address().hostname();
    target
        .resolved_addr()
        .map(|addr| addr.ip().to_string())
        .unwrap_or_else(|| {
            if hostname.is_none() {
                destination.address().to_string()
            } else {
                String::new()
            }
        })
}
