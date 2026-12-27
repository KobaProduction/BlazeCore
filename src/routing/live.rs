//! Named ingress policies for one session. Publication replaces the complete
//! table at once. A selector prepared for a generation has no back-reference.
use crate::{
    client_proxy_selector::ClientProxySelector,
    config::{ResolvedConfig, ResolvedRuleConfig},
    dns::DnsRegistry,
    resolver::Resolver,
    tcp::{
        chain_builder::ClientTransportFactory,
        tcp_client_handler_factory::create_tcp_client_proxy_selector_for_workers,
    },
};
use parking_lot::RwLock;
use std::{collections::BTreeMap, io, sync::Arc};

#[derive(Clone)]
pub(crate) struct Snapshot {
    pub(crate) selector: Arc<ClientProxySelector>,
    pub(crate) resolver: Arc<dyn Resolver>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct PolicyKey {
    inbound: String,
    scope: String,
}

impl PolicyKey {
    fn root(inbound: String) -> Self {
        Self {
            inbound,
            scope: "root".into(),
        }
    }

    fn from_rules(rules: &[ResolvedRuleConfig]) -> Option<Self> {
        let context = rules
            .first()?
            .criteria
            .description
            .as_ref()?
            .context
            .as_ref()?;
        Some(Self {
            inbound: context.inbound.clone(),
            scope: context.scope.clone(),
        })
    }
}

type Policies = BTreeMap<PolicyKey, Snapshot>;

#[derive(Clone)]
pub(crate) struct Route {
    key: PolicyKey,
    table: Table,
}

impl std::fmt::Debug for Route {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("IngressRoute").field(&self.key).finish()
    }
}

use crate::client_proxy_selector::ConnectDecision;
use crate::control::flows::{FlowEntry, FlowRegistry};

fn changed(decision: ConnectDecision<'_>, old: &str, flow: &FlowEntry) -> bool {
    match decision {
        ConnectDecision::Block => true,
        ConnectDecision::Allow {
            chain_group,
            remote_location,
        } => {
            chain_group
                .tracking()
                .is_some_and(|(description, _)| description.proxy != old)
                || remote_location.location().to_string() != flow.metadata.remote_destination
        }
    }
}
impl Snapshot {
    async fn recheck(&self, flow: &crate::control::flows::FlowEntry) {
        let Some((input, old)) = &flow.policy else {
            return;
        };
        let host = flow.metadata.sniff_host.as_str();
        let hint = (!host.is_empty()).then_some(host);
        let Ok(route) = self
            .selector
            .judge_prepared((**input).clone(), hint, &self.resolver)
            .await
        else {
            return;
        };
        if changed(route.decision, old, flow) {
            flow.cancel.cancel();
        }
    }
}

impl Route {
    pub(crate) fn for_override(&self, rules: &[ResolvedRuleConfig]) -> Option<Self> {
        let key = PolicyKey::from_rules(rules)?;
        Some(Self {
            key,
            table: self.table.clone(),
        })
    }

    pub(crate) fn current(&self) -> Option<Snapshot> {
        self.table.0.read().get(&self.key).cloned()
    }
}

#[derive(Default, Clone)]
pub(crate) struct Table(Arc<RwLock<Policies>>);

pub(crate) struct Pending(Policies);

fn prepare_overrides(
    routes: &mut Policies,
    protocol: &crate::config::ResolvedServerProxyConfig,
    parent: &ClientProxySelector,
    resolver: &Arc<dyn Resolver>,
    factory: &ClientTransportFactory<'_>,
) -> io::Result<()> {
    for rules in crate::config::resolved_visit::protocol_rule_sets(protocol) {
        if rules.is_empty() {
            continue;
        }
        let rules = rules.clone().into_vec();
        let key = PolicyKey::from_rules(&rules)
            .ok_or_else(|| io::Error::other("missing nested route context"))?;
        let selector =
            create_tcp_client_proxy_selector_for_workers(rules, resolver.clone(), factory)?
                .inherit_inbound_policy(parent)?;
        let snapshot = Snapshot {
            selector: Arc::new(selector),
            resolver: resolver.clone(),
        };
        if routes.insert(key, snapshot).is_some() {
            return Err(io::Error::other("ambiguous nested route context"));
        }
    }
    Ok(())
}

async fn recheck_flow(routes: &Policies, flow: &FlowEntry) {
    let key = PolicyKey {
        inbound: flow.metadata.inbound_name.clone(),
        scope: if flow.scope == "wireguard" {
            "root".into()
        } else {
            flow.scope.clone()
        },
    };
    let route = routes.get(&key);
    if let Some(route) = route {
        route.recheck(flow).await;
    } else {
        flow.cancel.cancel();
    }
}

async fn recheck_policies(routes: Policies, flows: &FlowRegistry, generation: u64) {
    use futures::{StreamExt, stream};
    let pending = stream::iter(flows.prior_policies(generation)).for_each_concurrent(32, |flow| {
        let routes = &routes;
        async move {
            recheck_flow(routes, &flow).await;
        }
    });
    if tokio::time::timeout(std::time::Duration::from_secs(2), pending)
        .await
        .is_err()
    {
        log::warn!("active flow policy re-evaluation timed out");
    }
}

impl Table {
    pub(crate) async fn retire_flows(
        &self,
        flows: &crate::control::flows::FlowRegistry,
        generation: u64,
        before: &serde_json::Value,
        after: &serde_json::Value,
    ) {
        use crate::config::runtime_change::changes;
        let changed = ["outbounds", "chains", "groups"]
            .into_iter()
            .flat_map(|key| changes(&before[key], &after[key]))
            .collect();
        flows.cancel_retired_outbounds(generation, &changed);
        if ["routing", "rule_sets", "inbounds"]
            .into_iter()
            .all(|key| before[key] == after[key])
        {
            return;
        }
        // Never hold a registry or table lock across rule evaluation.
        let routes = self.0.read().clone();
        recheck_policies(routes, flows, generation).await;
    }
    pub(crate) fn route(&self, name: &str) -> Route {
        Route {
            key: PolicyKey::root(name.into()),
            table: self.clone(),
        }
    }

    pub(crate) fn prepare(
        validated: &crate::config::ValidatedConfigs,
        dns: &mut DnsRegistry,
        factory: &ClientTransportFactory<'_>,
    ) -> io::Result<Pending> {
        let mut routes = BTreeMap::new();
        prepare_wireguard(&mut routes, validated, dns, factory)?;
        for config in &validated.configs {
            let (name, snapshot) = match config {
                ResolvedConfig::TunServer(tun) => {
                    let name = tun.name.clone().unwrap_or_default();
                    (name, crate::tun::live::prepare(tun, dns, factory)?)
                }
                ResolvedConfig::Server(server) => {
                    prepare_server(&mut routes, server, dns, factory)?
                }
            };
            if routes.insert(PolicyKey::root(name), snapshot).is_some() {
                return Err(io::Error::other("ambiguous inbound routing identity"));
            }
        }
        Ok(Pending(routes))
    }

    pub(crate) fn publish(&self, pending: Pending) {
        let retired = std::mem::replace(&mut *self.0.write(), pending.0);
        drop(retired);
    }
}

#[cfg(test)]
mod tests;

fn server_snapshot(selector: ClientProxySelector, resolver: Arc<dyn Resolver>) -> Snapshot {
    Snapshot {
        selector: Arc::new(selector),
        resolver,
    }
}
fn prepare_wireguard(
    routes: &mut Policies,
    validated: &crate::config::ValidatedConfigs,
    dns: &mut DnsRegistry,
    factory: &ClientTransportFactory<'_>,
) -> io::Result<()> {
    for endpoint in &validated.wireguard_endpoints {
        let Some(inbound) = &endpoint.inbound else {
            continue;
        };
        let name = inbound.name.as_ref().unwrap_or(&endpoint.id).clone();
        let resolver = dns.get_for_server(inbound.dns.as_ref());
        let selector = create_tcp_client_proxy_selector_for_workers(
            inbound.rules.clone().into_vec(),
            resolver.clone(),
            factory,
        )?
        .with_sniff(inbound.sniff);
        let snapshot = server_snapshot(selector, resolver);
        if routes.insert(PolicyKey::root(name), snapshot).is_some() {
            return Err(io::Error::other("ambiguous WireGuard routing identity"));
        }
    }
    Ok(())
}

fn prepare_server(
    routes: &mut Policies,
    server: &crate::config::ResolvedServerConfig,
    dns: &mut DnsRegistry,
    factory: &ClientTransportFactory<'_>,
) -> io::Result<(String, Snapshot)> {
    let name = server
        .name
        .clone()
        .ok_or_else(|| io::Error::other("unnamed server"))?;
    let resolver = dns.get_for_server(server.dns.as_ref());
    let selector = create_tcp_client_proxy_selector_for_workers(
        server.rules.clone().into_vec(),
        resolver.clone(),
        factory,
    )?
    .with_sniff(server.sniff);
    prepare_overrides(routes, &server.protocol, &selector, &resolver, factory)?;
    let snapshot = server_snapshot(selector, resolver);
    Ok((name, snapshot))
}
