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

impl Snapshot {
    async fn recheck(&self, flow: &crate::control::flows::FlowEntry) {
        use crate::client_proxy_selector::ConnectDecision;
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
        let changed = match route.decision {
            ConnectDecision::Block => true,
            ConnectDecision::Allow {
                chain_group,
                remote_location,
            } => {
                chain_group
                    .tracking()
                    .is_some_and(|(description, _)| &description.proxy != old)
                    || remote_location.location().to_string() != flow.metadata.remote_destination
            }
        };
        if changed {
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

impl Table {
    pub(crate) async fn retire_flows(
        &self,
        flows: &crate::control::flows::FlowRegistry,
        generation: u64,
        before: &serde_json::Value,
        after: &serde_json::Value,
    ) {
        use crate::config::runtime_change::changes;
        use futures::{StreamExt, stream};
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
        let pending =
            stream::iter(flows.prior_policies(generation)).for_each_concurrent(32, |flow| {
                let key = PolicyKey {
                    inbound: flow.metadata.inbound_name.clone(),
                    scope: if flow.scope == "wireguard" {
                        "root".into()
                    } else {
                        flow.scope.clone()
                    },
                };
                let route = routes.get(&key);
                async move {
                    if let Some(route) = route {
                        route.recheck(&flow).await;
                    } else {
                        flow.cancel.cancel();
                    }
                }
            });
        if tokio::time::timeout(std::time::Duration::from_secs(2), pending)
            .await
            .is_err()
        {
            log::warn!("active flow policy re-evaluation timed out");
        }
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
            if routes
                .insert(
                    PolicyKey::root(name),
                    Snapshot {
                        selector: Arc::new(selector),
                        resolver,
                    },
                )
                .is_some()
            {
                return Err(io::Error::other("ambiguous WireGuard routing identity"));
            }
        }
        for config in &validated.configs {
            let (name, snapshot) = match config {
                ResolvedConfig::TunServer(tun) => {
                    let name = tun.name.clone().unwrap_or_default();
                    (name, crate::tun::live::prepare(tun, dns, factory)?)
                }
                ResolvedConfig::Server(server) => {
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
                    prepare_overrides(
                        &mut routes,
                        &server.protocol,
                        &selector,
                        &resolver,
                        factory,
                    )?;
                    (
                        name,
                        Snapshot {
                            selector: Arc::new(selector),
                            resolver,
                        },
                    )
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
mod tests {
    use super::*;
    use crate::{resolver::NativeResolver, tcp::ingress::IngressCapability};

    fn nested_policies(
        registry: &Arc<crate::control::flows::FlowRegistry>,
        generation: u64,
        first: &str,
    ) -> Pending {
        let config = serde_json::from_value(serde_json::json!([{
            "name":"entry", "address":"127.0.0.1:1080", "rules":"block-all",
            "protocol":{"type":"websocket","targets":[
                {"protocol":{"type":"socks"},"override_rules":first},
                {"protocol":{"type":"socks"},"override_rules":"allow-all-direct"}
            ]}
        }]))
        .unwrap();
        let mut validated = crate::config::create_server_configs(config).unwrap();
        crate::control::rules::attach(&mut validated, generation, Some(registry.clone())).unwrap();
        let ResolvedConfig::Server(server) = &validated.configs[0] else {
            panic!()
        };
        let resources = crate::resources::test_support::new_scope(Default::default());
        let clock = Arc::new(crate::clock::RuntimeClock::default());
        let factory = ClientTransportFactory::new(
            &resources,
            crate::thread_util::WorkerCount::STANDALONE,
            &clock,
            &crate::socket_util::EgressSockets::Standalone,
        );
        let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
        let parent = ClientProxySelector::new(vec![]);
        let mut routes = Policies::new();
        prepare_overrides(&mut routes, &server.protocol, &parent, &resolver, &factory).unwrap();
        Pending(routes)
    }

    #[tokio::test]
    async fn nested_policy_swap_closes_only_the_changed_websocket_target() {
        use crate::client_proxy_selector::{ConnectDecision, IngressTarget};
        use crate::control::flows::FlowRegistry;
        let registry = Arc::new(FlowRegistry::managed(false));
        let table = Table::default();
        table.publish(nested_policies(&registry, 1, "allow-all-direct"));
        let target = crate::address::NetLocation::from_str("127.0.0.1:80", None).unwrap();
        let mut guards = Vec::new();
        for index in 0..2 {
            let route = Route {
                key: PolicyKey {
                    inbound: "entry".into(),
                    scope: format!("root/websocket/{index}"),
                },
                table: table.clone(),
            };
            let snapshot = route.current().unwrap();
            let IngressTarget::Forward(input) =
                snapshot.selector.prepare(target.clone().into()).unwrap()
            else {
                panic!()
            };
            let mut info = input.flow_info();
            let routed = snapshot
                .selector
                .judge_prepared(input, None, &snapshot.resolver)
                .await
                .unwrap();
            let ConnectDecision::Allow {
                chain_group,
                remote_location,
            } = routed.decision
            else {
                panic!()
            };
            let (description, context) = chain_group.tracking().unwrap();
            info.policy_target = Some(description.proxy.clone());
            guards.push(context.register("tcp", &remote_location, vec![], "all", info));
        }
        table.publish(nested_policies(&registry, 2, "block-all"));
        table
            .retire_flows(
                &registry,
                2,
                &serde_json::json!({}),
                &serde_json::json!({"routing":{"first":{}}}),
            )
            .await;
        assert!(guards[0].entry.cancel.is_cancelled());
        assert!(!guards[1].entry.cancel.is_cancelled());
    }

    #[test]
    fn rebound_listener_pins_each_stream_across_a_thousand_publications() {
        let table = Table::default();
        let publish = || {
            let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
            let route = Snapshot {
                selector: Arc::new(ClientProxySelector::new(vec![])),
                resolver: resolver.clone(),
            };
            table.publish(Pending(BTreeMap::from([(
                PolicyKey::root("proxy".into()),
                route,
            )])));
            resolver
        };
        let initial = publish();
        let mut selector = ClientProxySelector::new(vec![]);
        selector.live_route = Some(table.route("proxy"));
        let listener = IngressCapability::from(Arc::new(selector)).bind_listener(initial.clone());
        let pinned = listener.for_stream();
        for _ in 0..1000 {
            let next = publish();
            assert!(Arc::ptr_eq(listener.for_stream().resolver(), &next));
            assert!(Arc::ptr_eq(pinned.resolver(), &initial));
        }
    }
}
