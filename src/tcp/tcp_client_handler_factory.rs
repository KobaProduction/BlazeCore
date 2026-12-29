//! Factory functions for creating TCP client handlers from config.

use std::sync::Arc;

use log::debug;

use crate::address::NetLocation;
use crate::anytls::{AnyTlsClientHandler, PaddingFactory};
use crate::client_proxy_selector::{ClientProxySelector, ConnectAction, ConnectRule};
use crate::config::{
    ResolvedClientProxyConfig, ResolvedRuleActionConfig, ResolvedRuleConfig,
    ResolvedWebsocketClientConfig, ShadowsocksConfig,
};
use crate::h2mux::H2MuxClientHandler;
use crate::http_handler::HttpTcpClientHandler;
use crate::naiveproxy::NaiveProxyTcpClientHandler;
use crate::port_forward_handler::PortForwardClientHandler;
use crate::reality::RealityClientHandler;
use crate::resolver::Resolver;
pub(crate) use crate::rustls_config_util::tls_verification_name;
use crate::rustls_config_util::{
    ClientTls, ClientTlsSettings, PreparedClientTls, try_create_client_config_at,
};
use crate::shadow_tls::ShadowTlsClientHandler;
use crate::shadowsocks::ShadowsocksTcpHandler;
use crate::snell::snell_handler::SnellClientHandler;
use crate::socks_handler::SocksTcpClientHandler;
use crate::tcp::chain_builder::ClientTransportFactory;
use crate::tcp::tcp_handler::TcpClientHandler;
#[cfg(test)]
use crate::thread_util::WorkerCount;
use crate::tls_client_handler::TlsClientHandler;
use crate::trojan_handler::TrojanTcpHandler;
use crate::uuid_util::parse_uuid;
use crate::vless::vless_client_handler::VlessTcpClientHandler;
use crate::vmess::VmessTcpClientHandler;
use crate::websocket::WebsocketTcpClientHandler;

mod layers;
mod protocols;
use crate::config::ResolvedClientProxyConfig as Protocol;
use std::io;
type Handler = Box<dyn TcpClientHandler>;

struct Hop<'a> {
    location: &'a NetLocation,
    default_sni: Option<String>,
    resolver: Arc<dyn Resolver>,
    tls: ClientTls<'a>,
}
fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn create_auth_credentials(
    username: Option<String>,
    password: Option<String>,
) -> Option<(String, String)> {
    match (&username, &password) {
        (None, None) => None,
        _ => Some((username.unwrap_or_default(), password.unwrap_or_default())),
    }
}

#[cfg(test)]
pub fn create_tcp_client_handler(
    client_proxy_config: ResolvedClientProxyConfig,
    hop_location: &NetLocation,
    resolver: Arc<dyn Resolver>,
) -> std::io::Result<Box<dyn TcpClientHandler>> {
    create_tcp_client_handler_at(
        client_proxy_config,
        hop_location,
        resolver,
        ClientTls::new(&Arc::new(crate::clock::RuntimeClock::default()), None),
    )
}

pub(crate) fn create_tcp_client_handler_at(
    client_proxy_config: ResolvedClientProxyConfig,
    hop_location: &NetLocation,
    resolver: Arc<dyn Resolver>,
    client_tls: ClientTls<'_>,
) -> std::io::Result<Box<dyn TcpClientHandler>> {
    let default_sni_hostname = hop_location.address().hostname().map(str::to_owned);
    create_with_hop_context(
        client_proxy_config,
        hop_location,
        default_sni_hostname,
        resolver,
        client_tls,
    )
}

pub(crate) fn create_with_hop_context(
    client_proxy_config: ResolvedClientProxyConfig,
    hop_location: &NetLocation,
    default_sni_hostname: Option<String>,
    resolver: Arc<dyn Resolver>,
    client_tls: ClientTls<'_>,
) -> std::io::Result<Box<dyn TcpClientHandler>> {
    Hop {
        location: hop_location,
        default_sni: default_sni_hostname,
        resolver,
        tls: client_tls,
    }
    .build(client_proxy_config)
}

impl Hop<'_> {
    fn build(self, protocol: Protocol) -> io::Result<Handler> {
        use Protocol::*;
        match protocol {
            Hysteria2(_) | Tuic(_) => Err(invalid(
                "native QUIC requires an outermost first-hop connector",
            )),
            Xhttp(_) => Err(invalid("XHTTP requires a connector-level carrier dialer")),
            Wireguard(_) => Err(invalid(
                "WireGuard is a network connector and is only supported at hop 0",
            )),
            Direct { .. } => Err(invalid("direct cannot be used as an inner proxy protocol")),
            protocol => self.layers(protocol),
        }
    }
    fn inner(mut self, protocol: Protocol) -> io::Result<Handler> {
        self.default_sni = None;
        self.build(protocol)
    }
}

pub(crate) fn create_tcp_client_proxy_selector_for_workers(
    rules: Vec<ResolvedRuleConfig>,
    resolver: Arc<dyn Resolver>,
    factory: &ClientTransportFactory<'_>,
) -> std::io::Result<ClientProxySelector> {
    let context = rules
        .iter()
        .find_map(|rule| rule.criteria.description.as_ref()?.context.clone());
    let rules = rules
        .into_iter()
        .map(|rule| compile_rule(rule, &resolver, factory))
        .collect::<std::io::Result<Vec<_>>>()?;
    ClientProxySelector::new(rules)
        .with_flow_context(context)
        .with_egress(factory.egress())
        .with_fake_dns_context(resolver.fake_dns_context())
}
fn compile_rule(
    rule: ResolvedRuleConfig,
    resolver: &Arc<dyn Resolver>,
    factory: &ClientTransportFactory<'_>,
) -> io::Result<ConnectRule> {
    let mut criteria = rule.criteria;
    let action = match rule.action {
        ResolvedRuleActionConfig::Block => ConnectAction::new_block(),
        ResolvedRuleActionConfig::Allow {
            override_address,
            client_chains,
        } => {
            let group = build_group(&mut criteria, client_chains, resolver, factory)?;
            ConnectAction::new_allow(override_address, group)
        }
    };
    let predicate = criteria
        .compiled
        .ok_or_else(|| invalid("routing predicates must be compiled during config preparation"))?;
    let mut rule = ConnectRule::compiled(predicate, criteria.no_resolve, action);
    rule.policy_default = criteria.policy_default;
    Ok(rule)
}

type Criteria = crate::config::rules::RuleCriteria<crate::config::ResolvedAutoProfileConfig>;
fn build_group(
    criteria: &mut Criteria,
    chains: crate::option_util::NoneOrSome<crate::config::ResolvedClientChain>,
    resolver: &Arc<dyn Resolver>,
    factory: &ClientTransportFactory<'_>,
) -> io::Result<crate::client_proxy_chain::ClientChainGroup> {
    let profiles = criteria
        .anti_dpi
        .as_deref()
        .map(crate::config::AntiDpiProfileRef::strategies)
        .transpose()?
        .cloned();
    let auto = criteria.anti_dpi_auto.take().map(|settings| {
        crate::outbound_selection::AutoProfile::new(
            settings.into_plan(),
            factory.resources().clone(),
            factory.egress().clone(),
        )
    });
    let group = factory.build_group(chains, resolver.clone(), factory.resources().limits())?;
    Ok(group
        .with_description(criteria.description.take())
        .with_anti_dpi(profiles)
        .with_anti_dpi_auto(auto))
}
#[cfg(test)]
fn create_tcp_client_proxy_selector(
    rules: Vec<ResolvedRuleConfig>,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> std::io::Result<ClientProxySelector> {
    create_tcp_client_proxy_selector_for_workers(
        rules,
        resolver,
        &ClientTransportFactory::new(
            resources,
            WorkerCount::STANDALONE,
            &Arc::default(),
            &crate::socket_util::EgressSockets::Standalone,
        ),
    )
}

#[cfg(test)]
pub(crate) fn create_test_selector(
    mut rules: Vec<ResolvedRuleConfig>,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> std::io::Result<ClientProxySelector> {
    for rule in &mut rules {
        rule.compile(&mut crate::rules::Compiler::default())?;
    }
    create_tcp_client_proxy_selector(rules, resolver, resources)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selector_requires_precompiled_rules() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
        let mut rule = ResolvedRuleConfig::default();
        let error =
            create_tcp_client_proxy_selector(vec![rule.clone()], resolver.clone(), &resources)
                .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(
            error.to_string(),
            "routing predicates must be compiled during config preparation"
        );
        rule.compile(&mut crate::rules::Compiler::default())
            .unwrap();
        create_tcp_client_proxy_selector(vec![rule], resolver, &resources).unwrap();
    }
}
