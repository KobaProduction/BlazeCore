//! Canonical, bounded WFP rules. Local sockets and forwarded packets use distinct layers.
use super::scope;
use crate::config::windows_wireguard::WindowsWireguardPlan;
use ipnetwork::IpNetwork;
use serde::{Deserialize, Serialize};
use std::io;

pub(super) const MAX_FILTERS: usize = 32768;
const CRYPTO: u64 = 0xe000_0000_0000_0000;
const ROUTE: u64 = 0xd000_0000_0000_0000;
const FALLBACK: u64 = 0x1000_0000_0000_0000;
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum Layer {
    Bind4,
    Bind6,
    Connect4,
    Connect6,
    Receive4,
    Receive6,
    Forward4,
    Forward6,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum Field {
    App,
    Service,
    Protocol,
    LocalPort,
    RemotePort,
    Remote,
    NextHop,
    Arrival,
    Egress,
    Ingress,
    Source,
    Destination,
    Compartment,
    Flags,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum Value {
    U8(u8),
    U16(u16),
    U32(u32),
    U64(u64),
    Prefix(IpNetwork),
    App,
    Service,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Condition {
    pub field: Field,
    pub value: Value,
    pub not: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Rule {
    pub layer: Layer,
    pub sources: bool,
    pub permit: bool,
    pub weight: u64,
    pub conditions: Vec<Condition>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Policy {
    pub rules: Vec<Rule>,
    pub quiesce: Vec<Rule>,
    pub ports: Vec<u16>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum BridgeDefault {
    Neither,
    Ingress,
    Egress,
}

fn c(field: Field, value: Value) -> Condition {
    Condition {
        field,
        value,
        not: false,
    }
}
use crate::config::windows_wireguard::{
    WindowsWireguardForwardRule, WindowsWireguardInterfacePlan,
};
type Sources = std::collections::BTreeMap<IpNetwork, u32>;
enum RuleKind {
    SourcePermit,
    SourceDeny,
    TrafficPermit,
    TrafficDeny,
}
fn rule(layer: Layer, kind: RuleKind, weight: u64, mut conditions: Vec<Condition>) -> Rule {
    conditions.push(c(Field::Compartment, Value::U32(1)));
    Rule {
        layer,
        sources: matches!(kind, RuleKind::SourcePermit | RuleKind::SourceDeny),
        permit: matches!(kind, RuleKind::SourcePermit | RuleKind::TrafficPermit),
        weight,
        conditions,
    }
}
fn family(v4: bool, pair: [Layer; 2]) -> Layer {
    pair[usize::from(!v4)]
}
fn priority(prefix: IpNetwork) -> u64 {
    ROUTE + (u64::from(prefix.prefix()) << 40)
}
impl Policy {
    pub(super) fn compile(plan: &WindowsWireguardPlan) -> io::Result<Self> {
        let mut policy = Self {
            rules: Vec::new(),
            quiesce: Vec::new(),
            ports: Vec::new(),
        };
        let mut sources = std::collections::BTreeMap::new();
        for interface in &plan.interfaces {
            policy.add_interface(interface, &mut sources)?;
        }
        policy.add_forwarding(plan, &mut sources)?;
        for (prefix, index) in sources {
            policy.source_authority(prefix, index);
        }
        policy.block_forwarding(plan);
        policy.permit_loopback();
        if policy.rules.len() + policy.quiesce.len() > MAX_FILTERS {
            return Err(io::Error::other("native WFP filter limit exceeded"));
        }
        Ok(policy)
    }
    fn add_interface(
        &mut self,
        interface: &WindowsWireguardInterfacePlan,
        sources: &mut Sources,
    ) -> io::Result<()> {
        let tunnel = scope::interface_luid(interface.adapter_guid)?;
        let underlay = scope::physical_luid(interface.underlay_guid)?;
        self.ports.push(interface.listen_port);
        self.reserve(interface.listen_port);
        let index = scope::interface_index(interface.adapter_guid)?;
        self.quiesce_interface(tunnel, index);
        for peer in &interface.peers {
            for prefix in &peer.allowed_ips {
                bind_source(sources, *prefix, index)?;
            }
        }
        self.block_ingress(index);
        self.authorize_interface(interface, underlay, tunnel);
        Ok(())
    }
    fn block_ingress(&mut self, index: u32) {
        for layer in [Layer::Forward4, Layer::Forward6] {
            self.rules.push(rule(
                layer,
                RuleKind::SourceDeny,
                FALLBACK,
                vec![c(Field::Ingress, Value::U32(index))],
            ));
            self.rules.push(rule(
                layer,
                RuleKind::TrafficDeny,
                FALLBACK,
                vec![c(Field::Ingress, Value::U32(index))],
            ));
        }
    }
    fn authorize_interface(
        &mut self,
        interface: &WindowsWireguardInterfacePlan,
        underlay: u64,
        tunnel: u64,
    ) {
        for peer in &interface.peers {
            self.crypto(interface.listen_port, peer.endpoint, underlay);
        }
        for prefix in &interface.routes {
            self.local(*prefix, tunnel);
        }
        for address in &interface.addresses {
            self.local(IpNetwork::from(address.ip()), tunnel);
        }
    }
    fn block_forwarding(&mut self, plan: &WindowsWireguardPlan) {
        // Forwarding has no outer UDP exception. Each protected destination must have an ACL.
        for i in &plan.interfaces {
            for prefix in &i.routes {
                self.rules.push(rule(
                    family(prefix.is_ipv4(), [Layer::Forward4, Layer::Forward6]),
                    RuleKind::TrafficDeny,
                    priority(*prefix),
                    vec![c(Field::Destination, Value::Prefix(*prefix))],
                ));
            }
        }
    }
    fn permit_loopback(&mut self) {
        for layer in [
            Layer::Connect4,
            Layer::Connect6,
            Layer::Receive4,
            Layer::Receive6,
        ] {
            self.rules.push(rule(
                layer,
                RuleKind::TrafficPermit,
                CRYPTO - 2,
                vec![c(Field::Flags, Value::U32(1))],
            ));
        }
    }
    fn add_forwarding(
        &mut self,
        plan: &WindowsWireguardPlan,
        sources: &mut Sources,
    ) -> io::Result<()> {
        if plan.forwarding.is_empty() {
            return Ok(());
        }
        let routes = super::super::routes::RouteTable::read()?;
        for acl in &plan.forwarding {
            let ingress_guid =
                uuid::Uuid::parse_str(&acl.ingress_guid).map_err(io::Error::other)?;
            let egress_guid = uuid::Uuid::parse_str(&acl.egress_guid).map_err(io::Error::other)?;
            let ingress = scope::forwarding_interface(ingress_guid, acl.source)?;
            let egress = scope::forwarding_interface(egress_guid, acl.destination)?;
            scope::verify_forwarding_route(routes.rows(), acl.destination, egress.0)?;
            self.apply_forwarding(plan, sources, acl, ingress.1, egress.0)?;
        }
        Ok(())
    }
    fn apply_forwarding(
        &mut self,
        plan: &WindowsWireguardPlan,
        sources: &mut Sources,
        acl: &WindowsWireguardForwardRule,
        ingress_index: u32,
        egress_luid: u64,
    ) -> io::Result<()> {
        let ingress_guid = uuid::Uuid::parse_str(&acl.ingress_guid).map_err(io::Error::other)?;
        let egress_guid = uuid::Uuid::parse_str(&acl.egress_guid).map_err(io::Error::other)?;
        let native = |guid| plan.interfaces.iter().any(|i| i.adapter_guid == guid);
        let default = bridge_default(plan, acl);
        if default != BridgeDefault::Ingress && !native(ingress_guid) {
            bind_source(sources, acl.source, ingress_index)?;
        }
        self.forward(
            ingress_index,
            egress_luid,
            acl.source,
            acl.destination,
            default,
        );
        if default != BridgeDefault::Egress && !native(egress_guid) {
            self.local(acl.destination, egress_luid);
        }
        Ok(())
    }

    fn quiesce_interface(&mut self, luid: u64, index: u32) {
        let weight = 0xf000_0000_0000_0000;
        for (layer, field, value) in [
            (Layer::Connect4, Field::NextHop, Value::U64(luid)),
            (Layer::Connect6, Field::NextHop, Value::U64(luid)),
            (Layer::Receive4, Field::Arrival, Value::U64(luid)),
            (Layer::Receive6, Field::Arrival, Value::U64(luid)),
            (Layer::Forward4, Field::Ingress, Value::U32(index)),
            (Layer::Forward6, Field::Ingress, Value::U32(index)),
            (Layer::Forward4, Field::Egress, Value::U64(luid)),
            (Layer::Forward6, Field::Egress, Value::U64(luid)),
        ] {
            self.quiesce.push(rule(
                layer,
                RuleKind::TrafficDeny,
                weight,
                vec![c(field, value)],
            ));
        }
    }
    fn reserve(&mut self, port: u16) {
        for layer in [Layer::Bind4, Layer::Bind6] {
            let tuple = vec![
                c(Field::Protocol, Value::U8(17)),
                c(Field::LocalPort, Value::U16(port)),
            ];
            let mut owner = tuple.clone();
            owner.extend([c(Field::App, Value::App), c(Field::Service, Value::Service)]);
            self.rules
                .push(rule(layer, RuleKind::TrafficPermit, CRYPTO, owner));
            self.rules
                .push(rule(layer, RuleKind::TrafficDeny, FALLBACK, tuple));
        }
        self.restrict_port(port);
    }
    fn restrict_port(&mut self, port: u16) {
        // A fixed native socket may reach only declared crypto tuples, even in split profiles.
        for layer in [
            Layer::Connect4,
            Layer::Connect6,
            Layer::Receive4,
            Layer::Receive6,
        ] {
            self.rules.push(rule(
                layer,
                RuleKind::TrafficDeny,
                CRYPTO - 1,
                vec![
                    c(Field::Protocol, Value::U8(17)),
                    c(Field::LocalPort, Value::U16(port)),
                ],
            ));
        }
    }
    fn crypto(&mut self, port: u16, endpoint: std::net::SocketAddr, underlay: u64) {
        let v4 = endpoint.is_ipv4();
        for (layer, field) in socket_layers(v4) {
            self.rules.push(rule(
                layer,
                RuleKind::TrafficPermit,
                CRYPTO,
                vec![
                    c(Field::App, Value::App),
                    c(Field::Service, Value::Service),
                    c(Field::Protocol, Value::U8(17)),
                    c(Field::LocalPort, Value::U16(port)),
                    c(Field::RemotePort, Value::U16(endpoint.port())),
                    c(Field::Remote, Value::Prefix(IpNetwork::from(endpoint.ip()))),
                    c(field, Value::U64(underlay)),
                ],
            ));
        }
    }
    fn local(&mut self, prefix: IpNetwork, tunnel: u64) {
        for (layer, field) in socket_layers(prefix.is_ipv4()) {
            let destination = vec![c(Field::Remote, Value::Prefix(prefix))];
            let mut owned = destination.clone();
            owned.push(c(field, Value::U64(tunnel)));
            self.rules.push(rule(
                layer,
                RuleKind::TrafficPermit,
                priority(prefix) + 1,
                owned,
            ));
            self.rules.push(rule(
                layer,
                RuleKind::TrafficDeny,
                priority(prefix),
                destination,
            ));
        }
    }
    fn source_authority(&mut self, prefix: IpNetwork, index: u32) {
        let layer = family(prefix.is_ipv4(), [Layer::Forward4, Layer::Forward6]);
        self.rules.push(rule(
            layer,
            RuleKind::SourcePermit,
            priority(prefix) + 1,
            vec![
                c(Field::Source, Value::Prefix(prefix)),
                c(Field::Ingress, Value::U32(index)),
            ],
        ));
        self.rules.push(rule(
            layer,
            RuleKind::SourceDeny,
            priority(prefix),
            vec![c(Field::Source, Value::Prefix(prefix))],
        ));
    }
    fn forward(
        &mut self,
        index: u32,
        egress: u64,
        source: IpNetwork,
        destination: IpNetwork,
        default: BridgeDefault,
    ) {
        let layer = family(source.is_ipv4(), [Layer::Forward4, Layer::Forward6]);
        let arrival = c(Field::Ingress, Value::U32(index));
        let next_hop = c(Field::Egress, Value::U64(egress));
        let target = c(Field::Destination, Value::Prefix(destination));
        let allow = forward_conditions(&arrival, source, &target, &next_hop);
        self.forward_source(layer, source, &arrival, default, &allow);
        self.forward_destination(layer, destination, allow, default, next_hop);
        self.rules
            .push(rule(layer, RuleKind::TrafficDeny, FALLBACK, vec![arrival]));
    }
    fn forward_source(
        &mut self,
        layer: Layer,
        source: IpNetwork,
        arrival: &Condition,
        default: BridgeDefault,
        allow: &[Condition],
    ) {
        self.rules.push(rule(
            layer,
            RuleKind::SourceDeny,
            FALLBACK,
            vec![arrival.clone()],
        ));
        if default == BridgeDefault::Ingress {
            self.rules.push(rule(
                layer,
                RuleKind::SourcePermit,
                priority(source) + 1,
                allow.to_vec(),
            ));
        }
    }
    fn forward_destination(
        &mut self,
        layer: Layer,
        destination: IpNetwork,
        allow: Vec<Condition>,
        default: BridgeDefault,
        next_hop: Condition,
    ) {
        self.rules.push(rule(
            layer,
            RuleKind::TrafficPermit,
            priority(destination) + 1,
            allow,
        ));
        let mut deny = vec![c(Field::Destination, Value::Prefix(destination))];
        if default == BridgeDefault::Egress {
            deny.push(next_hop);
        }
        self.rules.push(rule(
            layer,
            RuleKind::TrafficDeny,
            priority(destination),
            deny,
        ));
    }
}
fn socket_layers(v4: bool) -> [(Layer, Field); 2] {
    [
        (
            family(v4, [Layer::Connect4, Layer::Connect6]),
            Field::NextHop,
        ),
        (
            family(v4, [Layer::Receive4, Layer::Receive6]),
            Field::Arrival,
        ),
    ]
}
fn forward_conditions(
    arrival: &Condition,
    source: IpNetwork,
    target: &Condition,
    next_hop: &Condition,
) -> Vec<Condition> {
    vec![
        arrival.clone(),
        c(Field::Source, Value::Prefix(source)),
        target.clone(),
        next_hop.clone(),
    ]
}

fn bridge_default(plan: &WindowsWireguardPlan, acl: &WindowsWireguardForwardRule) -> BridgeDefault {
    let bridge = plan
        .packet_bridge
        .as_ref()
        .map(|bridge| bridge.adapter_guid.as_str());
    if bridge == Some(acl.ingress_guid.as_str()) && acl.source.prefix() == 0 {
        BridgeDefault::Ingress
    } else if bridge == Some(acl.egress_guid.as_str()) && acl.destination.prefix() == 0 {
        BridgeDefault::Egress
    } else {
        BridgeDefault::Neither
    }
}
#[cfg(test)]
mod tests;
mod validation;

fn bind_source(
    sources: &mut std::collections::BTreeMap<IpNetwork, u32>,
    prefix: IpNetwork,
    index: u32,
) -> io::Result<()> {
    if sources
        .insert(prefix, index)
        .is_some_and(|previous| previous != index)
    {
        return Err(io::Error::other(
            "ambiguous native authoritative source prefix",
        ));
    }
    Ok(())
}
#[cfg(test)]
mod quiesce_tests;
#[cfg(test)]
mod source_tests;
