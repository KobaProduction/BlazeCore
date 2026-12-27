use super::*;

fn meta(key: &str) -> Value {
    json!({"meta":{"key":key}})
}
fn equal(left: Value, right: Value) -> Value {
    json!({"match":{"op":"==","left":left,"right":right}})
}
fn address_match(prefix: ipnetwork::IpNetwork, field: &str) -> Vec<Value> {
    let (family, protocol) = if prefix.is_ipv4() {
        ("ipv4", "ip")
    } else {
        ("ipv6", "ip6")
    };
    vec![
        equal(meta("nfproto"), json!(family)),
        equal(
            json!({"payload":{"protocol":protocol,"field":field}}),
            json!({"prefix":{"addr":prefix.network().to_string(),"len":prefix.prefix()}}),
        ),
    ]
}

fn chain_rules<'a>(
    commands: &'a mut Vec<Value>,
    table: &'a str,
    chain: &'a str,
    hook: &str,
    priority: i32,
) -> impl FnMut(Vec<Value>) + 'a {
    commands.push(json!({"add":{"chain":{"family":"inet","table":table,"name":chain,"type":"filter","hook":hook,"prio":priority,"policy":"accept"}}}));
    move |expr: Vec<Value>| {
        commands
            .push(json!({"add":{"rule":{"family":"inet","table":table,"chain":chain,"expr":expr}}}))
    }
}

pub(super) fn policy(plan: &LinuxWireguardPlan, table: &str, indices: &Indices) -> Value {
    let mut commands = vec![json!({"create":{"table":{"family":"inet","name":table}}})];
    add_source_rules(&mut commands, plan, table, indices);
    for (chain, hook, priority) in [
        ("output", "output", -10),
        ("forward", "forward", -10),
        ("egress", "postrouting", 300),
    ] {
        let mut rule = chain_rules(&mut commands, table, chain, hook, priority);
        rule(vec![
            equal(meta("oifname"), json!("lo")),
            json!({"return":null}),
        ]);
        add_outer_rules(plan, indices, &mut rule);
        if chain != "forward" {
            add_neighbor_rules(plan, indices, &mut rule);
        }
        add_route_rules(plan, indices, &mut rule);
    }
    json!({"nftables":commands})
}
fn add_source_rules(
    commands: &mut Vec<Value>,
    plan: &LinuxWireguardPlan,
    table: &str,
    indices: &Indices,
) {
    let mut rule = chain_rules(commands, table, "source", "prerouting", -300);
    add_local_neighbors(plan, indices, &mut rule);
    add_source_authority_rules(plan, indices, &mut rule);
    add_peer_sources(plan, indices, &mut rule);
    for name in &plan.interfaces[0].scope.routing.local_source_devices {
        rule(vec![
            equal(meta("iif"), json!(indices[name])),
            json!({"drop":null}),
        ]);
    }
}

fn add_local_neighbors(
    plan: &LinuxWireguardPlan,
    indices: &Indices,
    rule: &mut impl FnMut(Vec<Value>),
) {
    for name in &plan.interfaces[0].scope.routing.local_source_devices {
        if plan.packet_bridge_name() == Some(name.as_str()) {
            continue;
        }
        for prefix in ["fe80::/10", "::/128"] {
            source_neighbors(indices[name], prefix.parse().unwrap(), rule);
        }
    }
}

fn source_neighbors(index: u32, source: ipnetwork::IpNetwork, rule: &mut impl FnMut(Vec<Value>)) {
    let mut local = neighbor_rule("iif", index, Some(source));
    local.insert(
        local.len() - 1,
        equal(
            json!({"fib":{"result":"type","flags":["daddr"]}}),
            json!("local"),
        ),
    );
    rule(local);
    let mut multicast = neighbor_rule("iif", index, Some(source));
    multicast.splice(
        multicast.len() - 1..multicast.len() - 1,
        address_match("ff02::/16".parse().unwrap(), "daddr"),
    );
    rule(multicast);
}
fn add_peer_sources(
    plan: &LinuxWireguardPlan,
    indices: &Indices,
    rule: &mut impl FnMut(Vec<Value>),
) {
    for interface in &plan.interfaces {
        let index = indices[&interface.scope.device_name];
        for peer in &interface.peers {
            for prefix in &peer.allowed_ips {
                let mut allow = address_match(*prefix, "saddr");
                allow.extend([equal(meta("iif"), json!(index)), json!({"return":null})]);
                rule(allow);
            }
        }
        rule(vec![equal(meta("iif"), json!(index)), json!({"drop":null})]);
    }
}
fn add_source_authority_rules(
    plan: &LinuxWireguardPlan,
    indices: &Indices,
    rule: &mut impl FnMut(Vec<Value>),
) {
    let mut sources = plan.interfaces[0].scope.routing.source_routes.clone();
    sources.sort_by_key(|r| std::cmp::Reverse(r.prefix.prefix()));
    for source in sources {
        let name = source.device_name.as_str();
        let index = indices[name];
        if source.prefix.prefix() == 0 && plan.packet_bridge_name() == Some(name) {
            add_bridge_default_return_rules(plan, name, source.prefix.is_ipv4(), index, rule);
            continue;
        }
        let mut allow = address_match(source.prefix, "saddr");
        allow.extend([equal(meta("iif"), json!(index)), json!({"return":null})]);
        rule(allow);
        let mut deny = address_match(source.prefix, "saddr");
        deny.push(json!({"drop":null}));
        rule(deny);
    }
}

fn add_bridge_default_return_rules(
    plan: &LinuxWireguardPlan,
    bridge: &str,
    ipv4: bool,
    bridge_index: u32,
    rule: &mut impl FnMut(Vec<Value>),
) {
    for site in plan.interfaces[0].scope.bridge_return_sites(bridge, ipv4) {
        let mut allow = address_match(site, "daddr");
        allow.extend([
            equal(meta("iif"), json!(bridge_index)),
            json!({"return":null}),
        ]);
        rule(allow);
    }
}

fn neighbor_kinds(source: Option<ipnetwork::IpNetwork>) -> Value {
    if source.is_some_and(|p| p.ip().is_unspecified()) {
        json!("nd-neighbor-solicit")
    } else {
        json!({"set":["nd-neighbor-solicit","nd-neighbor-advert"]})
    }
}
fn neighbor_rule(direction: &str, index: u32, source: Option<ipnetwork::IpNetwork>) -> Vec<Value> {
    let kinds = neighbor_kinds(source);
    let mut expr = vec![
        equal(meta("nfproto"), json!("ipv6")),
        equal(meta(direction), json!(index)),
        equal(meta("l4proto"), json!("ipv6-icmp")),
        equal(
            json!({"payload":{"protocol":"ip6","field":"hoplimit"}}),
            json!(255),
        ),
        equal(
            json!({"payload":{"protocol":"icmpv6","field":"type"}}),
            kinds,
        ),
    ];
    if let Some(prefix) = source {
        expr.extend(address_match(prefix, "saddr"));
    }
    expr.push(json!({"return":null}));
    expr
}

fn add_outer_rules(
    plan: &LinuxWireguardPlan,
    indices: &Indices,
    rule: &mut impl FnMut(Vec<Value>),
) {
    for interface in &plan.interfaces {
        add_interface_rules(interface, indices, rule);
    }
}
fn add_interface_rules(
    interface: &crate::config::linux_wireguard::LinuxWireguardInterfacePlan,
    indices: &Indices,
    rule: &mut impl FnMut(Vec<Value>),
) {
    let scope = &interface.scope;
    for route in &scope.underlay_routes {
        let mut expr = address_match(route.prefix, "daddr");
        expr.extend([
            equal(meta("mark"), json!(scope.underlay_mark)),
            equal(meta("oif"), json!(indices[&scope.underlay_device])),
            equal(meta("l4proto"), json!("udp")),
            equal(
                json!({"payload":{"protocol":"udp","field":"sport"}}),
                json!(scope.listen_port),
            ),
            json!({"return":null}),
        ]);
        rule(expr);
    }
    rule(vec![
        equal(meta("mark"), json!(scope.underlay_mark)),
        json!({"drop":null}),
    ]);
}
fn add_neighbor_rules(
    plan: &LinuxWireguardPlan,
    indices: &Indices,
    rule: &mut impl FnMut(Vec<Value>),
) {
    for (name, index) in indices {
        if plan.interfaces.iter().any(|i| i.scope.device_name == *name) {
            continue;
        }
        let mut expr = neighbor_rule("oif", *index, None);
        expr.insert(0, equal(meta("iif"), json!(0)));
        rule(expr);
    }
}
fn add_route_rules(
    plan: &LinuxWireguardPlan,
    indices: &Indices,
    rule: &mut impl FnMut(Vec<Value>),
) {
    let mut routes = plan.interfaces[0].scope.routing.protected_routes.clone();
    routes.sort_by_key(|r| std::cmp::Reverse(r.prefix.prefix()));
    for route in routes {
        let mut allow = address_match(route.prefix, "daddr");
        if route.output_only {
            allow.push(equal(meta("iif"), json!(0)));
        }
        allow.extend([
            equal(meta("oif"), json!(indices[&route.device_name])),
            json!({"return":null}),
        ]);
        rule(allow);
        let mut deny = address_match(route.prefix, "daddr");
        deny.push(json!({"drop":null}));
        rule(deny);
    }
}

pub(super) fn fence_policy(plan: &LinuxWireguardPlan, table: &str, indices: &Indices) -> Value {
    let mut commands = vec![json!({"create":{"table":{"family":"inet","name":table}}})];
    for (chain, hook, priority) in [
        ("source", "prerouting", -301),
        ("output", "output", -11),
        ("forward", "forward", -11),
        ("egress", "postrouting", 301),
    ] {
        let mut rule = chain_rules(&mut commands, table, chain, hook, priority);
        add_fence_rules(plan, indices, chain, &mut rule);
    }
    json!({"nftables":commands})
}
fn add_fence_rules(
    plan: &LinuxWireguardPlan,
    indices: &Indices,
    chain: &str,
    rule: &mut impl FnMut(Vec<Value>),
) {
    let direction = if chain == "source" { "iif" } else { "oif" };
    for interface in &plan.interfaces {
        let index = indices[&interface.scope.device_name];
        rule(vec![
            equal(meta(direction), json!(index)),
            json!({"drop":null}),
        ]);
    }
    if chain == "source" {
        return;
    }
    rule(vec![
        equal(meta("oifname"), json!("lo")),
        json!({"return":null}),
    ]);
    for route in &plan.interfaces[0].scope.routing.protected_routes {
        let mut deny = address_match(route.prefix, "daddr");
        deny.push(json!({"drop":null}));
        rule(deny);
    }
}
