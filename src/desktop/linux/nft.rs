use ipnetwork::IpNetwork;
use serde_json::{Value, json};

use super::spec::Spec;

fn meta(key: &str) -> Value {
    json!({"meta": {"key": key}})
}

fn ct(key: &str) -> Value {
    json!({"ct": {"key": key}})
}

fn payload(protocol: &str, field: &str) -> Value {
    json!({"payload": {"protocol": protocol, "field": field}})
}

fn masked(value: Value, mask: u32) -> Value {
    json!({"&": [value, mask]})
}

fn matches(left: Value, op: &str, right: Value) -> Value {
    json!({"match": {"left": left, "op": op, "right": right}})
}

fn mark(key: Value, mask: u32, value: u32) -> Value {
    json!({"mangle": {"key": key.clone(), "value": {"|": [masked(key, !(mask & !value)), value]}}})
}

fn prefixes(networks: &[IpNetwork], ipv6: bool) -> Vec<Value> {
    let mut networks: Vec<_> = networks
        .iter()
        .copied()
        .filter(|n| n.is_ipv6() == ipv6)
        .collect();
    networks.sort_by_key(|n| (n.prefix(), n.network()));
    let mut unique: Vec<IpNetwork> = Vec::new();
    for network in networks {
        if !unique
            .iter()
            .any(|existing| existing.contains(network.network()))
        {
            unique.push(network);
        }
    }
    unique.into_iter().map(prefix).collect()
}
fn prefix(network: IpNetwork) -> Value {
    json!({"prefix": {
        "addr": network.network().to_string(),
        "len": network.prefix()
    }})
}

pub(super) struct Table<'a> {
    pub name: &'a str,
    pub owner: &'a str,
}
pub(super) fn install(
    spec: &Spec,
    Table { name: table, owner }: Table<'_>,
    on_link: &[IpNetwork],
    redirect: [Option<u16>; 2],
    active: bool,
) -> Value {
    let mut commands = vec![json!({"create": {"table": {"family": "inet", "name": table}}})];
    add_chains(&mut commands, table);
    add_prefix_sets(&mut commands, table, spec, on_link);
    let mut rule = |chain: &str, label: &str, expressions: Vec<Value>| {
        commands.push(json!({"add": {"rule": {
            "family": "inet", "table": table, "chain": chain,
            "expr": expressions, "comment": format!("{owner}:{label}")
        }}}));
    };
    rules::add_rules(spec, redirect, &mut rule);
    if !active {
        quiesce(&mut commands, spec, table, owner);
    }
    json!({"nftables": commands})
}
fn quiesce(commands: &mut Vec<Value>, spec: &Spec, table: &str, owner: &str) {
    for chain in ["output", "redirect", "prerouting", "egress"] {
        commands.push(json!({"flush": {"chain": {
            "family": "inet", "table": table, "name": chain
        }}}));
    }
    commands.push(json!({"add": {"rule": {
        "family": "inet", "table": table, "chain": "egress",
        "expr": drop_tun_egress(spec), "comment": format!("{owner}:uncaptured-egress")
    }}}));
}

fn add_chains(commands: &mut Vec<Value>, table: &str) {
    for (name, hook) in [
        ("output", Some(("route", "output", -150))),
        ("select", None),
        ("capture", None),
        ("redirect", Some(("nat", "output", -100))),
        ("guard", Some(("filter", "input", -10))),
        ("prerouting", Some(("filter", "prerouting", -175))),
        ("egress", Some(("filter", "postrouting", 0))),
    ] {
        let mut chain = json!({"family": "inet", "table": table, "name": name});
        if let Some((kind, hook, priority)) = hook {
            chain["type"] = json!(kind);
            chain["hook"] = json!(hook);
            chain["prio"] = json!(priority);
            chain["policy"] = json!("accept");
        }
        commands.push(json!({"add": {"chain": chain}}));
    }
}

fn add_prefix_sets(commands: &mut Vec<Value>, table: &str, spec: &Spec, on_link: &[IpNetwork]) {
    for (name, networks) in [
        ("include", spec.routes.as_slice()),
        ("exclude", spec.excludes.as_slice()),
        ("onlink", on_link),
    ] {
        for (ipv6, suffix, kind) in [(false, "4", "ipv4_addr"), (true, "6", "ipv6_addr")] {
            let mut set = json!({
                "family": "inet", "table": table, "name": format!("{name}{suffix}"),
                "type": kind, "flags": ["interval"]
            });
            let elements = prefixes(networks, ipv6);
            if !elements.is_empty() {
                set["elem"] = json!(elements);
            }
            commands.push(json!({"add": {"set": set}}));
        }
    }
}

mod rules;

fn drop_tun_egress(spec: &Spec) -> Vec<Value> {
    vec![
        matches(meta("oifname"), "==", json!(spec.name)),
        json!({"counter": null}),
        json!({"drop": null}),
    ]
}

pub(super) fn replace(table: &str, mut policy: Value) -> Value {
    policy["nftables"].as_array_mut().unwrap().insert(
        0,
        json!({"delete": {"table": {"family": "inet", "name": table}}}),
    );
    policy
}

#[cfg(feature = "flow-stack")]
pub(super) fn update_onlink(table: &str, networks: &[IpNetwork]) -> Value {
    let mut commands = Vec::new();
    for (ipv6, name) in [(false, "onlink4"), (true, "onlink6")] {
        commands.push(json!({"flush": {"set": {"family": "inet", "table": table, "name": name, "type": if ipv6 { "ipv6_addr" } else { "ipv4_addr" }}}}));
        let elements = prefixes(networks, ipv6);
        if !elements.is_empty() {
            commands.push(json!({"add": {"element": {"family": "inet", "table": table, "name": name, "elem": elements}}}));
        }
    }
    json!({"nftables": commands})
}

pub(super) fn remove(table: &str) -> Value {
    json!({"nftables": [{"delete": {"table": {"family": "inet", "name": table}}}]})
}
