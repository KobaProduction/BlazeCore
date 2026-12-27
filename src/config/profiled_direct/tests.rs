use super::*;
use crate::config::{ResolvedConfig, ValidatedConfigs, create_server_configs};
use blazecore_domain::anti_dpi::{
    DatagramStrategy, QuicRepeatBudget, RepeatCopies, Strategy, StreamStrategy, UdpProfiles,
};
use serde_json::{Value, json};

fn config() -> Vec<Value> {
    vec![
        json!({"global_settings": {
            "anti_dpi_profiles": {
                "split": {"strategy": "tcp_write_split", "first_write_bytes": 4}
            }
        }}),
        json!({
            "client_group": "protected",
            "anti_dpi": "split",
            "client_chain": {"protocol": {"type": "direct"}}
        }),
        json!({
            "address": "127.0.0.1:1080",
            "protocol": {"type": "socks"},
            "rules": [{"conditions": {"any_destination": true}, "client_chain": "protected"}]
        }),
    ]
}

fn transport_config() -> Vec<Value> {
    let mut configs = config();
    configs[0]["global_settings"]["anti_dpi_profiles"]["repeat"] =
        json!({"strategy": "quic_initial_repeat"});
    configs[1]["anti_dpi"] = json!({"tcp": "split", "udp": "repeat"});
    configs
}

fn mss_config() -> Vec<Value> {
    let mut configs = config();
    configs[1] = json!({
        "client_group": "protected",
        "client_chain": "direct",
        "max_segment_size": 536,
    });
    configs
}

fn validate(configs: Vec<Value>) -> io::Result<ValidatedConfigs> {
    create_server_configs(
        serde_json::from_value(Value::Array(configs))
            .map_err(|error| invalid(error.to_string()))?,
    )
}

fn rejects(configs: Vec<Value>, expected: &str) {
    let error = validate(configs).err().expect("invalid configuration");
    assert!(error.to_string().contains(expected), "{error}");
}

use crate::config::resolved::{ResolvedClientConfig, ResolvedRuleConfig, ResolvedServerConfig};
fn server(result: &ValidatedConfigs) -> &ResolvedServerConfig {
    let ResolvedConfig::Server(server) = &result.configs[0] else {
        panic!("expected server")
    };
    server
}
fn first_profile(result: &ValidatedConfigs) -> &AntiDpiProfileRef {
    let rule = server(result).rules.iter().next().unwrap();
    rule.criteria.anti_dpi.as_deref().unwrap()
}
fn direct_client(rule: &ResolvedRuleConfig) -> &ResolvedClientConfig {
    let crate::config::ResolvedRuleActionConfig::Allow { client_chains, .. } = &rule.action else {
        panic!("expected allow rule")
    };
    let chain = client_chains.iter().next().unwrap();
    let OneOrSome::One(HopPlan::Single(client)) = &chain.hops else {
        panic!("expected one Direct hop")
    };
    client
}
fn assert_roundtrip(configs: &[Value]) {
    let declaration: crate::config::Config = serde_json::from_value(configs[1].clone()).unwrap();
    assert_eq!(serde_json::to_value(declaration).unwrap(), configs[1]);
}
fn append_default_rule(configs: &mut [Value]) {
    configs[2]["rules"]
        .as_array_mut()
        .unwrap()
        .push(json!({"conditions": {"any_destination": true}}));
}
mod bindings;
mod hops;
mod inspection;
mod ipv4;
mod policies;
mod sockets;
mod tcp;
