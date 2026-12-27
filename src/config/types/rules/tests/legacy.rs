use super::*;
use serde_json::{Value, json};
#[test]
fn rule_and_standalone_action_share_legacy_chain_conversion() {
    for proxy_field in ["client_proxy", "client_proxies"] {
        for chain_field in ["client_chain", "client_chains"] {
            check_legacy_fields(proxy_field, chain_field);
            for standalone in [false, true] {
                let value =
                    json!({"override_address":"host:not-a-port", proxy_field:"a", chain_field:"b"});
                assert_eq!(
                    parse(value, standalone).unwrap_err(),
                    "invalid override_address 'host:not-a-port': expected format like 'host:port' or 'host'"
                );
            }
        }
    }
}

fn parse(value: Value, standalone: bool) -> Result<RuleActionConfig, String> {
    if standalone {
        serde_json::from_value(value).map_err(|error| error.to_string())
    } else {
        let mut value = value;
        value["masks"] = json!("0.0.0.0/0");
        serde_json::from_value::<RuleConfig>(value)
            .map(|rule| rule.action)
            .map_err(|error| error.to_string())
    }
}

fn check_legacy_fields(proxy_field: &str, chain_field: &str) {
    for (proxies, count) in [
        (json!(null), 0),
        (json!([]), 0),
        (json!("a"), 1),
        (json!(["a"]), 1),
        (json!(["a", "b"]), 2),
    ] {
        for (chains, has_chains) in chain_cases() {
            let value = json!({proxy_field:proxies,chain_field:chains});
            check_actions(value, count, has_chains);
        }
    }
}
fn chain_cases() -> [(Value, bool); 3] {
    [
        (json!(null), false),
        (json!([]), false),
        (json!(["c", "d"]), true),
    ]
}
fn check_actions(mut value: Value, count: usize, has_chains: bool) {
    for action in ["allow", "block"] {
        value["action"] = json!(action);
        for standalone in [false, true] {
            assert_legacy_chain_action(parse(value.clone(), standalone), action, count, has_chains);
        }
    }
}

fn assert_legacy_chain_action(
    result: Result<RuleActionConfig, String>,
    action: &str,
    proxy_count: usize,
    has_chains: bool,
) {
    if action == "block" {
        assert!(matches!(result.unwrap(), RuleActionConfig::Block));
        return;
    }
    if proxy_count > 0 && has_chains {
        assert_eq!(
            result.unwrap_err(),
            "cannot specify both 'client_proxies' and 'client_chains'/'client_chain' in the same rule. \
             'client_proxies' is deprecated - please use 'client_chains' instead."
        );
        return;
    }
    let RuleActionConfig::Allow { client_chains, .. } = result.unwrap() else {
        panic!("expected allow rule");
    };
    assert_hops(client_chains, proxy_count, has_chains);
}
fn assert_hops(client_chains: NoneOrSome<ClientChain>, proxy_count: usize, has_chains: bool) {
    if proxy_count == 0 && !has_chains {
        assert!(client_chains.is_unspecified());
        return;
    }
    let NoneOrSome::One(chain) = client_chains else {
        panic!("expected one chain");
    };
    let hops: Vec<_> = chain
        .hops
        .iter()
        .map(|hop| serde_json::to_value(hop).unwrap())
        .collect();
    let expected = match proxy_count {
        0 => vec![json!("c"), json!("d")],
        1 => vec![json!("a")],
        _ => vec![json!({"pool":["a", "b"]})],
    };
    assert_eq!(hops, expected);
}
