use super::*;
use crate::config::DnsServerSpec;
use serde_json::{Value, json};

fn hops(chains: impl IntoIterator<Item = ClientChain>) -> Vec<Vec<Value>> {
    chains
        .into_iter()
        .map(|chain| {
            chain
                .hops
                .iter()
                .map(|hop| serde_json::to_value(hop).unwrap())
                .collect()
        })
        .collect()
}
#[test]
fn chain_aliases_share_route_group_and_dns_sequence_semantics() {
    for field in ["client_chain", "client_chains"] {
        for (value, lengths) in chain_cases() {
            for as_text in [false, true] {
                check_sequence(field, &value, &lengths, as_text);
            }
        }
    }
}
fn chain_cases() -> [(Value, Vec<usize>); 9] {
    let inline =
        json!({"name":"exit", "address":"proxy.invalid:1080", "protocol":{"type":"socks"}});
    [
        (json!("a"), vec![1]),
        (inline.clone(), vec![1]),
        (json!(["a", "b"]), vec![2]),
        (json!(["a", inline.clone()]), vec![2]),
        (json!({"chain":["a", "b"]}), vec![2]),
        (json!({"chain":[{"pool":["a", "b"]}, "c"]}), vec![2]),
        (json!([{"chain":["a"]}, {"chain":["b", "c"]}]), vec![1, 2]),
        (json!([["a"], ["b", "c"]]), vec![1, 2]),
        (json!(["a", {"chain":["b", "c"]}]), vec![1, 2]),
    ]
}

fn parse<T: serde::de::DeserializeOwned>(value: Value, as_text: bool) -> T {
    if as_text {
        serde_json::from_str(&serde_json::to_string(&value).unwrap()).unwrap()
    } else {
        serde_json::from_value(value).unwrap()
    }
}

fn check_sequence(field: &str, value: &Value, lengths: &[usize], as_text: bool) {
    let rule_value = json!({"masks":"0.0.0.0/0", field:value});
    let group_value = json!({"client_group":"out", field:value});
    let dns_value = json!({"url":"tcp://192.0.2.1", field:value});
    let rule: RuleConfig = parse(rule_value, as_text);
    let group: ClientConfigGroup = parse(group_value, as_text);
    let dns: DnsServerSpec = parse(dns_value, as_text);
    let RuleActionConfig::Allow { client_chains, .. } = rule.action else {
        panic!()
    };
    let expected = hops(client_chains.into_vec());
    assert_eq!(
        expected.iter().map(Vec::len).collect::<Vec<_>>(),
        lengths,
        "{field}: {value}"
    );
    assert_group_hops(group, &expected);
    assert_dns_hops(dns, &expected);
}
fn group_hops(group: &ClientConfigGroup) -> Vec<Vec<Value>> {
    hops(
        group
            .client_chains
            .iter()
            .cloned()
            .map(ClientGroupMember::into_chain),
    )
}
fn assert_group_hops(group: ClientConfigGroup, expected: &[Vec<Value>]) {
    assert_eq!(group_hops(&group), expected);
    let decoded: ClientConfigGroup =
        serde_json::from_value(serde_json::to_value(group).unwrap()).unwrap();
    assert_eq!(
        hops(
            decoded
                .client_chains
                .into_vec()
                .into_iter()
                .map(ClientGroupMember::into_chain)
        ),
        expected
    );
}
fn assert_dns_hops(dns: DnsServerSpec, expected: &[Vec<Value>]) {
    assert_eq!(hops(dns.client_chains().iter().cloned()), expected);
    let decoded: DnsServerSpec =
        serde_json::from_str(&serde_json::to_string(&dns).unwrap()).unwrap();
    assert_eq!(hops(decoded.client_chains().iter().cloned()), expected);
}

const FIELDS: [&str; 4] = [
    "client_chain",
    "client_chains",
    "client_proxy",
    "client_proxies",
];
#[test]
fn group_chain_fields_reject_duplicates_conflicts_and_empty_values() {
    for first in FIELDS {
        for second in FIELDS {
            let json = format!(r#"{{"client_group":"out","{first}":"a","{second}":"b"}}"#);
            assert!(
                serde_json::from_str::<ClientConfigGroup>(&json).is_err(),
                "{json}"
            );
        }
        for value in [json!(null), json!([]), json!({})] {
            assert!(
                serde_json::from_value::<ClientConfigGroup>(
                    json!({"client_group":"out", first:value})
                )
                .is_err()
            );
        }
    }
}

#[test]
fn owned_group_members_preserve_programmatic_chain_shapes() {
    let selection = ConfigSelection::Config(create_test_client_config());
    let single = ClientChainHop::Single(selection.clone());
    let pool = ClientChainHop::Pool(OneOrSome::Some(vec![selection.clone(), selection.clone()]));
    for hops in [
        OneOrSome::One(single.clone()),
        OneOrSome::Some(vec![single.clone()]),
        OneOrSome::One(pool.clone()),
        OneOrSome::Some(vec![pool, single]),
    ] {
        for name in [None, Some("named".to_owned())] {
            let chain = ClientChain { hops: hops.clone() };
            let expected = serde_json::to_value(&chain).unwrap();
            let actual = ClientGroupMember::Chain { name, chain }.into_chain();
            assert_eq!(serde_json::to_value(actual).unwrap(), expected);
        }
    }
    assert_single_hops(selection);
}
fn assert_single_hops(selection: ConfigSelection<ClientConfig>) {
    for selection in [selection, ConfigSelection::GroupName("group".into())] {
        let expected = serde_json::to_value(&selection).unwrap();
        let chain = ClientGroupMember::Client(selection).into_chain();
        let OneOrSome::One(ClientChainHop::Single(client)) = chain.hops else {
            panic!("client members must remain single hops")
        };
        assert_eq!(serde_json::to_value(client).unwrap(), expected);
    }
}
