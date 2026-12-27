use super::*;
#[test]
fn guard_normalization_ignores_handles_but_preserves_hook_and_verdict() {
    let wanted = json!({"nftables":[{"chain":{"name":"egress","hook":"postrouting","prio":300}},{"rule":{"expr":[{"drop":null}]}}]});
    let mut actual = wanted.clone();
    actual["nftables"][0]["chain"]["handle"] = json!(2);
    assert_eq!(normalize(actual, &Default::default()).unwrap(), wanted);
    let mut drift = wanted.clone();
    drift["nftables"][0]["chain"]["prio"] = json!(-10);
    assert_ne!(normalize(drift, &Default::default()).unwrap(), wanted);
}
fn nd_policy() -> Value {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let source = json!({"protected_table":176,"local_routes":[{"device_name":"lan","prefix":"fd10::/64"}],"local_sources":[{"device_name":"lan","prefixes":["fd10::/64"]}],"interfaces":[{"role":"server","device_name":"native0","device_alias":"native-test","backend":"require_native","private_key":STANDARD.encode([1;32]),"listen_port":51820,"mtu":1408,"addresses":["fd88::1/128"],"routes":["fd20::/64"],"underlay_device":"wan","underlay_routes":[{"prefix":"192.0.2.0/24"}],"underlay_mark":16994,"underlay_table":177,"peers":[{"public_key":STANDARD.encode([2;32]),"allowed_ips":["fd20::/64"]}]}]});
    let plan = crate::config::linux_wireguard::compile(
        serde_json::from_value(source).unwrap(),
        Default::default(),
    )
    .unwrap();
    policy(
        &plan,
        "test",
        &Indices::from([("native0".into(), 2), ("wan".into(), 3), ("lan".into(), 4)]),
    )
}
fn nd_match(expression: &Value, source: std::net::IpAddr, kind: &str) -> bool {
    let m = &expression["match"];
    let left = &m["left"];
    let right = &m["right"];
    match (
        left["meta"]["key"].as_str(),
        left["payload"]["field"].as_str(),
    ) {
        (Some("iif"), _) => *right == 4,
        (Some("nfproto"), _) => *right == "ipv6",
        (Some("l4proto"), _) => *right == "ipv6-icmp",
        (_, Some("hoplimit")) => *right == 255,
        (_, Some("type")) => matches_kind(right, kind),
        (_, Some("saddr")) => matches_source(right, source),
        (_, Some("daddr")) => false, // This regression uses local unicast delivery.
        _ => left.get("fib").is_some() && *right == "local",
    }
}

fn matches_kind(right: &Value, kind: &str) -> bool {
    *right == kind
        || right["set"]
            .as_array()
            .is_some_and(|s| s.contains(&json!(kind)))
}
fn matches_source(right: &Value, source: std::net::IpAddr) -> bool {
    format!(
        "{}/{}",
        right["prefix"]["addr"].as_str().unwrap(),
        right["prefix"]["len"]
    )
    .parse::<ipnetwork::IpNetwork>()
    .unwrap()
    .contains(source)
}
fn nd_allowed(policy: &Value, source: &str, kind: &str) -> bool {
    let source = source.parse().unwrap();
    for entry in policy["nftables"].as_array().unwrap() {
        let rule = &entry["add"]["rule"];
        if rule["chain"] != "source" {
            continue;
        }
        let expr = rule["expr"].as_array().unwrap();
        if expr
            .iter()
            .filter(|e| e.get("match").is_some())
            .all(|e| nd_match(e, source, kind))
        {
            return expr.last().unwrap().get("return").is_some();
        }
    }
    true
}
#[test]
fn lan_neighbor_control_cannot_bypass_another_site_source_authority() {
    let policy = nd_policy();
    for kind in ["nd-neighbor-solicit", "nd-neighbor-advert"] {
        assert!(!nd_allowed(&policy, "fd20::99", kind));
        assert!(nd_allowed(&policy, "fd10::99", kind));
        assert!(nd_allowed(&policy, "fe80::99", kind));
    }
    assert!(nd_allowed(&policy, "::", "nd-neighbor-solicit"));
    assert!(!nd_allowed(&policy, "::", "nd-neighbor-advert"));
}
