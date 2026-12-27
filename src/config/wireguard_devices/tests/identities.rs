use super::*;
use crate::dns::{DnsRegistry, build_dns_registry, build_dns_registry_reusing};

fn server_id(config: Value) -> String {
    validate(json!([config]))
        .unwrap()
        .wireguard_endpoints
        .remove(0)
        .id
}

fn assert_unnamed_identity(original: &str) {
    let mut unnamed = server();
    unnamed["protocol"]["wireguard_name"] = json!("");
    let mut equivalent_key = [41; 32];
    equivalent_key[0] ^= 7;
    equivalent_key[31] ^= 128;
    use base64::Engine;
    unnamed["protocol"]["private_key"] =
        json!(base64::engine::general_purpose::STANDARD.encode(equivalent_key));
    assert_eq!(server_id(unnamed), original);
    let mut blank = server();
    blank["protocol"]["wireguard_name"] = Value::Null;
    assert_eq!(server_id(blank), original);
}

#[test]
fn server_names_and_public_keys_have_separate_stable_identities() {
    let original = server_id(server());
    assert!(original.starts_with("server:key:"));
    assert_unnamed_identity(&original);
    let mut named = server();
    named["address"] = json!("[::]:51821");
    named["protocol"]["wireguard_name"] = json!(original.strip_prefix("server:key:").unwrap());
    let validated = validate(json!([server(), named.clone()])).unwrap();
    assert_ne!(
        validated.wireguard_endpoints[0].id,
        validated.wireguard_endpoints[1].id
    );
    let expected = validated.wireguard_endpoints[1].id.clone();
    named["protocol"]["private_key"] = json!(key(44));
    assert_stable_identity(named, &expected);
}

fn assert_stable_identity(named: Value, expected: &str) {
    let protocol: ServerProxyConfig = serde_json::from_str(&named["protocol"].to_string()).unwrap();
    let roundtrip = serde_json::to_string(&protocol).unwrap();
    let ServerProxyConfig::Wireguard(protocol) = serde_json::from_str(&roundtrip).unwrap() else {
        panic!("expected WireGuard protocol");
    };
    assert_eq!(protocol.server_id(), expected);
    let validated = validate(json!([named])).unwrap();
    assert_eq!(validated.wireguard_endpoints[0].id, expected);
}

fn inline_group(device: &WireguardDeviceConfig) -> String {
    let inbound = device.inbound.as_ref().unwrap();
    let group = inbound.dns.as_ref().unwrap().resolved_group().unwrap();
    assert_eq!(group, format!("__inline_fake_dns:wireguard:{}", device.id));
    group.to_owned()
}

fn private_server_id(mut config: Value, fake_ip: bool) -> String {
    config["dns"] = json!({"fake_ip": fake_ip});
    let validated = validate(json!([config])).unwrap();
    let device = &validated.wireguard_endpoints[0];
    inline_group(device);
    device.id.clone()
}

#[test]
fn server_identities_cannot_turn_private_dns_references_into_urls() {
    let mut identities = HashSet::new();
    for name in [
        "region://gateway",
        "//edge",
        "/",
        "%2F",
        "gateway",
        "Gateway",
    ] {
        for fake_ip in [false, true] {
            let mut config = server();
            config["protocol"]["wireguard_name"] = json!(name);
            let id = private_server_id(config, fake_ip);
            assert!(!id.contains('/'));
            if fake_ip {
                assert!(identities.insert(id));
            }
        }
    }
    assert_private_key_identity();
}

fn assert_private_key_identity() {
    for fake_ip in [false, true] {
        let mut config = server();
        config["protocol"]["private_key"] = json!("CCUAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        assert_eq!(
            private_server_id(config, fake_ip),
            "server:key:__326N9SoT-V7q8es5GvY-Pop9oC_6MG7LMYJCNWgTs"
        );
    }
}

fn duplicate_servers(name: Option<&str>, fake_ip: Option<bool>) -> Value {
    let mut first = server();
    if let Some(name) = name {
        first["protocol"]["wireguard_name"] = json!(name);
    }
    if let Some(fake_ip) = fake_ip {
        first["dns"] = json!({"fake_ip":fake_ip});
    }
    let mut second = first.clone();
    second["address"] = json!("[::]:51821");
    if name == Some("gateway") {
        second["protocol"]["private_key"] = json!(key(44));
    }
    json!([first, second])
}

fn assert_duplicate(name: Option<&str>, fake_ip: Option<bool>) {
    let error = validate(duplicate_servers(name, fake_ip)).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert!(
        error
            .to_string()
            .contains("duplicate WireGuard server identity"),
        "{error}"
    );
    assert!(!error.to_string().contains(&key(41)));
}

#[test]
fn duplicate_server_identities_reject_with_or_without_fake_dns() {
    for name in [None, Some(""), Some("gateway")] {
        for fake_ip in [None, Some(false), Some(true)] {
            assert_duplicate(name, fake_ip);
        }
    }
    let mut second = server();
    second["protocol"]["wireguard_name"] = json!("other");
    let error = validate(json!([server(), second])).err().unwrap();
    assert!(
        error
            .to_string()
            .contains("duplicate WireGuard server listen address"),
        "{error}"
    );
}

fn named_servers() -> [Value; 2] {
    let mut first = server();
    first["protocol"]["wireguard_name"] = json!("first");
    first["dns"] = json!({"fake_ip":true});
    let mut second = first.clone();
    second["address"] = json!("[::]:51821");
    second["protocol"]["wireguard_name"] = json!("second");
    [first, second]
}

type Mapping = (String, &'static str, std::net::IpAddr);

fn allocate(registry: &DnsRegistry, group_names: &[String]) -> Vec<Mapping> {
    let mut mappings = Vec::new();
    for (group, hostname) in group_names.iter().zip(["first.example", "second.example"]) {
        let context = registry
            .get_by_name(group)
            .unwrap()
            .fake_dns_context()
            .unwrap();
        mappings.push((
            group.clone(),
            hostname,
            context.allocate(hostname, false).unwrap(),
        ));
    }
    mappings
}

fn assert_mappings(next: &DnsRegistry, mappings: &[Mapping], enabled: bool) {
    for (group, hostname, ip) in mappings {
        let context = next.get_by_name(group).unwrap().fake_dns_context();
        if enabled {
            assert_eq!(
                context.unwrap().restore(*ip).unwrap().as_deref(),
                Some(*hostname)
            );
        } else {
            assert!(context.is_none());
        }
    }
}

fn check_groups(validated: &ValidatedConfigs, group_names: &[String]) {
    let endpoints = &validated.wireguard_endpoints;
    assert!(endpoints.iter().any(|device| device.inbound.is_none()));
    for device in endpoints.iter().filter(|device| device.inbound.is_some()) {
        let index = match device.listen.unwrap().port() {
            51820 => 0,
            51821 => 1,
            port => panic!("unexpected server port {port}"),
        };
        assert_eq!(inline_group(device), group_names[index]);
    }
}

fn reordered(mut first: Value, mut second: Value, enabled: bool) -> ValidatedConfigs {
    first["protocol"]["private_key"] = json!(key(44));
    first["dns"]["fake_ip"] = json!(enabled);
    second["dns"]["fake_ip"] = json!(enabled);
    let mut configs = copies(client());
    configs.as_array_mut().unwrap().extend([second, first]);
    validate(configs).unwrap()
}

async fn rebuild(
    validated: ValidatedConfigs,
    registry: &DnsRegistry,
    resources: &std::sync::Arc<crate::resources::ResourceScope>,
) -> DnsRegistry {
    build_dns_registry_reusing(
        validated.dns_groups,
        resources.limits(),
        Some(registry),
        resources,
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn server_private_dns_ownership_survives_reordering_clients_and_key_rotation() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let [first, second] = named_servers();
    let initial = validate(json!([first, second])).unwrap();
    let groups = initial
        .wireguard_endpoints
        .iter()
        .map(inline_group)
        .collect::<Vec<_>>();
    let mut registry = build_dns_registry(initial.dns_groups, &resources)
        .await
        .unwrap();
    let mappings = allocate(&registry, &groups);
    for enabled in [true, false, true] {
        let validated = reordered(first.clone(), second.clone(), enabled);
        check_groups(&validated, &groups);
        registry = rebuild(validated, &registry, &resources).await;
        assert_mappings(&registry, &mappings, enabled);
    }
}
