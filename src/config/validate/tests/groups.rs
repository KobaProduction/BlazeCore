use super::*;

use crate::config::types::{ClientConfigGroup, ClientGroupMember};

fn group(name: &str, dependencies: &[&str]) -> Config {
    let reference =
        |name: &str| ClientGroupMember::from(ConfigSelection::GroupName(name.to_owned()));
    let client_chains = match dependencies {
        [] => OneOrSome::One(ConfigSelection::Config(ClientConfig::default()).into()),
        [name] => OneOrSome::One(reference(name)),
        names => OneOrSome::Some(names.iter().map(|name| reference(name)).collect()),
    };
    Config::ClientConfigGroup(ClientConfigGroup {
        group_type: Default::default(),
        default: None,
        client_group: name.to_owned(),
        client_chains,
    })
}

#[tokio::test]
async fn test_validate_config_success() {
    use crate::config::types::groups::RuleConfigGroup;

    let configs = vec![
        Config::RuleConfigGroup(RuleConfigGroup {
            rule_group: "test-rules".to_string(),
            rules: OneOrSome::One(RuleConfig {
                criteria: Default::default(),
                action: RuleActionConfig::Allow {
                    override_address: None,
                    client_chains: NoneOrSome::One(ClientChain::default()),
                },
            }),
        }),
        group("test-group", &[]),
    ];

    assert!(validate_configs_test(configs).await.is_ok());
}

#[tokio::test]
async fn test_topological_sort_simple() {
    // group-b has no dependencies, group-a references group-b
    let configs = vec![group("group-a", &["group-b"]), group("group-b", &[])];

    assert!(validate_configs_test(configs).await.is_ok());
}

#[tokio::test]
async fn test_topological_sort_cycle_detected() {
    let configs = vec![
        group("group-a", &["group-b"]),
        group("group-b", &["group-a"]),
    ];

    let result = validate_configs_test(configs).await;
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(
        err.contains("Circular dependency"),
        "Error should mention circular dependency: {err}"
    );
}

#[tokio::test]
async fn test_topological_sort_unknown_group() {
    let configs = vec![group("group-a", &["nonexistent"])];

    let result = validate_configs_test(configs).await;
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(
        err.contains("unknown group") || err.contains("Unknown"),
        "Error should mention unknown group: {err}"
    );
}

#[tokio::test]
async fn test_topological_sort_diamond() {
    let configs = vec![
        group("group-d", &[]),
        group("group-c", &["group-d"]),
        group("group-b", &["group-d"]),
        group("group-a", &["group-b", "group-c"]),
    ];

    assert!(validate_configs_test(configs).await.is_ok());
}

#[tokio::test]
async fn test_nested_groups_resolve() {
    let configs = vec![
        group("us-proxies", &[]),
        group("eu-proxies", &[]),
        group("all-proxies", &["us-proxies", "eu-proxies"]),
    ];

    assert!(validate_configs_test(configs).await.is_ok());
}

#[tokio::test]
async fn test_empty_config() {
    let original: Vec<Config> = vec![];
    let yaml_str = serde_json::to_string(&original).expect("Failed to serialize");
    let deserialized: Vec<Config> = serde_json::from_str(&yaml_str).expect("Failed to deserialize");

    assert_eq!(deserialized.len(), 0);
    assert!(validate_configs_test(deserialized).await.is_ok());
}

#[tokio::test]
async fn test_named_pem_duplicate_names() {
    let configs = vec![
        Config::NamedPem(crate::config::types::NamedPem {
            pem: "duplicate-name".to_string(),
            source: PemSource::Data("pem1".to_string()),
        }),
        Config::NamedPem(crate::config::types::NamedPem {
            pem: "duplicate-name".to_string(),
            source: PemSource::Data("pem2".to_string()),
        }),
    ];

    let result = validate_configs_test(configs).await;
    assert!(result.is_err());
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("named pem already exists: duplicate-name")
    );
}
