use super::*;
use crate::config::ClientChainHop;
use crate::config::composition;
use crate::config::pem::convert_cert_paths;
use crate::dns::IpStrategy;

mod carriers;
mod certificates;
mod chains;
mod credentials;
mod dns_budget;
mod dns_chains;
mod dns_composition;
mod groups;
mod listeners;
mod masks;
mod protocols;
mod quic;
mod tun;

thread_local! {
    pub(super) static CLIENT_VALIDATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
async fn validate_configs_test(configs: Vec<Config>) -> std::io::Result<Vec<ResolvedConfig>> {
    let (converted_configs, _) = convert_cert_paths(configs).await?;
    let validated = create_server_configs(converted_configs)?;
    Ok(validated.configs)
}

#[cfg(all(target_os = "linux", not(feature = "flow-stack")))]
#[test]
fn reduced_linux_rejects_flow_tun_during_config_validation() {
    for profile in [
        serde_json::json!({"device_fd": 7}),
        serde_json::json!({"stack": "flow", "device_name": "bc-test", "auto_route": true}),
    ] {
        let config = serde_json::to_value(profile).unwrap();
        let configs = vec![serde_json::from_value(config).unwrap()];
        let error = create_server_configs(configs).err().unwrap();
        assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
        assert!(error.to_string().contains("flow-stack Cargo feature"));
    }
}

#[cfg(all(
    target_os = "linux",
    not(feature = "flow-stack"),
    feature = "wireguard"
))]
#[test]
fn reduced_linux_rejects_wireguard_flow_consumer_during_config_validation() {
    let client = crate::wireguard::test_support::client(51820)["client_chains"][0].clone();
    let config = serde_json::to_value(serde_json::json!({
        "address": "127.0.0.1:0",
        "protocol": {"type": "socks"},
        "rules": [{"masks": "0.0.0.0/0", "action": "allow", "client_chain": client}],
    }))
    .unwrap();
    let configs = vec![serde_json::from_value(config).unwrap()];
    let error = create_server_configs(configs).err().unwrap();
    assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
    assert!(error.to_string().contains("flow-stack Cargo feature"));
}

#[derive(Default)]
struct Fixture {
    clients: compiler::Groups,
    rules: inputs::RuleGroups,
    pems: NamedPems,
}
impl Fixture {
    fn bindings(&self) -> Bindings<'_> {
        Bindings {
            clients: &self.clients,
            rules: &self.rules,
            pems: &self.pems,
            limits: GlobalLimits::default(),
        }
    }
}
use serde_json::json;
fn validate(config: serde_json::Value) -> std::io::Result<()> {
    create_server_configs(serde_json::from_value(config).unwrap())
        .unwrap()
        .validate_ffi_support()
}
#[test]
fn ffi_group_support_preserves_selectors_and_controller_error_precedence() {
    validate(json!([{
        "client_group": "manual", "type": "selector", "client_proxies": ["direct"]
    }]))
    .unwrap();
    let automatic = json!({
        "client_group": "auto", "type": "url-test",
        "url": "http://192.0.2.2/", "client_proxies": ["direct"]
    });
    let error = validate(json!([automatic.clone()])).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
    assert_eq!(
        error.to_string(),
        "automatic probe groups require the process runtime and are not supported by FFI"
    );
    check_controller_error(automatic);
}
fn check_controller_error(automatic: serde_json::Value) {
    let error = validate(json!([
        automatic,
        {"clash_api_address": "127.0.0.1:0", "secret": "test"}
    ]))
    .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(
        error.to_string(),
        "Clash controller and cache configuration are not supported by the FFI lifecycle"
    );
}
