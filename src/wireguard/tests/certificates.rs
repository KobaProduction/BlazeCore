use super::*;
use serde_json::{Value, json};
fn tls_chain(directory: &tempfile::TempDir) -> Value {
    let cert_path = directory.path().join("client.crt");
    let key_path = directory.path().join("client.key");
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();
    serde_json::json!([{
        "address":"127.0.0.1:443", "protocol": {"type":"tls", "cert":cert_path, "key":key_path, "protocol":{"type":"vless", "user_id":"b85798ef-e9dc-46a4-9a87-8da4499d36d0"}}
    }])
}
async fn convert(config: &Value) -> ValidatedConfigs {
    let configs = serde_json::from_str(&serde_json::to_string(&config).unwrap()).unwrap();
    let (configs, count) = crate::config::convert_cert_paths(configs).await.unwrap();
    assert_eq!(count, 2);
    crate::config::create_server_configs(configs).unwrap()
}
async fn check_direct(base: &Value, chain: &Value) {
    for outer in [false, true] {
        let mut config = base.clone();
        if outer {
            config[1]["client_chains"][0]["protocol"]["peer_client_chain"] = chain.clone();
        } else {
            config[0]["rules"][0]["client_chain"] = chain.clone();
        }
        convert(&config).await;
    }
}
fn roots(nested: Value) -> [Value; 4] {
    let rule = json!({"masks": "0.0.0.0/0", "action": "allow", "client_chain": [nested]});
    let dns = json!({"url": "tcp://192.0.2.53", "client_chain": [nested]});
    #[cfg(windows)]
    let tun = json!({"device_name": "unused", "address": "192.0.2.180", "rules": [rule]});
    #[cfg(unix)]
    let tun = json!({"device_fd": 7, "rules": [rule]});
    [
        json!([
            {"dns_group": "tunnel", "dns_servers": [dns]},
            {"address": "0.0.0.0:1080", "protocol": {"type": "socks"}, "dns": {"servers": "tunnel"}},
        ]),
        json!([{"address": "0.0.0.0:1080", "protocol": {"type": "socks"}, "dns": {"servers": [dns]}}]),
        json!([tun]),
        json!([
                    {"rule_group": "tunnel", "rules": [rule]},
                    {"address": "0.0.0.0:1080", "protocol": {"type": "socks"}, "rules": "tunnel"},
        ]),
    ]
}
fn server(config: &Value, carrier: Value) -> Value {
    let mut server: Value = config[0].clone();
    server.as_object_mut().unwrap().remove("address");
    server["protocol"]["mtu"] = json!(1280);
    server["protocol"]["peers"][0]["endpoint"] = json!("127.0.0.1:10003");
    server["protocol"]["peers"][0]["persistent_keepalive"] = json!(1);
    server["protocol"]["peer_client_chain"] = json!([carrier]);
    json!([server])
}
#[tokio::test]
async fn wireguard_chains_load_client_certificate_paths_before_validation() {
    let directory = tempfile::tempdir().unwrap();
    let chain = tls_chain(&directory);
    let config: serde_json::Value = serde_json::from_str(&pair_config(10001)).unwrap();
    check_direct(&config, &chain).await;
    let mut carrier = config[1]["client_chains"][0].clone();
    carrier["address"] = json!("127.0.0.1:10002");
    carrier["protocol"]["peer_client_chain"] = chain;
    let mut nested = config[1]["client_chains"][0].clone();
    nested["protocol"]["mtu"] = json!(1280);
    nested["protocol"]["peer_client_chain"] = json!([carrier]);
    for root in roots(nested).into_iter().chain([server(&config, carrier)]) {
        assert_eq!(convert(&root).await.wireguard_endpoints.len(), 2);
    }
}
