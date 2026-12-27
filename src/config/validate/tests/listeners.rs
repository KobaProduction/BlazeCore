use super::*;

use crate::client_proxy_selector::ClientProxySelector;
use crate::resolver::Resolver;
use crate::resources::ResourceScope;
use crate::tcp::{
    tcp_client_handler_factory::create_tcp_client_handler,
    tcp_server_handler_factory::create_tcp_server_handler,
};
use serde_json::{Value, json};
use std::sync::Arc;

fn listeners() -> Vec<Config> {
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    serde_json::from_value(serde_json::json!([0, 3].map(|count| {
        serde_json::json!({
            "address": format!("127.0.0.1:{}", 8443 + count),
            "transport": "quic",
            "quic_settings": {
                "cert": certificate.cert.pem(),
                "key": certificate.signing_key.serialize_pem(),
                "num_endpoints": count
            },
            "protocol": {
                "type": "tuic",
                "uuid": "550e8400-e29b-41d4-a716-446655440000",
                "password": "test"
            }
        })
    })))
    .unwrap()
}

fn counts(validated: ValidatedConfigs) -> Vec<usize> {
    validated
        .configs
        .into_iter()
        .map(|config| {
            let ResolvedConfig::Server(server) = config else {
                panic!("expected a QUIC server");
            };
            server.quic_settings.unwrap().num_endpoints
        })
        .collect::<Vec<_>>()
}
#[test]
fn quic_listener_defaults_use_each_runtime_worker_count() {
    let configs = listeners();
    assert_eq!(
        counts(create_server_configs(configs.clone()).unwrap()),
        [1, 3]
    );
    for workers in [2, 5] {
        let validated = create_server_configs_with_memory(
            configs.clone(),
            None,
            false,
            WorkerCount::new(workers),
            &Dialer::Native,
        )
        .unwrap();
        assert_eq!(counts(validated), [workers, 3]);
    }
}

type Case = (Value, Option<&'static str>);
type Outcome = (Value, std::io::Result<()>);

fn allowed() -> [Case; 4] {
    [
        (json!({}), None),
        (json!({"max_early_data": 0}), None),
        (
            json!({"max_early_data": 32, "matching_path": "/ws", "matching_headers": {"Host": "example.test"}}),
            None,
        ),
        (
            json!({"max_early_data": 32, "early_data_header_name": "X-Early", "matching_headers": {"Host": "example.test"}}),
            None,
        ),
    ]
}
fn limits(server: bool) -> [Case; 3] {
    let missing = if server {
        "WebSocket path early data requires matching_path"
    } else {
        "WebSocket early data requires matching_headers.Host"
    };
    [
        (
            json!({"early_data_header_name": "X-Early"}),
            Some("early_data_header_name requires max_early_data > 0"),
        ),
        (json!({"max_early_data":32}), Some(missing)),
        (
            json!({"max_early_data": 4096, "matching_path": "/ws"}),
            Some("WebSocket early data limit exceeds HTTP line budget"),
        ),
    ]
}
fn headers(server: bool) -> [Case; 3] {
    [
        (
            json!({"max_early_data": 32, "early_data_header_name": "Host"}),
            Some("reserved WebSocket early data header"),
        ),
        (
            json!({"max_early_data": 32, "early_data_header_name": "X-Early", "matching_headers": {"x-EARLY": "YQ"}}),
            Some("duplicate or conflicting WebSocket header"),
        ),
        (
            json!({"max_early_data": 32, "early_data_header_name": "X-Early", "matching_headers": {"Host": "example.test", "Connection": "Upgrade"}}),
            if server {
                None
            } else {
                Some("matching_headers conflicts with WebSocket handshake")
            },
        ),
    ]
}

struct Handlers {
    resources: Arc<ResourceScope>,
    resolver: Arc<dyn Resolver>,
    selector: Arc<ClientProxySelector>,
}
impl Handlers {
    fn new() -> Self {
        let resources = crate::resources::test_support::new_scope(Default::default());
        let resolver: Arc<dyn crate::resolver::Resolver> =
            Arc::new(crate::resolver::NativeResolver::new());
        let selector = Arc::new(crate::client_proxy_selector::ClientProxySelector::new(
            vec![],
        ));
        Self {
            resources,
            resolver,
            selector,
        }
    }
    fn server(&self, mut protocol: Value) -> Outcome {
        protocol["protocol"] = json!({"type":"forward","targets":"127.0.0.1:80"});
        let protocol = json!({"type": "ws", "targets": [
            {"matching_path": "/other", "protocol": {"type": "forward", "targets": "127.0.0.1:81"}},
            protocol
        ]});
        let handler = create_tcp_server_handler(
            crate::config::test_support::from_json(protocol.clone()).unwrap(),
            &self.selector,
            &self.resolver,
            None,
            &self.resources,
        );
        (
            json!([{"address": "0.0.0.0:1080", "protocol": protocol}]),
            handler.map(|_| ()),
        )
    }
    fn client(&self, mut protocol: Value) -> Outcome {
        protocol["protocol"] = json!({"type":"portforward"});
        protocol["type"] = "ws".into();
        let handler = create_tcp_client_handler(
            crate::config::test_support::from_json(protocol.clone()).unwrap(),
            &crate::address::NetLocation::from_str("127.0.0.1:443", None).unwrap(),
            self.resolver.clone(),
        );
        (
            json!([{"address": "0.0.0.0:1080", "protocol": {"type": "socks"}, "rules": [{
                "masks": "0.0.0.0/0", "action": "allow", "client_chain": {
                    "address": "127.0.0.1:443", "protocol": {"type": "tls", "verify": false, "protocol": protocol}
                }
            }]}]),
            handler.map(|_| ()),
        )
    }
    fn check(&self, server: bool, (options, expected): Case) {
        let (config, factory_result) = if server {
            self.server(options.clone())
        } else {
            self.client(options.clone())
        };
        let yaml = serde_json::to_string(&config).unwrap();
        let configs = serde_json::from_str(&yaml).unwrap();
        let validated = create_server_configs(configs).map(|_| ());
        for (stage, result) in [("preparation", validated), ("factory", factory_result)] {
            let error = result.err().map(|e| e.to_string());
            assert_eq!(
                error.as_deref(),
                expected,
                "{stage}, server={server}, options={options}"
            );
        }
    }
}

#[test]
fn websocket_early_data_validation_reaches_clients_and_every_server_target() {
    let handlers = Handlers::new();
    for server in [false, true] {
        let cases = allowed()
            .into_iter()
            .chain(limits(server))
            .chain(headers(server));
        for case in cases {
            handlers.check(server, case);
        }
    }
}
