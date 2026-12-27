use super::*;
use serde_json::json;

#[test]
fn xhttp_rejects_masks_inside_security_and_logical_sessions() {
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let mask = |protocol| json!({"type":"sudoku_mask","protocol":protocol});
    let xhttp = json!({"type":"xhttp","protocol":{"type":"socks"}});
    for protocol in [
        json!({"type":"tls","protocol":mask(xhttp.clone())}),
        json!({"type":"reality","public_key":"unused","protocol":mask(xhttp)}),
        json!({"type":"xhttp","protocol":mask(json!({"type":"socks"}))}),
    ] {
        for protocol in [protocol.clone(), mask(protocol)] {
            check_mask(protocol, resolver.clone());
        }
    }
}
fn check_mask(protocol: serde_json::Value, resolver: Arc<dyn Resolver>) {
    let config = crate::config::test_support::from_json(json!({
        "address":"localhost:443","protocol":protocol
    }))
    .unwrap();
    let error = build(
        &config,
        resolver.clone(),
        &crate::resources::test_support::new_scope(Default::default()),
    )
    .unwrap_err();
    assert!(
        error.to_string().contains("outermost protocol layer"),
        "{error}"
    );
}
#[test]
fn ipv6_literal_endpoints_do_not_require_a_host_override() {
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    for transport in ["tcp", "quic"] {
        let config = crate::config::test_support::from_json(json!({
            "address": "[::1]:443",
            "transport": transport,
            "protocol": {"type": "xhttp", "protocol": {"type": "socks"}}
        }))
        .unwrap();
        assert!(
            build(
                &config,
                resolver.clone(),
                &crate::resources::test_support::new_scope(Default::default())
            )
            .unwrap()
            .is_some()
        );
    }
}

#[test]
fn split_modes_require_two_effective_lanes_after_auto_resolution() {
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let public_key =
        base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, [1; 32]);
    for carrier in [
        "plain-auto",
        "h1",
        "h2",
        "h3",
        "tls-auto",
        "tls-h1",
        "reality",
    ] {
        check_modes(carrier, &resolver, &public_key);
    }
}
fn check_modes(carrier: &str, resolver: &Arc<dyn Resolver>, public_key: &str) {
    for mode in ["auto", "packet-up", "stream-up", "stream-one"] {
        for limits in [(1, 1, 1), (2, 1, 1), (1, 2, 1), (1, 1, 2)] {
            let case = SplitCase {
                carrier,
                mode,
                limits,
            };
            case.check(resolver, public_key);
        }
    }
}
struct SplitCase<'a> {
    carrier: &'a str,
    mode: &'a str,
    limits: (usize, usize, usize),
}
impl SplitCase<'_> {
    fn protocol(&self, public_key: &str) -> serde_json::Value {
        let Self {
            carrier,
            mode,
            limits: (connections, h1_connections, requests),
        } = *self;
        let version = match carrier {
            "h1" | "h2" | "h3" => carrier,
            _ => "auto",
        };
        let protocol = json!({
            "type": "xhttp", "mode": mode, "http_version": version,
            "pool": {"max_connections": connections, "max_h1_connections": h1_connections},
            "limits": {"max_requests_per_connection": requests},
            "protocol": {"type": "socks"}
        });
        wrap(carrier, protocol, public_key)
    }
}
fn wrap(carrier: &str, protocol: serde_json::Value, public_key: &str) -> serde_json::Value {
    match carrier {
        "tls-auto" => json!({"type": "tls", "protocol": protocol}),
        "tls-h1" => {
            json!({"type": "tls", "alpn_protocols": ["http/1.1"], "protocol": protocol})
        }
        "reality" => {
            json!({"type": "reality", "public_key": public_key, "protocol": protocol})
        }
        _ => protocol,
    }
}
impl SplitCase<'_> {
    fn check(&self, resolver: &Arc<dyn Resolver>, public_key: &str) {
        let carrier = self.carrier;
        let protocol = self.protocol(public_key);
        let mut config = crate::config::test_support::from_json(json!({
            "address": "localhost:443",
            "transport": if carrier == "h3" { "quic" } else { "tcp" },
            "protocol": protocol
        }))
        .unwrap();
        for stream_limit in [None, Some(1), Some(2)] {
            self.check_capacity(&mut config, resolver, stream_limit);
        }
    }
    fn enough(&self, stream_limit: Option<usize>) -> bool {
        let Self {
            carrier,
            mode,
            limits: (connections, h1_connections, requests),
        } = *self;
        let single = mode == "stream-one" || (mode == "auto" && carrier == "reality");
        let capacity = if matches!(carrier, "plain-auto" | "h1" | "tls-h1") {
            h1_connections
        } else {
            connections * requests.min(stream_limit.unwrap_or(requests))
        };
        single || capacity >= 2
    }
    fn check_capacity(
        &self,
        config: &mut ResolvedClientConfig,
        resolver: &Arc<dyn Resolver>,
        stream_limit: Option<usize>,
    ) {
        let Self {
            carrier,
            mode,
            limits: (connections, h1_connections, requests),
        } = *self;
        let global_limits = GlobalLimits {
            max_streams_per_connection: stream_limit,
            ..Default::default()
        };
        let result = build_split(config, resolver.clone(), global_limits);
        assert_eq!(
            result.is_ok(),
            self.enough(stream_limit),
            "carrier={carrier}, mode={mode}, pool=({connections}, {h1_connections}, {requests}), stream_limit={stream_limit:?}: {result:?}"
        );
        check_preflight(config, resolver.clone(), global_limits, result);
    }
}
fn build_split(
    config: &ResolvedClientConfig,
    resolver: Arc<dyn Resolver>,
    global_limits: GlobalLimits,
) -> io::Result<Option<ClientTransport>> {
    let resources = crate::resources::test_support::new_scope(global_limits);
    build_with_limits(
        config,
        resolver,
        global_limits,
        &ClientTransportFactory::new(
            &resources,
            WorkerCount::STANDALONE,
            &Arc::default(),
            &EgressSockets::Standalone,
        ),
    )
}
fn check_preflight(
    config: &mut ResolvedClientConfig,
    resolver: Arc<dyn Resolver>,
    global_limits: GlobalLimits,
    result: io::Result<Option<ClientTransport>>,
) {
    let diagnostic = |error: &io::Error| (error.kind(), error.to_string());
    assert_eq!(
        preflight(config, resolver, global_limits, &Dialer::Native)
            .as_ref()
            .err()
            .map(diagnostic),
        result.as_ref().err().map(diagnostic),
    );
    if let Err(error) = result {
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains("at least two request lanes"));
    }
}
#[test]
fn xhttp_rejects_invalid_wrappers_carriers_and_headers() {
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let inner = json!({"type":"xhttp","protocol":{"type":"vless","user_id":"550e8400-e29b-41d4-a716-446655440000"}});
    for protocol in [
        json!({"type":"xhttp","protocol":{"type":"direct"}}),
        json!({"type":"xhttp","protocol":inner}),
        json!({"type":"websocket","protocol":inner}),
        json!({"type":"tls","vision":true,"protocol":inner}),
        json!({"type":"xhttp","http_version":"h3","protocol":{"type":"socks"}}),
        json!({"type":"xhttp","headers":{"Connection":"keep-alive"},"protocol":{"type":"socks"}}),
        json!({"type":"xhttp","pool":{"max_h1_connections":usize::MAX},"protocol":{"type":"socks"}}),
    ] {
        let json = json!({"address":"localhost:443","protocol":protocol});
        reject_config(json, &resolver);
    }
    for alpn in [json!([]), json!(["h2"]), json!(["h3", "h2"])] {
        reject_config(
            json!({"address":"localhost:443","transport":"quic","quic_settings":{"alpn_protocols":alpn},"protocol":inner}),
            &resolver,
        );
    }
}
fn reject_config(json: serde_json::Value, resolver: &Arc<dyn Resolver>) {
    let config = crate::config::test_support::from_json(json).unwrap();
    assert!(
        build(
            &config,
            resolver.clone(),
            &crate::resources::test_support::new_scope(Default::default())
        )
        .is_err()
    );
}
