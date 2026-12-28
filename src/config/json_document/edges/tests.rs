use super::super::{Batch, parse};
use super::*;
use crate::config::create_server_configs;
use serde_json::{Value, json};

fn server(listen: &str, protocol: Value) -> Value {
    json!({"listen":listen,"routing":"block-all","protocol":protocol})
}

fn router(name: &str) -> Value {
    json!({"type":"http_router","routes":[
        {"path_prefix":"/x","action":{"type":"forward","inbound":name}}
    ]})
}

fn passthrough(name: &str) -> Value {
    json!({"type":"tls","passthrough_targets":{"site.test":{"inbound":name}}})
}

fn document(edge: Value, backend: Value) -> Value {
    json!({"version":1,"inbounds":{
        "entry":server("127.0.0.1:8000", edge),
        "inner":server("127.0.0.1:8001", backend)
    }})
}

fn rejection(document: &Value, expected: &str) {
    let error = parse(&document.to_string()).unwrap_err();
    assert!(error.contains(expected), "{error}");
}

fn validate(document: &Value) -> std::io::Result<()> {
    create_server_configs(parse(&document.to_string()).unwrap()).map(|_| ())
}

#[test]
fn rejects_missing_wrong_type_and_ambiguous_destinations() {
    let leaf = json!({"type":"http_router"});
    rejection(
        &document(router("missing"), leaf.clone()),
        "expected_fixed_loopback",
    );
    rejection(
        &document(passthrough("inner"), leaf.clone()),
        "incompatible_router_target",
    );
    rejection(
        &document(router("inner"), passthrough("entry")),
        "incompatible_router_target",
    );
    let mut doc = document(router("inner"), leaf);
    for listen in ["127.0.0.1:8001", "127.0.0.1:8001-8009", "0.0.0.0:8001"] {
        doc["inbounds"]["alias"] = server(listen, json!({"type":"socks"}));
        rejection(&doc, "ambiguous_router_target");
    }
}

#[test]
fn rejects_non_loopback_dns_and_multiple_sockets() {
    let mut doc = document(router("inner"), json!({"type":"http_router"}));
    for listen in [
        "0.0.0.0:80",
        "[::]:80",
        "192.0.2.1:80",
        "localhost:80",
        "127.0.0.1:0",
        "[::1]:80-81",
    ] {
        doc["inbounds"]["inner"]["listen"] = json!(listen);
        rejection(&doc, "expected_fixed_loopback");
    }
    doc["inbounds"]["inner"]["listen"] = json!(["127.0.0.1:80", "[::1]:80"]);
    rejection(&doc, "expected_fixed_loopback");
    doc["inbounds"]["inner"]["listen"] = json!("127.0.0.1:80");
    doc["inbounds"]["inner"]["transport"] = json!("quic");
    rejection(&doc, "expected_fixed_loopback");
}

#[test]
fn rejects_router_cycles_including_self_references() {
    for pair in [
        (router("inner"), router("entry")),
        (passthrough("inner"), passthrough("entry")),
    ] {
        rejection(&document(pair.0, pair.1), "router_cycle");
    }
    rejection(
        &document(router("entry"), json!({"type":"http_router"})),
        "router_cycle",
    );
}

#[test]
fn proxy_protocol_requires_opt_in_at_both_ends_and_matching_trust() {
    let mut doc = document(router("inner"), json!({"type":"http_router"}));
    let entry = "/inbounds/entry/protocol/routes/0/action";
    doc.pointer_mut(entry).unwrap()["send_proxy_protocol"] = json!("v2");
    rejection(&doc, "proxy_protocol_mismatch");
    doc["inbounds"]["inner"]["tcp_settings"] =
        json!({"proxy_protocol":{"trusted_peers":["::1/128"]}});
    rejection(&doc, "untrusted_router_peer");
    doc["inbounds"]["inner"]["listen"] = json!("[::1]:8001");
    validate(&doc).unwrap();
    doc.pointer_mut(entry)
        .unwrap()
        .as_object_mut()
        .unwrap()
        .remove("send_proxy_protocol");
    rejection(&doc, "proxy_protocol_mismatch");
}

#[test]
fn cannot_supply_computed_address_or_route_through_arbitrary_wrappers() {
    let leaf = json!({"type":"http_router"});
    let mut doc = document(router("inner"), leaf.clone());
    doc["inbounds"]["entry"]["protocol"]["routes"][0]["action"]["address"] = json!("127.0.0.1:42");
    assert!(parse(&doc.to_string()).is_err());
    let ws = json!({"type":"websocket","targets":[{"protocol":leaf}]});
    let error = validate(&document(ws, leaf)).unwrap_err();
    assert!(error.to_string().contains("http_router"), "{error}");
}

#[test]
fn rejects_unbound_targets_outside_the_document_compiler() {
    for protocol in [router("missing"), passthrough("missing")] {
        let config: ServerConfig = serde_json::from_value(json!({
            "address":"127.0.0.1:8000", "protocol":protocol
        }))
        .unwrap();
        let error = create_server_configs(vec![Config::Server(config)])
            .err()
            .unwrap();
        assert!(error.to_string().contains("fixed loopback"), "{error}");
    }
}

#[test]
fn rejects_non_network_router_origins_and_nested_passthrough() {
    let edge = json!({"routing":"block-all","path":"edge.sock","protocol":{"type":"http_router"}});
    let doc = json!({"version":1,"inbounds":{"front":edge}});
    assert!(validate(&doc).is_err());
    let nested = json!({"type":"websocket","targets":[{"protocol":passthrough("inner")}]});
    let doc = document(
        nested,
        json!({"type":"tls","default_tls_target":terminating()}),
    );
    let error = validate(&doc).unwrap_err();
    assert!(error.to_string().contains("passthrough_targets"), "{error}");
}

fn terminating() -> Value {
    let cert = rcgen::generate_simple_self_signed(vec!["site.test".into()]).unwrap();
    json!({"cert":cert.cert.pem(),"key":cert.signing_key.serialize_pem(),"protocol":{"type":"http_router"}})
}

#[test]
fn passthrough_only_and_mixed_listeners_validate_and_reject_collisions() {
    let mut doc = document(
        passthrough("inner"),
        json!({"type":"tls","default_tls_target":terminating()}),
    );
    validate(&doc).unwrap();
    let tls = terminating();
    doc["inbounds"]["entry"]["protocol"]["default_tls_target"] = tls.clone();
    validate(&doc).unwrap();
    doc["inbounds"]["entry"]["protocol"]["tls_targets"] = json!({"SITE.TEST":tls});
    let error = validate(&doc).unwrap_err();
    assert!(error.to_string().contains("duplicated SNI"), "{error}");
}

#[test]
fn rejects_wildcard_sni_and_invalid_router_alpn() {
    let mut doc = document(
        passthrough("inner"),
        json!({"type":"tls","default_tls_target":terminating()}),
    );
    doc["inbounds"]["entry"]["protocol"]["passthrough_targets"] =
        json!({"*.test":{"inbound":"inner"}});
    assert!(validate(&doc).unwrap_err().to_string().contains("DNS name"));
    doc["inbounds"]["entry"]["protocol"] = passthrough("inner");
    doc["inbounds"]["inner"]["protocol"]["default_tls_target"]["alpn_protocols"] = json!(["h3"]);
    assert!(validate(&doc).unwrap_err().to_string().contains("ALPN"));
}

fn compiled_target(mut configs: Vec<Config>) -> Target {
    for config in &mut configs {
        if let Config::Server(server) = config
            && let Protocol::HttpRouter(router) = &mut server.protocol
            && let Some(target) = router.targets_mut().next()
        {
            return target.clone();
        }
    }
    panic!("expected a compiled forwarding target");
}

#[test]
fn resolves_after_merge_and_rebinds_replacement_without_serializing_socket() {
    let mut batch = Batch::default();
    let entry = server("127.0.0.1:8000", json!({"$use":"front"}));
    let first = json!({"version":1,"inbounds":{"entry":entry}});
    let inner = server("127.0.0.1:8001", json!({"type":"http_router"}));
    let second = json!({"version":1,"inbounds":{"inner":inner},"presets":{"front":{"body":router("inner")}}});
    batch.add(&first.to_string(), None).unwrap();
    batch.add(&second.to_string(), None).unwrap();
    let source = batch.resolve().unwrap();
    let target = compiled_target(source.compile().unwrap());
    assert_eq!(target.address.unwrap().port(), 8001);
    assert_eq!(
        serde_json::to_value(target).unwrap(),
        json!({"inbound":"inner"})
    );
    let mut next = source.document().clone();
    next["inbounds"]["inner"]["listen"] = json!("127.0.0.1:9001");
    let changed = source.replacement(next).unwrap();
    let target = compiled_target(changed.compile().unwrap());
    assert_eq!(target.address.unwrap().port(), 9001);
}

fn internal(edge: Value, protocol: Value) -> Value {
    let mut entry = server("127.0.0.1:8000", edge);
    entry["internal_inbounds"] = json!({"inner":{
        "routing":"allow-all-direct", "protocol":protocol, "sniff":true,
        "dns":{"servers":"udp://192.0.2.53"}
    }});
    json!({"version":1,"inbounds":{"entry":entry}})
}

fn xhttp() -> Value {
    json!({"type":"xhttp","path":"/x","protocol":{"type":"vless",
        "user_id":"12345678-1234-1234-1234-123456789abc"}})
}

const INTERNAL: &str = "/inbounds/entry/internal_inbounds/inner";

#[test]
fn direct_xhttp_has_child_policy_and_no_socket_or_proxy_header() {
    let doc = internal(router("inner"), xhttp());
    let configs = parse(&doc.to_string()).unwrap();
    let target = compiled_target(configs.clone());
    target.validate().unwrap();
    assert!(target.is_internal());
    assert!(target.address.is_none() && target.send_proxy_protocol.is_none());
    assert_eq!(
        serde_json::to_value(target).unwrap(),
        json!({"inbound":"inner"})
    );
    check_child_settings(configs);
}

fn inner_binding(configs: &mut [Config]) -> &mut BindLocation {
    configs
        .iter_mut()
        .find_map(|config| match config {
            Config::Server(server) if server.name.as_deref() == Some("inner") => {
                Some(&mut server.bind_location)
            }
            _ => None,
        })
        .unwrap()
}

#[test]
fn rebinding_same_route_replaces_the_previous_delivery_mode() {
    let mut configs = parse(&internal(router("inner"), xhttp()).to_string()).unwrap();
    let mut external = parse(&document(router("inner"), xhttp()).to_string()).unwrap();
    std::mem::swap(inner_binding(&mut configs), inner_binding(&mut external));
    resolve(&mut configs).unwrap();
    let socket = compiled_target(configs.clone());
    socket.validate().unwrap();
    assert!(!socket.is_internal());
    assert_eq!(socket.address.unwrap().port(), 8001);
    std::mem::swap(inner_binding(&mut configs), inner_binding(&mut external));
    resolve(&mut configs).unwrap();
    let direct = compiled_target(configs);
    direct.validate().unwrap();
    assert!(direct.is_internal());
    assert!(direct.address.is_none());
}

fn check_child_settings(configs: Vec<Config>) {
    let validated = create_server_configs(configs).unwrap();
    let inner = validated
        .configs
        .iter()
        .find_map(|config| match config {
            crate::config::ResolvedConfig::Server(s) if s.name.as_deref() == Some("inner") => {
                Some(s)
            }
            _ => None,
        })
        .unwrap();
    assert!(matches!(&inner.bind_location, BindLocation::Internal { owner } if owner == "entry"));
    assert!(inner.sniff && inner.dns.is_some());
    assert!(!inner.rules.is_empty());
}

#[test]
fn entry_can_mix_direct_tls_and_loopback_http() {
    let mut tls = terminating();
    tls["protocol"] = json!({"type":"socks"});
    let leaf = json!({"type":"tls","default_tls_target":tls});
    let mut doc = internal(passthrough("inner"), leaf);
    let mut site = terminating();
    site["protocol"] = router("local");
    doc["inbounds"]["entry"]["protocol"]["default_tls_target"] = site;
    doc["inbounds"]["local"] = server("127.0.0.1:8001", json!({"type":"http_router"}));
    validate(&doc).unwrap();
    doc["inbounds"]["entry"]["protocol"]["passthrough_targets"]["site.test"]["send_proxy_protocol"] =
        json!("v1");
    rejection(&doc, "internal_proxy_protocol");
}

#[test]
fn internal_rejects_socket_settings_and_nested_children() {
    for field in [
        "listen",
        "path",
        "transport",
        "tcp_settings",
        "quic_settings",
        "internal_inbounds",
        "tun",
    ] {
        let mut doc = internal(router("inner"), xhttp());
        doc.pointer_mut(INTERNAL).unwrap()[field] = json!({});
        rejection(&doc, "invalid_config_field");
    }
    let mut doc = internal(router("inner"), xhttp());
    doc.pointer_mut(INTERNAL).unwrap()["routing"] = json!("unknown-policy");
    rejection(&doc, "unknown_routing_policy");
}

#[test]
fn internal_names_are_unique_and_private_to_one_entry() {
    let mut doc = internal(router("inner"), xhttp());
    doc["inbounds"]["other"] = server("127.0.0.1:8001", router("inner"));
    rejection(&doc, "foreign_internal_inbound");
    doc["inbounds"]["other"]["internal_inbounds"] =
        doc["inbounds"]["entry"]["internal_inbounds"].clone();
    rejection(&doc, "invalid_or_duplicate_config_name");
    let mut doc = internal(router("inner"), xhttp());
    doc["inbounds"]["inner"] = server("127.0.0.1:8001", xhttp());
    rejection(&doc, "invalid_or_duplicate_config_name");
}

#[test]
fn internal_rejects_unused_or_incompatible_handlers_and_cycles() {
    let doc = internal(json!({"type":"http_router"}), xhttp());
    rejection(&doc, "unused_internal_inbound");
    rejection(
        &internal(passthrough("inner"), xhttp()),
        "incompatible_router_target",
    );
    rejection(
        &internal(passthrough("inner"), passthrough("entry")),
        "nested_internal_forward",
    );
    rejection(
        &internal(router("inner"), router("inner")),
        "foreign_internal_inbound",
    );
}

#[test]
fn internal_http_uses_entry_connection_settings_and_validates_credentials() {
    let mut doc = internal(router("inner"), xhttp());
    doc.pointer_mut(INTERNAL).unwrap()["protocol"]["h2_params"] = json!({"ping_timeout":5});
    let error = validate(&doc).unwrap_err();
    assert!(error.to_string().contains("shared HTTP/2"), "{error}");
    let mut doc = internal(router("inner"), xhttp());
    doc.pointer_mut(INTERNAL).unwrap()["protocol"]["http_version"] = json!("h3");
    assert!(validate(&doc).is_err());
    let mut doc = internal(router("inner"), xhttp());
    doc.pointer_mut(INTERNAL).unwrap()["protocol"]["protocol"]["user_id"] = json!("not-a-uuid");
    assert!(validate(&doc).is_err());
    let mut doc = internal(router("inner"), xhttp());
    doc["inbounds"]["entry"]["protocol"]["routes"][0]["action"]["send_proxy_protocol"] =
        json!("v2");
    rejection(&doc, "internal_proxy_protocol");
}
