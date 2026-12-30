use super::*;
use crate::{
    config::{ResolvedConfig, create_server_configs, load_config_str},
    dns::DnsRegistry,
    tcp::tcp_server::{InternalInbounds, TcpListeners, start_servers_with_internal},
};

const PATH: &str = "/uploadFile2/data.js";
type Certificate = rcgen::CertifiedKey<rcgen::KeyPair>;

fn profile() -> Value {
    json!({
        "type":"xhttp", "path":PATH, "mode":"packet-up",
        "scMaxEachPostBytes":"4096-6144", "seqKey":"chunk_id", "seqPlacement":"query",
        "sessionIDLength":"16-32", "sessionIDPlacement":"cookie", "sessionIDTable":"Base62",
        "uplinkChunkSize":"512-1024", "uplinkDataPlacement":"cookie", "uplinkHTTPMethod":"GET",
        "xPaddingBytes":"50-200", "xPaddingHeader":"X-Client-Version", "xPaddingKey":"hash",
        "xPaddingMethod":"tokenish", "xPaddingObfsMode":true, "xPaddingPlacement":"query",
        "protocol":{"type":"vless","user_id":"550e8400-e29b-41d4-a716-446655440000"}
    })
}

fn server(port: u16, tls: &Certificate) -> Value {
    let router = json!({"type":"http_router","routes":[
        {"path":PATH,"action":{"type":"forward","inbound":"tunnel"}}
    ]});
    json!({"version":1,"inbounds":{"entry":{
        "listen":format!("127.0.0.1:{port}"), "routing":"block-all",
        "protocol":{"type":"tls","default_tls_target":{
            "cert":tls.cert.pem(), "key":tls.signing_key.serialize_pem(),
            "alpn_protocols":["h2"], "protocol":router
        }},
        "internal_inbounds":{"tunnel":{"protocol":profile(),"routing":"allow-all-direct"}}
    }}})
}

fn client_settings(mut xhttp: Value) -> Value {
    xhttp["noGRPCHeader"] = json!(true);
    xhttp["scMinPostsIntervalMs"] = json!("100");
    xhttp
}

fn client(port: u16, tls: &Certificate) -> Value {
    let xhttp = client_settings(profile());
    let pin: String = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, tls.cert.der())
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    json!({"address":format!("127.0.0.1:{port}"), "protocol":{
        "type":"tls", "sni_hostname":"localhost", "alpn_protocols":["h2"],
        "fingerprint":"firefox", "verify":false, "server_fingerprints":[pin],
        "protocol":xhttp
    }})
}

async fn start(runtime: &Runtime, doc: Value, mut listeners: TcpListeners) -> Handles {
    let configs = load_config_str(&doc.to_string()).unwrap();
    let configs = create_server_configs(configs).unwrap().configs;
    let mut dns = DnsRegistry::new(&runtime.resources);
    let mut internal = InternalInbounds::prepare_listeners(&configs, &mut dns);
    let entry = configs
        .into_iter()
        .find(|c| matches!(c, ResolvedConfig::Server(s) if !InternalInbounds::is_child(s)))
        .unwrap();
    start_servers_with_internal(
        entry,
        runtime.resolver.clone(),
        &runtime.resources,
        &mut internal,
        &mut listeners,
    )
    .await
    .unwrap()
}

async fn exchange(runtime: &Runtime, config: Value) {
    let mut tasks = JoinSet::new();
    let address = echo(&mut tasks).await;
    let chain = ClientProxyChain::new(vec![runtime.entry(config)], vec![]);
    let route = Route {
        chain: &chain,
        resolver: &runtime.resolver,
    };
    let mut stream = route.connect(&address).await;
    echo_data(&mut stream).await;
    echo_byte(&mut stream, 42).await;
}

#[tokio::test]
async fn firefox_h2_get_packets_reach_internal_vless_through_exact_path_route() {
    let tls = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let runtime = Runtime {
        resources: crate::resources::test_support::new_scope(Default::default()),
        resolver: Arc::new(NativeResolver::new()),
    };
    let (listeners, port) = TcpListeners::loopback().unwrap();
    let handles = start(&runtime, server(port, &tls), listeners).await;
    let transfer = exchange(&runtime, client(port, &tls));
    let result = tokio::time::timeout(Duration::from_secs(10), transfer).await;
    for handle in handles {
        handle.abort();
        let _ = handle.await;
    }
    result.expect("routed packet-up stalled");
}
