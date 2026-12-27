use super::*;
pub(super) async fn peer(protocol: serde_json::Value) -> Peer {
    peer_with_options(protocol, PeerOptions::default()).await
}
pub(super) async fn peer_with_options(
    mut protocol: serde_json::Value,
    options: PeerOptions,
) -> Peer {
    let (tls, client_tls) = tls_settings(options.tls);
    let (listen, host) = peer_addresses(options.ipv6);
    let (port, ready_port) = ports(listen).await;
    let config = configuration(&protocol, listen, port, ready_port, tls);
    let (process, file) =
        blazecore_test_support::process::start_singbox_server(&config.to_string()).unwrap();
    wait_ready(ready_port).await;
    let relay = start_relay(&options, host, port).await;
    configure_hopping(&mut protocol, relay.as_ref(), port);
    let port = relay.as_ref().map_or(port, |relay| relay.ports[0]);
    let (chain, resolver) = build(&options, host, port, protocol, client_tls);
    Peer {
        chain,
        resolver,
        relay,
        _process: process,
        _config: file,
    }
}
async fn ports(listen: &str) -> (u16, u16) {
    let socket = UdpSocket::bind((listen, 0)).await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let ready = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let ready_port = ready.local_addr().unwrap().port();
    drop((socket, ready));
    (port, ready_port)
}
fn configuration(protocol: &Value, listen: &str, port: u16, ready_port: u16, tls: Value) -> Value {
    let kind = protocol["type"].as_str().unwrap();
    let mut config = json!({
        "log": {"level": "warn"},
        "inbounds": [
            {"type": "mixed", "listen": "0.0.0.0", "listen_port": ready_port},
            {"type": kind, "listen": listen, "listen_port": port,
             "users": [{"password": "test-password"}],
    "tls":tls}
        ],
        "outbounds": [{"type": "direct"}]
    });
    if kind == "tuic" {
        config["inbounds"][1]["users"][0]["uuid"] = protocol["uuid"].clone();
    }
    if let Some(obfs) = protocol.get("obfs") {
        config["inbounds"][1]["obfs"] = obfs.clone();
    }
    config
}
async fn wait_ready(ready_port: u16) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if TcpStream::connect(("127.0.0.1", ready_port)).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
}
async fn start_relay(options: &PeerOptions, host: &str, port: u16) -> Option<relay::Relay> {
    if options.relay_ports > 0 {
        Some(
            relay::Relay::start(
                format!("{host}:{port}").parse().unwrap(),
                options.relay_ports,
                options.impaired,
            )
            .await,
        )
    } else {
        None
    }
}
fn configure_hopping(protocol: &mut Value, relay: Option<&relay::Relay>, port: u16) {
    if protocol.get("hopping").is_some() {
        protocol["hopping"]["ports"] = json!(relay.map_or_else(
            || port.to_string(),
            |relay| {
                relay
                    .ports
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            },
        ));
    }
}
fn build(
    options: &PeerOptions,
    host: &str,
    port: u16,
    protocol: Value,
    tls: Value,
) -> (ClientProxyChain, Arc<dyn Resolver>) {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let endpoint_host = if protocol.get("hopping").is_some() && !options.ipv6 {
        "localhost"
    } else {
        host
    };
    let chain: ResolvedClientChain = crate::config::test_support::from_json(json!({
        "address": format!("{endpoint_host}:{port}"),
        "quic_settings": tls,
        "protocol": protocol
    }))
    .unwrap();
    let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
    let chain = try_build_client_proxy_chain(chain.hops, resolver.clone(), &resources).unwrap();
    (chain, resolver)
}
fn peer_tls(certificate_der: &[u8], policy: TlsPolicy) -> serde_json::Value {
    let mut tls = json!({"verify": false, "sni_hostname": "localhost"});
    if !matches!(policy, TlsPolicy::Insecure) {
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, certificate_der);
        let mut fingerprint = digest.as_ref().to_vec();
        if matches!(policy, TlsPolicy::WrongPin) {
            fingerprint[0] ^= 1;
        }
        tls["server_fingerprints"] = json!([fingerprint
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join(":")]);
        tls["verify"] = json!(matches!(policy, TlsPolicy::WebPkiAndPin));
    }
    tls
}

fn tls_settings(policy: TlsPolicy) -> (Value, Value) {
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let tls = json!({
     "enabled":true, "alpn":["h3"],
     "certificate":[certificate.cert.pem()],
     "key":[certificate.signing_key.serialize_pem()]
    });
    (tls, peer_tls(certificate.cert.der().as_ref(), policy))
}

fn peer_addresses(ipv6: bool) -> (&'static str, &'static str) {
    if ipv6 {
        ("::", "[::1]")
    } else {
        ("0.0.0.0", "127.0.0.1")
    }
}
