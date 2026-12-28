use super::{SECRET, SocketAddr, TlsConnector, Value, json};
use blazecore_test_support::test_fixture::{generate_reality_keypair, vless_protocol};
use std::sync::Arc;

#[derive(Default)]
pub(super) struct Reservations(Vec<std::net::TcpListener>);

impl Reservations {
    pub(super) fn next(&mut self) -> SocketAddr {
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        self.0.push(socket);
        address
    }
}

pub(super) struct Graph {
    pub document: Value,
    pub edge: SocketAddr,
    pub api: SocketAddr,
    pub tls: TlsConnector,
    gateway: SocketAddr,
    reservations: Reservations,
}

impl Graph {
    pub fn new(gateway: SocketAddr) -> Self {
        let mut graph = Self::base(gateway);
        graph.reality();
        graph.web("one", "h1", "packet-up", "http/1.1");
        graph.web("two", "h2", "stream-one", "h2");
        graph
    }

    pub fn internal(gateway: SocketAddr) -> Self {
        let mut graph = Self::new(gateway);
        let inbounds = graph.document["inbounds"].as_object_mut().unwrap();
        for name in ["red", "blue", "one", "two"] {
            let mut child = inbounds.remove(name).unwrap();
            let fields = child.as_object_mut().unwrap();
            fields.remove("listen");
            fields.remove("tcp_settings");
            inbounds.get_mut("edge").unwrap()["internal_inbounds"][name] = child;
        }
        strip_proxy_headers(&mut graph.document["inbounds"]["edge"]["protocol"]);
        graph
    }

    fn base(gateway: SocketAddr) -> Self {
        let mut reservations = Reservations::default();
        let api = reservations.next();
        let edge = reservations.next();
        let (tls, protocol) = edge_tls();
        let document = json!({
            "version":1,
            "management":{"listeners":{"api":{"listen":api,"secret":SECRET}}},
            "inbounds":{"edge":inbound(edge, protocol, "block-all")},
            "routing":{}, "outbounds":{}
        });
        Self {
            document,
            edge,
            api,
            tls,
            gateway,
            reservations,
        }
    }

    pub fn release(&mut self) {
        self.reservations.0.clear();
    }

    pub fn entry(&self, name: &str) -> SocketAddr {
        serde_json::from_value(self.document["inbounds"][format!("entry-{name}")]["listen"].clone())
            .unwrap()
    }

    fn client(&mut self, name: &str, protocol: Value) {
        let outbound = format!("via-{name}");
        self.document["outbounds"][&outbound] =
            json!({"server": self.gateway, "protocol":protocol});
        self.document["routing"][name] = json!({"default":{"type":"route","target":outbound}});
        self.document["inbounds"][format!("entry-{name}")] = json!({
            "listen": self.reservations.next(), "routing":name, "protocol":{"type":"socks"}
        });
    }

    fn reality(&mut self) {
        let cover = self.reservations.next();
        self.document["inbounds"]["cover"] = cover_inbound(cover);
        let (red_key, red) = generate_reality_keypair();
        let (blue_key, blue) = generate_reality_keypair();
        self.reality_server("red", &red_key, cover);
        self.reality_server("blue", &blue_key, cover);
        self.client("red", reality_client("red", &red));
        self.client("blue", reality_client("blue", &blue));
        self.client("wrong", reality_client("red", &blue));
    }

    fn reality_server(&mut self, name: &str, key: &str, cover: SocketAddr) {
        let sni = format!("{name}.test");
        let target = json!({
            "private_key":key,"short_ids":["0123456789abcdef"],
            "dest":format!("{sni}:{}",cover.port()),"protocol":vless_protocol()
        });
        let protocol = json!({"type":"tls","reality_targets":{(&sni):target}});
        let mut endpoint = inbound(self.reservations.next(), protocol, "allow-all-direct");
        endpoint["dns"] = json!({"servers":"udp://127.0.0.1:1","hosts":{(sni):"127.0.0.1"}});
        self.document["inbounds"][name] = endpoint;
    }

    fn web(&mut self, name: &str, version: &str, mode: &str, alpn: &str) {
        let mut xhttp = json!({
            "type":"xhttp","path":format!("/{name}"),"host":"site.test",
            "http_version":version,"mode":mode,"protocol":vless_protocol()
        });
        self.document["inbounds"][name] =
            inbound(self.reservations.next(), xhttp.clone(), "allow-all-direct");
        xhttp["headers"] = json!({"X-Forwarded-For":"203.0.113.99"});
        self.client(
            name,
            json!({
                "type":"tls","verify":false,"sni_hostname":"site.test",
                "alpn_protocols":[alpn],"protocol":xhttp
            }),
        );
    }
}

fn strip_proxy_headers(edge: &mut Value) {
    let targets = edge["passthrough_targets"].as_object_mut().unwrap();
    for action in targets.values_mut() {
        action
            .as_object_mut()
            .unwrap()
            .remove("send_proxy_protocol");
    }
    let router = &mut edge["tls_targets"]["site.test"]["protocol"];
    for route in router["routes"].as_array_mut().unwrap() {
        let action = route["action"].as_object_mut().unwrap();
        action.remove("send_proxy_protocol");
    }
}

pub(super) fn inbound(listen: SocketAddr, protocol: Value, routing: &str) -> Value {
    json!({
        "listen":listen,"routing":routing,"protocol":protocol,
        "tcp_settings":{"proxy_protocol":{"trusted_peers":["127.0.0.1/32"]}}
    })
}

fn reality_client(name: &str, public_key: &str) -> Value {
    json!({
        "type":"reality","public_key":public_key,"short_id":"0123456789abcdef",
        "sni_hostname":format!("{name}.test"),"protocol":vless_protocol()
    })
}

fn cover_inbound(listen: SocketAddr) -> Value {
    // Match REALITY's first flight using a local TLS origin with a sufficiently long certificate.
    let mut names = vec!["red.test".to_string(), "blue.test".to_string()];
    names.extend((0..40).map(|id| format!("fixture-{id}.local.test")));
    let cover = rcgen::generate_simple_self_signed(names).unwrap();
    json!({"listen":listen,"routing":"block-all","protocol":{
        "type":"tls","default_tls_target":{
            "cert":cover.cert.pem(),"key":cover.signing_key.serialize_pem(),
            "key_exchange_groups":["X25519MLKEM768"],"alpn_protocols":["h2","http/1.1"],
            "protocol":{"type":"http"}
        }
    }})
}

pub(super) fn identity() -> (rustls::RootCertStore, Value) {
    let names = vec!["site.test".into(), "unmatched.test".into()];
    let pair = rcgen::generate_simple_self_signed(names).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(pair.cert.der().clone()).unwrap();
    let target = json!({
        "cert":pair.cert.pem(),"key":pair.signing_key.serialize_pem(),
        "alpn_protocols":["h2","http/1.1"]
    });
    (roots, target)
}

fn edge_tls() -> (TlsConnector, Value) {
    let (roots, mut target) = identity();
    target["protocol"] = router();
    let edge = json!({"type":"tls","tls_targets":{"site.test":target},
        "passthrough_targets":{
            "red.test":{"inbound":"red","send_proxy_protocol":"v1"},
            "blue.test":{"inbound":"blue","send_proxy_protocol":"v2"}
        }
    });
    (connector(roots, b"http/1.1"), edge)
}

pub(super) fn connector(roots: rustls::RootCertStore, alpn: &[u8]) -> TlsConnector {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    TlsConnector::from(Arc::new(config))
}

fn router() -> Value {
    json!({"type":"http_router","routes":[
        {"host":"site.test","path_prefix":"/one",
         "action":{"type":"forward","inbound":"one","send_proxy_protocol":"v1"}},
        {"host":"site.test","path_prefix":"/two",
         "action":{"type":"forward","inbound":"two","send_proxy_protocol":"v2"}},
        {"path":"/site","action":{"type":"redirect","status":302,"location":"https://example.net/welcome"}}
    ],"default":{"type":"error","status":404}})
}
