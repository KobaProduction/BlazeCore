use super::*;
use aws_lc_rs::signature::{self, KeyPair};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

pub(super) async fn reality_prefix() -> Result<(), Box<dyn std::error::Error>> {
    let echo_port = port();
    let _echo = start_tcp_stream_echo_server("0.0.0.0", echo_port).await?;
    let _udp = start_udp_echo_server_with_suffix("0.0.0.0", echo_port, b"").await?;
    let target: SocketAddr = ([127, 0, 0, 1], echo_port).into();
    let keys = credentials()?;
    let [verify, wrong_verify] = [7, 8].map(|byte| {
        let signing =
            signature::PqdsaKeyPair::from_seed(&signature::ML_DSA_65_SIGNING, &[byte; 32]).unwrap();
        URL_SAFE_NO_PAD.encode(signing.public_key().as_ref())
    });
    reality_modes(keys, target, verify, wrong_verify).await
}

pub(super) async fn allowlists() -> Result<(), Box<dyn std::error::Error>> {
    let echo_port = port();
    let _echo = start_tcp_stream_echo_server("0.0.0.0", echo_port).await?;
    let target: SocketAddr = ([127, 0, 0, 1], echo_port).into();
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let certificate =
        json!({"cert":certificate.cert.pem(),"key":certificate.signing_key.serialize_pem()});
    let mut configs = Vec::new();
    let mut cases = Vec::new();
    append_cases(&mut configs, &certificate, &mut cases);
    let _server = start_blazecore_server(&serde_json::to_string(&configs)?)?;
    for (version, client_group, server_group, socks) in cases {
        check_allowlist(target, version, client_group, server_group, socks).await?;
    }
    Ok(())
}

fn append_cases(
    configs: &mut Vec<serde_json::Value>,
    certificate: &serde_json::Value,
    cases: &mut Vec<AllowlistCase>,
) {
    for version in ["h2", "h3"] {
        for client_group in ["X25519MLKEM768", "X25519"] {
            for server_group in ["X25519MLKEM768", "X25519"] {
                let socks =
                    append_allowlist(configs, certificate, version, server_group, client_group);
                cases.push((version, client_group, server_group, socks));
            }
        }
    }
}

struct Credentials {
    certificate: String,
    key: String,
    private_key: String,
    public_key: String,
    seed: String,
}
struct Listeners {
    destination: u16,
    remote: u16,
    prefix: u16,
    socks: u16,
}
fn client_config(
    ports: &Listeners,
    keys: &Credentials,
    pin: Option<&String>,
    xhttp: &serde_json::Value,
) -> serde_json::Value {
    let Listeners {
        remote,
        prefix,
        socks,
        ..
    } = ports;
    json!({"address":format!("0.0.0.0:{socks}"),"protocol":{"type":"socks","udp_enabled":true},
    "rules":[{"masks":"0.0.0.0/0","client_chains":[[
        {"address":format!("127.0.0.1:{prefix}"),"protocol":{"type":"socks"}},
        {"address":format!("127.0.0.1:{remote}"),"protocol":{"type":"reality",
            "public_key":keys.public_key,"short_id":"0123456789abcdef",
            "mldsa65_verify":pin,
            "sni_hostname":"localhost","protocol":xhttp}}
    ]]}]})
}
fn reality_config(
    ports: &Listeners,
    keys: &Credentials,
    mode: &str,
    sign: bool,
    pin: Option<&String>,
) -> serde_json::Value {
    let destination = ports.destination;
    let remote = ports.remote;
    let prefix = ports.prefix;
    let inner = json!({"type":"vless","user_id":UUID,"udp_enabled":true});
    let xhttp = json!({"type":"xhttp","path":"/reality","mode":mode,"protocol":inner});
    let client = client_config(ports, keys, pin, &xhttp);
    json!([{"address":format!("0.0.0.0:{destination}"),"protocol":{"type":"tls","default_target":{
                "cert":keys.certificate,"key":keys.key,
                "key_exchange_groups":["X25519MLKEM768"],
                "alpn_protocols":["h2","http/1.1"],"protocol":{"type":"http"}
            }}},
            {"address":format!("0.0.0.0:{remote}"),"protocol":{"type":"tls","reality_targets":{"localhost":{
                "private_key":keys.private_key,"short_ids":["0123456789abcdef"],
                "mldsa65_seed":sign.then_some(&keys.seed),
                "dest":format!("localhost:{destination}"),"protocol":xhttp
            }}}},
            {"address":format!("0.0.0.0:{prefix}"),"protocol":{"type":"socks"}},
            client])
}
async fn check_reality(
    keys: &Credentials,
    target: SocketAddr,
    (mode, sign, pin, accepted): (&str, bool, Option<&String>, bool),
) -> fixture::Result {
    let pinned = pin.is_some();
    eprintln!("REALITY XHTTP prefix: {mode}, sign={sign}, pin={pinned}, accepted={accepted}");
    let ports = Listeners::reserve_ports();
    let socks = ports.socks;
    let config = reality_config(&ports, keys, mode, sign, pin);
    let _server = start_blazecore_server(&serde_json::to_string(&config)?)?;
    let address: SocketAddr = ([127, 0, 0, 1], socks).into();
    xray::wait_socks(address).await?;
    let connected =
        tokio::time::timeout(Duration::from_secs(15), xray::connect(address, target)).await?;
    if !accepted {
        assert!(
            connected.is_err(),
            "REALITY pin must fail before SOCKS CONNECT succeeds"
        );
        return Ok(());
    }
    exchange_reality(connected?, socks, target).await
}
async fn exchange_reality(
    mut stream: tokio::net::TcpStream,
    socks: u16,
    target: SocketAddr,
) -> fixture::Result {
    tokio::time::timeout(Duration::from_secs(15), async {
        let payload = vec![71; 300_000];
        let mut response = vec![0; payload.len()];
        let (mut read, mut write) = stream.split();
        tokio::try_join!(write.write_all(&payload), read.read_exact(&mut response))?;
        assert_eq!(response, payload);
        let udp = Socks5UdpAssociation::connect("127.0.0.1", socks).await?;
        assert_eq!(udp.send_to(target, b"prefix\0\xff").await?, b"prefix\0\xff");
        Ok::<_, std::io::Error>(())
    })
    .await??;
    Ok(())
}

fn credentials() -> fixture::Result<Credentials> {
    let key = rcgen::KeyPair::generate()?;
    let mut params = rcgen::CertificateParams::new(vec!["localhost".into()])?;
    // The cover flight must fit REALITY's ML-DSA certificate.
    params
        .custom_extensions
        .push(rcgen::CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 55555, 1],
            vec![0; 5000],
        ));
    let certificate = params.self_signed(&key)?;
    let (private_key, public_key) = generate_reality_keypair();
    let seed = URL_SAFE_NO_PAD.encode([7; 32]);
    Ok(Credentials {
        certificate: certificate.pem(),
        key: key.serialize_pem(),
        private_key,
        public_key,
        seed,
    })
}
async fn reality_modes(
    keys: Credentials,
    target: SocketAddr,
    verify: String,
    wrong_verify: String,
) -> fixture::Result {
    for (mode, sign, pin, accepted) in [
        ("auto", false, None, true),
        ("stream-one", false, None, true),
        ("stream-up", false, None, true),
        ("packet-up", false, None, true),
        ("auto", true, Some(&verify), true),
        ("stream-one", true, Some(&verify), true),
        ("stream-up", true, Some(&verify), true),
        ("packet-up", true, Some(&verify), true),
        ("auto", true, None, true),
        ("auto", true, Some(&wrong_verify), false),
        ("auto", false, Some(&verify), false),
    ] {
        check_reality(&keys, target, (mode, sign, pin, accepted)).await?;
    }
    Ok(())
}

fn tls_chain(
    remote: u16,
    version: &str,
    xhttp: serde_json::Value,
    server_tls: serde_json::Value,
    client_tls: serde_json::Value,
) -> (serde_json::Value, serde_json::Value) {
    let mut server = json!({"address":format!("0.0.0.0:{remote}"), "protocol":xhttp});
    let mut client = json!({"address":format!("127.0.0.1:{remote}"), "protocol":xhttp});
    if version == "h3" {
        server["transport"] = json!("quic");
        server["quic_settings"] = server_tls;
        client["transport"] = json!("quic");
        client["quic_settings"] = client_tls;
    } else {
        let mut server_tls = server_tls;
        server_tls["protocol"] = xhttp.clone();
        server["protocol"] = json!({"type":"tls", "default_target":server_tls});
        client["protocol"] = client_tls;
        client["protocol"]["type"] = json!("tls");
        client["protocol"]["protocol"] = xhttp;
    }
    (server, client)
}
fn append_allowlist(
    configs: &mut Vec<serde_json::Value>,
    certificate: &serde_json::Value,
    version: &str,
    server_group: &str,
    client_group: &str,
) -> u16 {
    let remote = port();
    let socks = port();
    let xhttp = json!({"type":"xhttp", "http_version":version, "mode":"stream-one",
                    "protocol":{"type":"vless", "user_id":UUID}});
    let mut server_tls = certificate.clone();
    server_tls["key_exchange_groups"] = json!([server_group]);
    let client_tls = json!({"verify":false, "sni_hostname":"localhost",
                    "key_exchange_groups":[client_group]});
    let (server, client) = tls_chain(remote, version, xhttp, server_tls, client_tls);
    configs.push(server);
    configs.push(
        json!({"address":format!("0.0.0.0:{socks}"), "protocol":{"type":"socks"},
                    "rules":[{"masks":"0.0.0.0/0", "client_chain":client}]}),
    );
    socks
}

async fn check_allowlist(
    target: SocketAddr,
    version: &str,
    client_group: &str,
    server_group: &str,
    socks: u16,
) -> fixture::Result {
    let address = ([127, 0, 0, 1], socks).into();
    xray::wait_socks(address).await?;
    let connected =
        tokio::time::timeout(Duration::from_secs(10), xray::connect(address, target)).await?;
    assert_eq!(
        connected.is_ok(),
        client_group == server_group,
        "{version}: {client_group} client / {server_group} server: {connected:?}"
    );
    if let Ok(stream) = connected {
        tokio::time::timeout(Duration::from_secs(10), exchange_allowlisted(stream)).await??;
    }
    Ok(())
}

async fn exchange_allowlisted(mut stream: tokio::net::TcpStream) -> std::io::Result<()> {
    stream.write_all(b"allowlisted").await?;
    let mut response = [0; 11];
    stream.read_exact(&mut response).await?;
    assert_eq!(&response, b"allowlisted");
    Ok::<_, std::io::Error>(())
}

type AllowlistCase = (&'static str, &'static str, &'static str, u16);
impl Listeners {
    fn reserve_ports() -> Self {
        Self {
            destination: port(),
            remote: port(),
            prefix: port(),
            socks: port(),
        }
    }
}
