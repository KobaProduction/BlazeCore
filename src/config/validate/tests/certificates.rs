use super::*;

use serde_json::{Value, json};
use std::path::Path;

#[tokio::test]
async fn test_recursive_certificate_embedding() {
    let test_dir = tempfile::tempdir().unwrap();
    let cert_dir = test_dir.path().join("certs");
    tokio::fs::create_dir_all(&cert_dir).await.unwrap();
    write_credentials(&cert_dir).await;
    let config = configuration(&cert_dir);
    let configs = crate::config::load_config_str(&config.to_string()).unwrap();
    let (converted_configs, load_count) = convert_cert_paths(configs).await.unwrap();

    assert_eq!(load_count, 11);

    let validated = create_server_configs(converted_configs).unwrap();
    let ResolvedConfig::Server(server_config) = &validated.configs[0] else {
        panic!("expected Config::Server");
    };

    let quic_settings = server_config.quic_settings.as_ref().unwrap();
    assert!(quic_settings.cert.contains("BEGIN CERTIFICATE"));
    assert!(quic_settings.key.contains("BEGIN PRIVATE KEY"));
    check_tls(&server_config.protocol);
}

fn check_tls(protocol: &ResolvedServerProxyConfig) {
    let ResolvedServerProxyConfig::Tls {
        tls_targets,
        shadowtls_targets,
        ..
    } = protocol
    else {
        panic!("expected TLS")
    };
    let tls = &tls_targets["example.com"];
    assert!(tls.cert.contains("BEGIN CERTIFICATE"));
    assert!(tls.key.contains("BEGIN PRIVATE KEY"));
    let shadow = &shadowtls_targets["shadow.com"];
    let ResolvedShadowTlsServerHandshakeConfig::Local(local) = &shadow.handshake else {
        panic!("expected local handshake")
    };
    assert!(local.cert.contains("BEGIN CERTIFICATE"));
    assert!(local.key.contains("BEGIN PRIVATE KEY"));
}

async fn write_credentials(dir: &Path) {
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_pem = certificate.cert.pem();
    let key_pem = certificate.signing_key.serialize_pem();
    for name in ["quic", "server", "shadow", "client-quic", "client"] {
        tokio::fs::write(dir.join(format!("{name}.crt")), &cert_pem)
            .await
            .unwrap();
        tokio::fs::write(dir.join(format!("{name}.key")), &key_pem)
            .await
            .unwrap();
    }
    tokio::fs::write(dir.join("ca.crt"), cert_pem)
        .await
        .unwrap();
}
fn configuration(dir: &Path) -> Value {
    json!({
        "version":1,"inbounds":{"entry":listener(dir)},"outbounds":{"edge":outbound(dir)},
        "routing":{"main":{
            "rules":[{"match":"0.0.0.0/0","action":{"type":"route","target":"edge"}}],
            "default":{"type":"reject"}
        }}
    })
}
fn listener(dir: &Path) -> Value {
    json!({
        "listen":"0.0.0.0:443","transport":"quic","routing":"main",
        "quic_settings":{"cert":dir.join("quic.crt"),"key":dir.join("quic.key")},
        "protocol":{
            "type":"tls","tls_targets":{"example.com":tls_target(dir)},
            "shadowtls_targets":{"shadow.com":{
                "password":"shadowpass","protocol":{"type":"socks"},
                "handshake":{"cert":dir.join("shadow.crt"),"key":dir.join("shadow.key")}
            }}
        }
    })
}
fn tls_target(dir: &Path) -> Value {
    json!({
       "cert":dir.join("server.crt"),"key":dir.join("server.key"),"client_ca_certs":[dir.join("ca.crt")],
       "protocol":{"type":"websocket","targets":[{
           "matching_path":"/ws",
           "protocol":{"type":"vmess","cipher":"any","user_id":"123e4567-e89b-42d3-a456-426614174000"}
       }]}
    })
}
fn outbound(dir: &Path) -> Value {
    json!({
        "server":"proxy.example.com:443","transport":"quic",
        "quic_settings":{"cert":dir.join("client-quic.crt"),"key":dir.join("client-quic.key")},
        "protocol":{"type":"tls","cert":dir.join("client.crt"),"key":dir.join("client.key"),"protocol":{"type":"http"}}
    })
}
