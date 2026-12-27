use super::*;

pub(super) fn wrap(
    kind: Kind,
    config: Value,
    server: bool,
    transport: Transport,
    cover: Cover<'_>,
) -> Value {
    if kind == Kind::SingBox {
        return legacy::wrap_singbox(config, server, transport, cover);
    }
    match transport {
        Transport::Raw => config,
        Transport::Wss => wss(kind, config, server, cover),
        Transport::XhttpMode { version, mode } => {
            composition::wrap_xhttp(kind, config, server, (version, mode), cover)
        }
        Transport::Quic => quic(kind, config, server, cover),
        Transport::Tls => tls(kind, config, server, cover),
        Transport::Websocket => websocket(kind, config, server),
        Transport::Xhttp => xhttp(kind, config, server, cover),
        Transport::Reality => reality(kind, config, server, cover.cover_port),
    }
}
fn wss(kind: Kind, mut config: Value, server: bool, cover: Cover<'_>) -> Value {
    config = wrap(kind, config, server, Transport::Websocket, cover);
    // TLS wraps the WebSocket stream, not the inner VLESS stream.
    let ws = if kind == Kind::Xray {
        Some(xray_endpoint_mut(&mut config, server)["streamSettings"].clone())
    } else {
        None
    };
    config = wrap(kind, config, server, Transport::Tls, cover);
    if let Some(ws) = ws {
        let stream = &mut xray_endpoint_mut(&mut config, server)["streamSettings"];
        stream["network"] = ws["network"].clone();
        stream["wsSettings"] = ws["wsSettings"].clone();
    }
    config
}
fn quic(kind: Kind, mut config: Value, server: bool, Cover { cert, key, .. }: Cover<'_>) -> Value {
    if kind != Kind::BlazeCore {
        unreachable!("raw QUIC is a BlazeCore transport")
    }
    let endpoint = if server {
        &mut config[0]
    } else {
        &mut config[0]["rules"][0]["client_chain"]
    };
    endpoint["transport"] = json!("quic");
    endpoint["quic_settings"] = if server {
        json!({"cert": cert, "key": key})
    } else {
        json!({"verify": false, "sni_hostname": "localhost"})
    };
    push_readiness(&mut config, server);
    config
}

fn push_readiness(config: &mut Value, server: bool) {
    if server {
        let address = config[0]["address"].clone();
        config
            .as_array_mut()
            .unwrap()
            .push(json!({"address":address,"protocol":{"type":"socks"}}));
    }
}
fn blazecore_tls(mut config: Value, server: bool, Cover { cert, key, .. }: Cover<'_>) -> Value {
    let field = blazecore_protocol_mut(&mut config, server);
    let inner = field.take();
    *field = if server {
        json!({"type": "tls", "default_target": {"cert": cert, "key": key, "protocol": inner}})
    } else {
        json!({"type": "tls", "verify": false, "sni_hostname": "localhost", "protocol": inner})
    };
    config
}
fn xray_tls(mut config: Value, server: bool, Cover { cert, key, .. }: Cover<'_>) -> Value {
    let certificate = CertificateDer::from_pem_slice(cert.as_bytes()).unwrap();
    let pin: String = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &certificate)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let field = xray_endpoint_mut(&mut config, server);
    field["streamSettings"] = if server {
        json!({"network": "raw", "security": "tls", "tlsSettings": {"certificates": [{"certificate": cert.lines().collect::<Vec<_>>(), "key": key.lines().collect::<Vec<_>>() }]}})
    } else {
        json!({"network": "raw", "security": "tls", "tlsSettings": {"serverName": "localhost", "pinnedPeerCertSha256": pin}})
    };
    config
}
fn mihomo_tls(mut config: Value, server: bool, Cover { cert, key, .. }: Cover<'_>) -> Value {
    if server {
        config["listeners"][0]["certificate"] = json!(cert);
        config["listeners"][0]["private-key"] = json!(key);
    } else {
        config["proxies"][0]["tls"] = json!(true);
        config["proxies"][0]["servername"] = json!("localhost");
        config["proxies"][0]["skip-cert-verify"] = json!(true);
    }
    config
}
fn tls(kind: Kind, config: Value, server: bool, cover: Cover<'_>) -> Value {
    match kind {
        Kind::BlazeCore => blazecore_tls(config, server, cover),
        Kind::Xray => xray_tls(config, server, cover),
        Kind::Mihomo => mihomo_tls(config, server, cover),
        Kind::SingBox => unreachable!("Sing-box handled by legacy transport"),
    }
}
fn blazecore_websocket(mut config: Value, server: bool) -> Value {
    let field = blazecore_protocol_mut(&mut config, server);
    let inner = field.take();
    *field = if server {
        json!({"type": "websocket", "targets": [{"matching_path": "/native", "protocol": inner}]})
    } else {
        json!({"type": "websocket", "matching_path": "/native", "matching_headers": {"Host": "localhost"}, "protocol": inner})
    };
    config
}
fn xray_websocket(mut config: Value, server: bool) -> Value {
    let field = xray_endpoint_mut(&mut config, server);
    field["streamSettings"] = json!({"network": "ws", "wsSettings": {"path": "/native"}});
    config
}
fn mihomo_websocket(mut config: Value, server: bool) -> Value {
    if server {
        config["listeners"][0]["ws-path"] = json!("/native");
    } else {
        config["proxies"][0]["network"] = json!("ws");
        config["proxies"][0]["ws-opts"] = json!({"path": "/native"});
    }
    config
}
fn websocket(kind: Kind, config: Value, server: bool) -> Value {
    match kind {
        Kind::BlazeCore => blazecore_websocket(config, server),
        Kind::Xray => xray_websocket(config, server),
        Kind::Mihomo => mihomo_websocket(config, server),
        Kind::SingBox => unreachable!("Sing-box handled by legacy transport"),
    }
}
fn blazecore_xhttp(mut config: Value, server: bool) -> Value {
    let field = blazecore_protocol_mut(&mut config, server);
    let inner = field.take();
    *field = json!({"type": "xhttp", "path": "/native", "host": "localhost", "mode": "packet-up", "http_version": "h1", "protocol": inner});
    config
}
fn xray_xhttp(mut config: Value, server: bool) -> Value {
    let field = xray_endpoint_mut(&mut config, server);
    field["streamSettings"] = json!({"network": "xhttp", "security": "none", "xhttpSettings": {"path": "/native", "host": "localhost", "mode": "packet-up"}});
    config
}
fn xhttp(kind: Kind, config: Value, server: bool, cover: Cover<'_>) -> Value {
    match kind {
        Kind::BlazeCore => blazecore_xhttp(config, server),
        Kind::Xray => xray_xhttp(config, server),
        Kind::Mihomo => {
            composition::wrap_xhttp(kind, config, server, ("plain", "packet-up"), cover)
        }
        Kind::SingBox => unreachable!("Sing-box handled by legacy transport"),
    }
}
fn blazecore_reality(mut config: Value, server: bool, cover_port: u16) -> Value {
    let (private, public) = reality_keys();
    let field = blazecore_protocol_mut(&mut config, server);
    let inner = field.take();
    *field = if server {
        json!({"type": "tls", "reality_targets": {"localhost": {"private_key": private, "short_ids": ["0123456789abcdef"], "dest": format!("localhost:{cover_port}"), "protocol": inner}}})
    } else {
        json!({"type": "reality", "public_key": public, "short_id": "0123456789abcdef", "sni_hostname": "localhost", "protocol": inner})
    };

    config
}
fn xray_reality(mut config: Value, server: bool, cover_port: u16) -> Value {
    let (private, public) = reality_keys();
    let field = xray_endpoint_mut(&mut config, server);
    let reality = if server {
        json!({"target": format!("127.0.0.1:{cover_port}"), "serverNames": ["localhost"], "privateKey": private, "shortIds": ["0123456789abcdef"]})
    } else {
        json!({"serverName": "localhost", "publicKey": public, "shortId": "0123456789abcdef", "fingerprint": "chrome"})
    };
    field["streamSettings"] =
        json!({"network": "raw", "security": "reality", "realitySettings": reality});

    config
}
fn mihomo_reality(mut config: Value, server: bool, cover_port: u16) -> Value {
    let (private, public) = reality_keys();
    if server {
        config["listeners"][0]["reality-config"] = json!({
            "dest":format!("localhost:{cover_port}"), "server-names":["localhost"],
            "private-key":private, "short-id":["0123456789abcdef"]
        });
    } else {
        let proxy = &mut config["proxies"][0];
        proxy["tls"] = json!(true);
        proxy["servername"] = json!("localhost");
        proxy["client-fingerprint"] = json!("chrome");
        proxy["reality-opts"] = json!({"public-key":public, "short-id":"0123456789abcdef"});
    }
    config
}
fn reality(kind: Kind, config: Value, server: bool, cover_port: u16) -> Value {
    match kind {
        Kind::BlazeCore => blazecore_reality(config, server, cover_port),
        Kind::Xray => xray_reality(config, server, cover_port),
        Kind::Mihomo => mihomo_reality(config, server, cover_port),
        Kind::SingBox => unreachable!("Sing-box handled by legacy transport"),
    }
}
