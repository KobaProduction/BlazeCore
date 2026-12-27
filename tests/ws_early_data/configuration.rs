use super::*;

pub(super) fn blazecore_config(server: bool, port: u16, remote: u16, ws: Ws<'_>) -> Value {
    let mut protocol = blaze_transport(server, ws);
    if ws.tls {
        protocol = blaze_tls(server, protocol, ws);
    }
    blaze_listener(server, port, remote, protocol)
}

#[cfg(feature = "optional-peer-tests")]
pub(super) fn singbox_config(server: bool, port: u16, remote: u16, ws: Ws<'_>) -> Value {
    let Ws {
        max,
        header,
        tls,
        cert,
        key,
    } = ws;
    let mut transport = json!({"type": "ws", "path": "/ws", "max_early_data": max});
    if let Some(header) = header {
        transport["early_data_header_name"] = header.into();
    }
    let mut endpoint = singbox_endpoint(server, port, remote, transport);
    if tls {
        endpoint["tls"] = if server {
            json!({"enabled": true, "certificate_path": cert, "key_path": key})
        } else {
            json!({"enabled": true, "server_name": "localhost", "insecure": true})
        };
    }
    singbox_listener(server, port, endpoint)
}

#[cfg(feature = "optional-peer-tests")]
pub(super) fn mihomo_config(server: bool, port: u16, remote: u16, ws: Ws<'_>) -> Value {
    if server {
        mihomo_server(port, ws)
    } else {
        mihomo_client(port, remote, ws)
    }
}

pub(super) fn xray_config(server: bool, port: u16, remote: u16, ws: Ws<'_>) -> Value {
    let transport = xray_transport(server, ws);
    let endpoint = if server {
        xray_endpoint_server(port, transport)
    } else {
        xray_endpoint_client(remote, transport)
    };
    if server {
        xray_server(endpoint)
    } else {
        xray_client(port, endpoint)
    }
}

fn blaze_transport(server: bool, ws: Ws<'_>) -> Value {
    let Ws { max, header, .. } = ws;
    let mut transport = json!({
        "matching_path": "/ws",
        "protocol": {"type": "vless", "user_id": UUID, "udp_enabled": true}
    });
    if max > 0 || !server {
        transport["max_early_data"] = max.into();
    }
    if let Some(header) = header {
        transport["early_data_header_name"] = header.into();
    }
    if server {
        json!({"type": "ws", "targets": [transport]})
    } else {
        transport["type"] = "ws".into();
        transport["matching_headers"] = json!({"Host": "localhost"});
        transport
    }
}

fn blaze_tls(server: bool, protocol: Value, ws: Ws<'_>) -> Value {
    let Ws { cert, key, .. } = ws;
    if server {
        json!({
            "type": "tls",
            "default_target": {"cert": cert, "key": key, "protocol": protocol}
        })
    } else {
        json!({
            "type": "tls",
            "verify": false,
            "sni_hostname": "localhost",
            "protocol": protocol
        })
    }
}

fn blaze_listener(server: bool, port: u16, remote: u16, protocol: Value) -> Value {
    if server {
        json!([{"address": format!("0.0.0.0:{port}"), "protocol": protocol}])
    } else {
        json!([{
            "address": format!("0.0.0.0:{port}"),
            "protocol": {"type": "socks", "udp_enabled": true},
            "rules": [{
                "masks": "0.0.0.0/0",
                "action": "allow",
                "client_chain": {
                    "address": format!("127.0.0.1:{remote}"),
                    "protocol": protocol
                }
            }]
        }])
    }
}

#[cfg(feature = "optional-peer-tests")]
fn singbox_endpoint(server: bool, port: u16, remote: u16, transport: Value) -> Value {
    if server {
        json!({
            "type": "vless",
            "listen": "0.0.0.0",
            "listen_port": port,
            "users": [{"uuid": UUID}],
            "transport": transport
        })
    } else {
        json!({
            "type": "vless",
            "server": "127.0.0.1",
            "server_port": remote,
            "uuid": UUID,
            "packet_encoding": "",
            "transport": transport
        })
    }
}

#[cfg(feature = "optional-peer-tests")]
fn singbox_listener(server: bool, port: u16, endpoint: Value) -> Value {
    if server {
        json!({
            "log": {"level": "warn"},
            "inbounds": [endpoint],
            "outbounds": [{"type": "direct"}]
        })
    } else {
        json!({
            "log": {"level": "warn"},
            "inbounds": [{"type": "socks", "listen": "0.0.0.0", "listen_port": port}],
            "outbounds": [endpoint]
        })
    }
}

#[cfg(feature = "optional-peer-tests")]
fn mihomo_server(port: u16, ws: Ws<'_>) -> Value {
    // Mihomo servers accept only the standard early-data header, automatically.
    assert_eq!(ws.header, Some("Sec-WebSocket-Protocol"));
    let mut listener = json!({
        "name": "vless-in", "type": "vless", "listen": "0.0.0.0", "port": port,
        "users": [{"username": "test", "uuid": UUID}],
        "ws-path": "/ws", "allow-insecure": !ws.tls
    });
    if ws.tls {
        listener["certificate"] = std::fs::read_to_string(ws.cert).unwrap().into();
        listener["private-key"] = std::fs::read_to_string(ws.key).unwrap().into();
    }
    json!({
        "log-level": "warning", "mode": "rule", "rules": ["MATCH,DIRECT"],
        "listeners": [listener]
    })
}

#[cfg(feature = "optional-peer-tests")]
fn mihomo_client(port: u16, remote: u16, ws: Ws<'_>) -> Value {
    let Ws {
        max, header, tls, ..
    } = ws;
    let mut options = json!({"path": "/ws", "max-early-data": max});
    if let Some(header) = header {
        options["early-data-header-name"] = header.into();
    }
    json!({
        "socks-port": port, "allow-lan": true, "bind-address": "0.0.0.0",
        "log-level": "warning", "mode": "rule", "rules": ["MATCH,vless-out"],
        "proxies": [{
            "name": "vless-out", "type": "vless", "server": "127.0.0.1", "port": remote,
            "uuid": UUID, "udp": true, "network": "ws", "ws-opts": options,
            "tls": tls, "servername": "localhost", "skip-cert-verify": true
        }]
    })
}

fn xray_server(endpoint: Value) -> Value {
    json!({
        "log": {"loglevel": "warning"},
        "inbounds": [endpoint],
        "outbounds": [{
            "protocol": "freedom",
            "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1"]}]}
        }]
    })
}

fn xray_client(port: u16, endpoint: Value) -> Value {
    json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "0.0.0.0",
            "port": port,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": true}
        }],
        "outbounds": [endpoint]
    })
}

fn xray_endpoint_server(port: u16, transport: Value) -> Value {
    json!({
        "listen": "0.0.0.0",
        "port": port,
        "protocol": "vless",
        "settings": {"clients": [{"id": UUID}], "decryption": "none"},
        "streamSettings": transport
    })
}

fn xray_endpoint_client(remote: u16, transport: Value) -> Value {
    json!({
        "protocol": "vless",
        "settings": {
            "vnext": [{
                "address": "127.0.0.1",
                "port": remote,
                "users": [{"id": UUID, "encryption": "none"}]
            }]
        },
        "streamSettings": transport
    })
}

fn pinned_tls(cert: &str) -> Value {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let pem = std::fs::read(cert).unwrap();
    let der = CertificateDer::from_pem_slice(&pem).unwrap();
    let pin: String = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &der)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    json!({
        "serverName": "localhost",
        "pinnedPeerCertSha256": pin,
        "alpn": ["http/1.1"]
    })
}

fn xray_transport(server: bool, ws: Ws<'_>) -> Value {
    let max = ws.max;
    let path = if server || max == 0 {
        "/ws".into()
    } else {
        format!("/ws?ed={max}")
    };
    let mut transport = json!({"network": "ws", "wsSettings": {"path": path}});
    if ws.tls {
        transport["security"] = "tls".into();
        transport["tlsSettings"] = if server {
            json!({"certificates": [{"certificateFile": ws.cert, "keyFile": ws.key}]})
        } else {
            pinned_tls(ws.cert)
        };
    }
    transport
}
