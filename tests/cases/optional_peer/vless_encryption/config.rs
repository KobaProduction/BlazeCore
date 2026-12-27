use super::*;

pub(super) fn server_config(kind: Kind, port: u16, decryption: &str, vision: bool) -> Value {
    let flow = if vision { "xtls-rprx-vision" } else { "" };
    match kind {
        Kind::BlazeCore => blazecore_server(port, decryption, vision),
        Kind::Xray => xray_server(port, decryption, flow),
        Kind::Mihomo => mihomo_server(port, decryption, flow),
        Kind::SingBox => singbox_server(port, decryption, flow),
    }
}

pub(super) fn client_config(
    kind: Kind,
    port: u16,
    server_port: u16,
    encryption: &str,
    vision: bool,
) -> Value {
    let flow = if vision { "xtls-rprx-vision" } else { "" };
    match kind {
        Kind::BlazeCore => blazecore_client(port, server_port, encryption, vision),
        Kind::Xray => xray_client(port, server_port, encryption, flow),
        Kind::Mihomo => mihomo_client(port, server_port, encryption, flow),
        Kind::SingBox => singbox_client(port, server_port, encryption, flow),
    }
}

fn blazecore_client(port: u16, server_port: u16, encryption: &str, vision: bool) -> Value {
    json!([{"address": format!("0.0.0.0:{port}"), "protocol": {"type": "socks"},
        "rules": [{"masks": "0.0.0.0/0", "action": "allow", "client_chain": {
            "address": format!("127.0.0.1:{server_port}"),
            "protocol": {"type": "vless", "user_id": USER, "encryption": encryption, "vision": vision},
        }}],
    }])
}

fn xray_client(port: u16, server_port: u16, encryption: &str, flow: &str) -> Value {
    json!({
        "log": {"loglevel": "debug"},
        "inbounds": [{"listen": "0.0.0.0", "port": port, "protocol": "socks", "settings": {"auth": "noauth", "udp": true}}],
        "outbounds": [{"protocol": "vless", "settings": {"vnext": [{"address": "127.0.0.1", "port": server_port,
            "users": [{"id": USER, "encryption": encryption, "flow": flow}]}]}}],
    })
}

fn mihomo_client(port: u16, server_port: u16, encryption: &str, flow: &str) -> Value {
    json!({
        "socks-port": port, "allow-lan": true, "bind-address": "0.0.0.0", "log-level": "debug",
        "proxies": [{"name": "encrypted", "type": "vless", "server": "127.0.0.1", "port": server_port,
            "uuid": USER, "encryption": encryption, "flow": flow, "udp": true, "packet-encoding": "packetaddr"}],
        "mode": "rule", "rules": ["MATCH,encrypted"],
    })
}

fn singbox_client(port: u16, server_port: u16, encryption: &str, flow: &str) -> Value {
    assert_eq!(encryption, "none");
    json!({"log":{"level":"debug"},"inbounds":[{"type":"socks","listen":"0.0.0.0","listen_port":port}],
                "outbounds":[{"type":"vless","server":"127.0.0.1","server_port":server_port,"uuid":USER,"flow":flow}]})
}

fn blazecore_server(port: u16, decryption: &str, vision: bool) -> Value {
    json!([{"address": format!("0.0.0.0:{port}"), "protocol": {
        "type": "vless", "user_id": USER, "decryption": decryption, "vision": vision,
    }}])
}

fn xray_server(port: u16, decryption: &str, flow: &str) -> Value {
    json!({
        "log": {"loglevel": "debug"},
        "inbounds": [{"listen": "0.0.0.0", "port": port, "protocol": "vless", "settings": {
            "decryption": decryption, "clients": [{"id": USER, "flow": flow}],
        }}],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"ip": ["0.0.0.0/0", "::/0"], "action": "allow"}]}}],
    })
}

fn mihomo_server(port: u16, decryption: &str, flow: &str) -> Value {
    json!({
        "log-level": "debug", "mode": "rule", "rules": ["MATCH,DIRECT"],
        "listeners": [{"name": "encrypted", "type": "vless", "listen": "0.0.0.0", "port": port,
            "decryption": decryption, "users": [{"username": "test", "uuid": USER, "flow": flow}]}],
    })
}

fn singbox_server(port: u16, decryption: &str, flow: &str) -> Value {
    assert_eq!(decryption, "none");
    json!({"log":{"level":"debug"},"inbounds":[{"type":"vless","listen":"0.0.0.0","listen_port":port,
                "users":[{"uuid":USER,"flow":flow}]}],"outbounds":[{"type":"direct"}]})
}
