use std::net::SocketAddr;

use blazecore_test_support::certs::generate_test_cert_files;
use blazecore_test_support::port_helper::PortHelper;
use blazecore_test_support::socks5::Socks5UdpAssociation;
use blazecore_test_support::test_fixture::{start_blazecore_server, start_singbox_server};
use blazecore_test_support::test_servers::start_udp_echo_server;

const UUID: &str = "b85798ef-e9dc-46a4-9a87-8da4499d36d0";

async fn check_proxy_routing(
    protocol: &str,
    stream_mode: bool,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut ports = PortHelper::new();
    let (_, quic_port) = ports.get_quic_listener_port();
    let (_, downstream_port) = ports.get_localhost_listener_port();
    let (_, socks_port) = ports.get_localhost_listener_port();
    let (_, echo_port) = ports.get_quic_listener_port();
    let _echo = start_udp_echo_server("0.0.0.0", echo_port).await?;
    let (cert, key) = generate_test_cert_files()?;

    // Only the downstream proxy knows the real target. A direct bypass cannot reply.
    let blackhole = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
    let requested_target = SocketAddr::from(([127, 0, 0, 1], blackhole.local_addr()?.port()));
    let inbound = quic_inbound(protocol, quic_port, &cert, &key);
    let config = downstream_config(inbound, downstream_port, echo_port);
    let (_blazecore, _config) = start_blazecore_server(&config)?;
    let singbox = peer_config(protocol, stream_mode, quic_port, socks_port);
    let (_singbox, _config) = start_singbox_server(&singbox.to_string())?;
    ports.wait_for_all_ports().await?;
    verify_routing(protocol, socks_port, requested_target).await
}

fn peer_config(
    protocol: &str,
    stream_mode: bool,
    quic_port: u16,
    socks_port: u16,
) -> serde_json::Value {
    let mut outbound = serde_json::json!({
        "type": protocol,
        "tag": "quic-out",
        "server": "127.0.0.1",
        "server_port": quic_port,
        "password": "routing-test",
        "tls": { "enabled": true, "insecure": true, "alpn": ["h3"] }
    });
    if protocol == "tuic" {
        outbound["uuid"] = UUID.into();
        outbound["udp_relay_mode"] = if stream_mode { "quic" } else { "native" }.into();
    }
    serde_json::json!({
        "log": { "level": "warn" },
        "inbounds": [{ "type": "socks", "listen": "0.0.0.0", "listen_port": socks_port }],
        "outbounds": [outbound],
        "route": { "final": "quic-out" }
    })
}

async fn verify_routing(
    protocol: &str,
    socks_port: u16,
    requested_target: std::net::SocketAddr,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let association = Socks5UdpAssociation::connect("127.0.0.1", socks_port).await?;
    let stun = [
        0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    let reply = association.send_to(requested_target, &stun).await?;
    assert!(reply.starts_with(&stun));
    for sequence in 0..3 {
        let payload = format!("{protocol}-routed-{sequence}");
        let reply = association
            .send_to(requested_target, payload.as_bytes())
            .await?;
        assert!(reply.starts_with(payload.as_bytes()));
        assert!(std::str::from_utf8(&reply)?.contains("[ECHO"));
    }
    Ok(())
}

#[tokio::test]
async fn hysteria2_udp_obeys_selected_proxy_chain()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    check_proxy_routing("hysteria2", false).await
}

#[tokio::test]
async fn tuic_udp_obeys_selected_proxy_chain()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    check_proxy_routing("tuic", false).await
}

#[tokio::test]
async fn tuic_udp_stream_mode_obeys_selected_proxy_chain()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    check_proxy_routing("tuic", true).await
}

fn quic_inbound(
    protocol: &str,
    quic_port: u16,
    cert: &std::path::Path,
    key: &std::path::Path,
) -> serde_json::Value {
    let mut inbound_protocol = serde_json::json!({"type":protocol,"password":"routing-test"});
    match protocol {
        "hysteria2" => inbound_protocol["udp_enabled"] = true.into(),
        "tuic" => inbound_protocol["uuid"] = UUID.into(),
        _ => unreachable!(),
    }
    serde_json::json!({
        "listen":format!("0.0.0.0:{quic_port}"),"routing":"quic",
        "transport":"quic",
        "quic_settings":{"cert":cert,"key":key,"num_endpoints":1,"alpn_protocols":["h3"]},
        "protocol":inbound_protocol
    })
}
fn routing(echo_port: u16) -> serde_json::Value {
    serde_json::json!({
        "downstream":{
            "rules":[{
                "match":{"all":[{"network":"udp"},{"protocol":"stun"}]},
                "action":{"type":"route","target":"direct","override_address":format!("127.0.0.1:{echo_port}")}
            }],
            "default":{"type":"reject"}
        },
        "quic":{
            "rules":[{"match":{"protocol":["stun","dtls"]},"action":{"type":"route","target":"vless"}}],
            "default":{"type":"reject"}
        }
    })
}
fn downstream_config(inbound: serde_json::Value, downstream_port: u16, echo_port: u16) -> String {
    serde_json::json!({
        "version":1,
        "inbounds":{
            "downstream":{
                "listen":format!("0.0.0.0:{downstream_port}"),"routing":"downstream",
                "protocol":{"type":"vless","user_id":UUID}
            },
            "quic":inbound
        },
        "outbounds":{
            "vless":{"server":format!("127.0.0.1:{downstream_port}"),
                     "protocol":{"type":"vless","user_id":UUID}}
        },
        "routing":routing(echo_port)
    })
    .to_string()
}
