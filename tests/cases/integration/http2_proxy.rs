use std::{io, sync::Arc, time::Duration};

use blazecore_test_support::{
    port_helper::PortHelper, test_fixture::start_blazecore_server,
    test_servers::start_tcp_stream_echo_server,
};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[path = "../http_proxy_support.rs"]
mod support;

#[tokio::test]
async fn h2_and_h1_through_http_and_mixed_with_optional_auth_and_tls() -> io::Result<()> {
    tokio::time::timeout(Duration::from_secs(60), async {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let echo = start_tcp_stream_echo_server("0.0.0.0", 0).await?;
        let cert = (cert.cert.pem(), cert.signing_key.serialize_pem());
        for tls in [false, true] {
            version_matrix(tls, &cert, echo.local_addr().port()).await?;
        }
        Ok::<_, io::Error>(())
    })
    .await?
}

#[tokio::test]
async fn h2_tls_alpn_mismatch_fails_instead_of_falling_back() -> io::Result<()> {
    tokio::time::timeout(Duration::from_secs(15), async {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let echo = start_tcp_stream_echo_server("0.0.0.0", 0).await?;
        let cert = (cert.cert.pem(), cert.signing_key.serialize_pem());
        for alpn in [vec!["http/1.1"], vec![], vec!["custom"]] {
            reject_h2(&cert, echo.local_addr().port(), alpn).await?;
        }
        Ok::<_, io::Error>(())
    })
    .await?
}

#[tokio::test]
async fn default_and_explicit_h1_preserve_permissive_tls_alpn() -> io::Result<()> {
    tokio::time::timeout(Duration::from_secs(30), async {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let echo = start_tcp_stream_echo_server("0.0.0.0", 0).await?;
        let cert = (cert.cert.pem(), cert.signing_key.serialize_pem());
        for explicit_h1 in [false, true] {
            for alpn in [vec![], vec!["http/1.1"], vec!["h2"], vec!["custom"]] {
                permissive_h1(&cert, echo.local_addr().port(), alpn, explicit_h1).await?;
            }
        }
        Ok::<_, io::Error>(())
    })
    .await?
}

#[tokio::test]
async fn named_tls_target_routing_and_h2_proxy_chaining() -> io::Result<()> {
    tokio::time::timeout(Duration::from_secs(15), async {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let echo = start_tcp_stream_echo_server("0.0.0.0", 0).await?;
        let mut ports = PortHelper::new();
        let (_, server) = ports.get_localhost_listener_port();
        let (_, middle) = ports.get_localhost_listener_port();
        let (_, entry) = ports.get_localhost_listener_port();
        let target_rules = json!([{"mask": "0.0.0.0/0", "action": "allow",
            "override_address": format!("127.0.0.1:{}", echo.local_addr().port()), "client_chain": "direct"}]);let cert=(cert.cert.pem(),cert.signing_key.serialize_pem());let config=chained_config(&cert,server,middle,entry,target_rules);
        let _blazecore = start_blazecore_server(&serde_json::to_string(&config).unwrap())?;
        ports.wait_for_all_ports().await?;
        for _ in 0..2 {
            support::exchange(support::connect(entry, "localhost:1").await?).await?;
        }
        Ok::<_, io::Error>(())
    }).await?
}

#[tokio::test]
async fn pooled_prefixes_do_not_share_a_subsequent_h2_carrier() -> io::Result<()> {
    tokio::time::timeout(Duration::from_secs(15), async {
        let (markers, tasks) = start_markers().await?;
        let mut ports = PortHelper::new();
        let (_, h2_a) = ports.get_localhost_listener_port();
        let (_, h2_b) = ports.get_localhost_listener_port();
        let (_, prefix_a) = ports.get_localhost_listener_port();
        let (_, prefix_b) = ports.get_localhost_listener_port();
        let (_, entry) = ports.get_localhost_listener_port();
        let config = pool_config((h2_a, h2_b), (prefix_a, prefix_b), entry, &markers);
        let _blazecore = start_blazecore_server(&serde_json::to_string(&config).unwrap())?;
        ports.wait_for_all_ports().await?;
        verify_markers(entry, tasks).await
    })
    .await?
}

#[tokio::test]
async fn h2_tls_tunnels_share_one_socket_and_handshake() -> io::Result<()> {
    tokio::time::timeout(Duration::from_secs(15), async {let tls_config=tls_config();
        let listener = TcpListener::bind("0.0.0.0:0").await?;
        let mut ports = PortHelper::new();
        let (_, entry) = ports.get_localhost_listener_port();
        let config = json!([support::relay_config(entry, listener.local_addr()?.port(), json!({
            "type": "tls", "sni_hostname": "localhost", "verify": false, "alpn_protocols": ["h2"],
            "protocol": {"type": "http", "http_version": "h2", "username": "user", "password": "pass"}
        }))]);
        let _blazecore = start_blazecore_server(&serde_json::to_string(&config).unwrap())?;
        ports.wait_for_all_ports().await?;
        let (finished, done) = tokio::sync::oneshot::channel();let server=carrier(listener,tls_config,done);let client = open_tunnels(entry,finished);
        tokio::try_join!(server, client)?;
        Ok::<_, io::Error>(())
    }).await?
}

#[tokio::test]
async fn legacy_http_forwarding_and_mixed_socks_remain_compatible() -> io::Result<()> {
    tokio::time::timeout(Duration::from_secs(30), async {
        let echo = start_tcp_stream_echo_server("0.0.0.0", 0).await?;
        for listener in ["http", "mixed"] {
            for auth in [false, true] {
                check_legacy(listener, auth, echo.local_addr().port()).await?;
            }
        }
        Ok::<_, io::Error>(())
    })
    .await?
}

type Certificate = (String, String);
type Protocols = (serde_json::Value, serde_json::Value);

fn http_protocols(listener: &str, auth: bool, version: &str) -> Protocols {
    let mut inbound = json!({"type": listener});
    let mut outbound = json!({"type": "http", "http_version": version});
    if auth {
        inbound["username"] = json!("user");
        inbound["password"] = json!("pass");
        outbound["username"] = json!("user");
        outbound["password"] = json!("pass");
    }
    (inbound, outbound)
}
fn secure_protocols(
    (mut inbound, mut outbound): Protocols,
    cert: &Certificate,
    version: &str,
) -> Protocols {
    inbound = json!({"type": "tls", "default_tls_target": {
        "cert": cert.0, "key": cert.1,
        "alpn_protocols": ["h2", "http/1.1"], "protocol": inbound
    }});
    outbound = json!({"type": "tls", "verify": false, "sni_hostname": "localhost",
        "alpn_protocols": [if version == "h2" { "h2" } else { "http/1.1" }],
        "protocol": outbound
    });
    (inbound, outbound)
}
async fn tunnel_case((inbound, outbound): Protocols, echo_port: u16) -> io::Result<()> {
    let mut ports = PortHelper::new();
    let (_, server) = ports.get_localhost_listener_port();
    let (_, entry) = ports.get_localhost_listener_port();
    let config = json!([
        {"address": format!("0.0.0.0:{server}"), "protocol": inbound},
        support::relay_config(entry, server, outbound)
    ]);
    let _blazecore = start_blazecore_server(&serde_json::to_string(&config).unwrap())?;
    ports.wait_for_all_ports().await?;
    concurrent_tunnels(entry, echo_port).await
}

async fn concurrent_tunnels(entry: u16, echo_port: u16) -> io::Result<()> {
    let target = format!("127.0.0.1:{}", echo_port);
    // Open the first tunnel before concurrent warm opens.
    let first = support::connect(entry, &target).await?;
    let (second, third) = tokio::try_join!(
        support::connect(entry, &target),
        support::connect(entry, &target),
    )?;
    tokio::try_join!(
        support::exchange(first),
        support::exchange(second),
        support::exchange(third),
    )?;
    Ok(())
}

async fn reject_h2(cert: &Certificate, echo_port: u16, alpn: Vec<&str>) -> io::Result<()> {
    let mut ports = PortHelper::new();
    let (_, server) = ports.get_localhost_listener_port();
    let (_, entry) = ports.get_localhost_listener_port();
    let outbound = json!({"type":"http","http_version":"h2"});
    let config = alpn_config(cert, entry, server, &alpn, outbound);
    let _blazecore = start_blazecore_server(&serde_json::to_string(&config).unwrap())?;
    ports.wait_for_all_ports().await?;
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        support::connect(entry, &format!("127.0.0.1:{}", echo_port)),
    )
    .await
    .expect("ALPN mismatch must fail promptly");
    assert!(result.is_err(), "H2 accepted ALPN {alpn:?}");
    Ok(())
}

fn alpn_config(
    cert: &Certificate,
    entry: u16,
    server: u16,
    alpn: &[&str],
    outbound: serde_json::Value,
) -> serde_json::Value {
    json!([
        {"address": format!("0.0.0.0:{server}"), "protocol": {"type": "tls", "default_tls_target": {
            "cert": cert.0, "key": cert.1,
            "alpn_protocols": alpn, "protocol": {"type": "http"}
        }}},
        support::relay_config(entry, server, json!({
            "type": "tls", "sni_hostname": "localhost", "verify": false,
            "alpn_protocols": alpn, "protocol": outbound
        }))
    ])
}

async fn permissive_h1(
    cert: &Certificate,
    echo_port: u16,
    alpn: Vec<&str>,
    explicit_h1: bool,
) -> io::Result<()> {
    let mut ports = PortHelper::new();
    let (_, server) = ports.get_localhost_listener_port();
    let (_, entry) = ports.get_localhost_listener_port();
    let mut outbound = json!({"type": "http"});
    if explicit_h1 {
        outbound["http_version"] = json!("h1");
    }
    let config = alpn_config(cert, entry, server, &alpn, outbound);
    let _blazecore = start_blazecore_server(&serde_json::to_string(&config).unwrap())?;
    ports.wait_for_all_ports().await?;
    support::exchange(support::connect(entry, &format!("127.0.0.1:{}", echo_port)).await?).await?;
    Ok(())
}

fn chained_config(
    cert: &Certificate,
    server: u16,
    middle: u16,
    entry: u16,
    target_rules: serde_json::Value,
) -> serde_json::Value {
    json!([
        {"address": format!("0.0.0.0:{server}"),
            "rules": [{"mask": "0.0.0.0/0", "action": "block"}],
            "protocol": {"type": "tls", "tls_targets": {"localhost": {
                "cert": cert.0, "key": cert.1,
                "alpn_protocols": ["h2"], "protocol": {"type": "http"},
                "override_rules": target_rules
            }}}},
        {"address": format!("0.0.0.0:{middle}"), "protocol": {"type": "http"}},
        {"address": format!("0.0.0.0:{entry}"), "protocol": {"type": "http"},
            "rules": [{"mask": "0.0.0.0/0", "action": "allow", "client_chain": {"chain": [
                {"address": format!("127.0.0.1:{middle}"), "protocol": {"type": "http", "http_version": "h2"}},
                {"address": format!("127.0.0.1:{server}"), "protocol": {"type": "tls", "verify": false,
                    "sni_hostname": "localhost", "alpn_protocols": ["h2"],
                    "protocol": {"type": "http", "http_version": "h2", "resolve_hostname": true}}}
            ]}}]}
    ])
}

type Tasks = tokio::task::JoinSet<io::Result<()>>;
async fn start_markers() -> io::Result<(Vec<u16>, Tasks)> {
    let mut markers = Vec::new();
    let mut tasks = tokio::task::JoinSet::new();
    for marker in b"AB" {
        let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await?;
        markers.push(listener.local_addr()?.port());
        let marker = *marker;
        tasks.spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await?;
                stream.write_all(&[marker]).await?;
                stream.read_to_end(&mut Vec::new()).await?;
            }
            Ok::<_, io::Error>(())
        });
    }
    Ok((markers, tasks))
}
fn pool_config(
    (h2_a, h2_b): (u16, u16),
    (prefix_a, prefix_b): (u16, u16),
    entry: u16,
    markers: &[u16],
) -> serde_json::Value {
    let listener = |port, target| {
        json!({
            "address": format!("0.0.0.0:{port}"), "protocol": {"type": "http"},
            "rules": [{"mask": "0.0.0.0/0", "action": "allow", "override_address": format!("127.0.0.1:{target}")}]
        })
    };
    let hop = |port, version| {
        json!({
            "address": format!("127.0.0.1:{port}"), "protocol": {"type": "http", "http_version": version}
        })
    };
    json!([
        listener(h2_a, markers[0]), listener(h2_b, markers[1]),
        listener(prefix_a, h2_a), listener(prefix_b, h2_b),
        {"address": format!("0.0.0.0:{entry}"), "protocol": {"type": "http"},
            "rules": [{"mask": "0.0.0.0/0", "action": "allow", "client_chain": {"chain": [
                {"pool": [hop(prefix_a, "h1"), hop(prefix_b, "h1")]}, hop(h2_a, "h2")
            ]}}]}
    ])
}

#[path = "http2_proxy/tunnels.rs"]
mod tunnels;
use tunnels::*;

async fn version_matrix(tls: bool, cert: &Certificate, echo_port: u16) -> io::Result<()> {
    for (listener, auth) in [
        ("http", false),
        ("http", true),
        ("mixed", false),
        ("mixed", true),
    ] {
        for version in ["h1", "h2"] {
            let mut protocols = http_protocols(listener, auth, version);
            if tls {
                protocols = secure_protocols(protocols, cert, version);
            }
            tunnel_case(protocols, echo_port).await?;
        }
    }
    Ok(())
}

async fn verify_markers(entry: u16, mut tasks: Tasks) -> io::Result<()> {
    for expected in b"ABAB" {
        let mut stream = support::connect(entry, "example.test:443").await?;
        assert_eq!(stream.read_u8().await?, *expected);
        stream.shutdown().await?;
        stream.read_to_end(&mut Vec::new()).await?;
    }
    while let Some(task) = tasks.join_next().await {
        task.unwrap()?;
    }
    Ok::<_, io::Error>(())
}
