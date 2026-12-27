use super::*;

fn socks() -> ProtocolCase {
    ProtocolCase {
        name: "socks",
        server: json!({"type":"socks"}),
        client: json!({"type":"socks"}),
        tls_alpn: None,
        quic: false,
        exercise_udp: false,
    }
}

fn http() -> ProtocolCase {
    ProtocolCase {
        name: "http",
        server: json!({"type":"http"}),
        client: json!({"type":"http"}),
        tls_alpn: None,
        quic: false,
        exercise_udp: false,
    }
}

fn vless_tcp(vless: &Value) -> ProtocolCase {
    ProtocolCase {
        name: "vless",
        server: vless.clone(),
        client: vless.clone(),
        tls_alpn: None,
        quic: false,
        exercise_udp: true,
    }
}

fn multiplexed(vless: &Value, mux: Value) -> ProtocolCase {
    ProtocolCase {
        name: "h2mux",
        server: vless.clone(),
        client: mux,
        tls_alpn: None,
        quic: false,
        exercise_udp: true,
    }
}

fn http2() -> ProtocolCase {
    ProtocolCase {
        name: "http2",
        server: json!({"type":"http"}),
        client: json!({"type":"http", "http_version":"h2"}),
        tls_alpn: Some("h2"),
        quic: false,
        exercise_udp: false,
    }
}

fn anytls() -> ProtocolCase {
    ProtocolCase {
        name: "anytls",
        server: json!({"type":"anytls", "users":[{"name":"test", "password":"test-secret"}]}),
        client: json!({"type":"anytls", "password":"test-secret"}),
        tls_alpn: Some("h2"),
        quic: false,
        exercise_udp: true,
    }
}

fn naive() -> ProtocolCase {
    ProtocolCase {
        name: "naive",
        server: json!({"type":"naiveproxy", "users":[{"name":"test", "username":"test", "password":"test-secret"}]}),
        client: json!({"type":"naiveproxy", "username":"test", "password":"test-secret"}),
        tls_alpn: Some("h2"),
        quic: false,
        exercise_udp: false,
    }
}

pub(super) fn cases() -> Vec<ProtocolCase> {
    let vless = json!({"type":"vless", "user_id":blazecore_test_support::test_fixture::TEST_UUID});
    let mut mux = vless.clone();
    mux["h2mux"] = json!({});
    let mut protocols = vec![
        socks(),
        http(),
        vless_tcp(&vless),
        multiplexed(&vless, mux),
        http2(),
        anytls(),
        naive(),
    ];
    passwords(&mut protocols);
    xhttp(&mut protocols, vless);
    protocols
}

fn passwords(protocols: &mut Vec<ProtocolCase>) {
    for (name, exercise_udp) in [("shadowsocks", true), ("snell", true), ("trojan", false)] {
        let mut protocol = json!({"type":name, "password":"test-secret"});
        if name != "trojan" {
            protocol["cipher"] = json!("chacha20-ietf-poly1305");
        }
        protocols.push(ProtocolCase {
            name,
            server: protocol.clone(),
            client: protocol,
            tls_alpn: None,
            quic: false,
            exercise_udp,
        });
    }
}

fn xhttp(protocols: &mut Vec<ProtocolCase>, vless: Value) {
    for (version, tls_alpn, quic) in [
        ("h1", Some("http/1.1"), false),
        ("h2", Some("h2"), false),
        ("h3", None, true),
    ] {
        let server =
            json!({"type":"xhttp", "path":"/tunnel", "http_version":version, "protocol":vless});
        let mut client = server.clone();
        client["mode"] = json!("stream-one");
        protocols.push(ProtocolCase {
            name: version,
            server,
            client,
            tls_alpn,
            quic,
            exercise_udp: false,
        });
    }
}
