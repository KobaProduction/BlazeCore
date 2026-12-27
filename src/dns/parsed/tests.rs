use super::*;

#[test]
fn https_dns_unicode_hosts_preserve_idna_and_tls_identity() {
    use hickory_resolver::proto::rr::Name;

    for hostname in [
        "b\u{fc}cher.example",
        "bu\u{308}cher.example",
        "xn--bcher-kva.example",
    ] {
        check_idna(hostname);
    }
    for hostname in ["\u{200d}.example", "\u{fffd}.example"] {
        assert!(ParsedDnsUrl::parse(&format!("https://{hostname}/dns-query")).is_err());
        assert!(Name::from_utf8(hostname).is_err());
    }
}
fn check_idna(hostname: &str) {
    use hickory_resolver::proto::rr::Name;
    let url = ParsedDnsUrl::parse(&format!("https://{hostname}/dns-query")).unwrap();
    assert_eq!(url.hostname(), Some("xn--bcher-kva.example"));
    assert_eq!(
        Name::from_utf8(hostname).unwrap().to_ascii(),
        "xn--bcher-kva.example"
    );
    let server = url
        .to_parsed_server(Some("192.0.2.53".parse().unwrap()))
        .unwrap();
    let ParsedDnsServer::Https {
        server_name, path, ..
    } = server
    else {
        panic!("expected HTTPS DNS");
    };
    assert_eq!(&*server_name, "xn--bcher-kva.example");
    assert_eq!(&*path, "/dns-query");
}

#[test]
fn test_parse_system() {
    let url = ParsedDnsUrl::parse("system").unwrap();
    assert!(matches!(url, ParsedDnsUrl::System));
    let server = url.to_parsed_server(None).unwrap();
    assert!(matches!(server, ParsedDnsServer::System));
}

#[test]
fn test_parse_udp_ip() {
    let url = ParsedDnsUrl::parse("udp://8.8.8.8").unwrap();
    match &url {
        ParsedDnsUrl::Udp { host, port } => {
            assert!(matches!(host, DnsHost::Ip(_)));
            assert_eq!(*port, 53);
        }
        _ => panic!("expected Udp"),
    }
    assert!(!url.has_hostname());

    let server = url.to_parsed_server(None).unwrap();
    match server {
        ParsedDnsServer::Udp { addr } => {
            assert_eq!(addr.ip().to_string(), "8.8.8.8");
            assert_eq!(addr.port(), 53);
        }
        _ => panic!("expected Udp"),
    }
}

#[test]
fn test_parse_udp_custom_port() {
    let url = ParsedDnsUrl::parse("udp://8.8.8.8:5353").unwrap();
    let server = url.to_parsed_server(None).unwrap();
    match server {
        ParsedDnsServer::Udp { addr } => {
            assert_eq!(addr.port(), 5353);
        }
        _ => panic!("expected Udp"),
    }
}

#[test]
fn test_parse_tcp_ip() {
    let url = ParsedDnsUrl::parse("tcp://1.1.1.1").unwrap();
    let server = url.to_parsed_server(None).unwrap();
    match server {
        ParsedDnsServer::Tcp { addr } => {
            assert_eq!(addr.ip().to_string(), "1.1.1.1");
            assert_eq!(addr.port(), 53);
        }
        _ => panic!("expected Tcp"),
    }
}

#[test]
fn test_parse_ipv6_literals_without_bootstrap() {
    for ip in ["::1", "2001:db8::53", "::ffff:192.0.2.53"] {
        let ip: IpAddr = ip.parse().unwrap();
        for (scheme, default_port) in [
            ("udp", 53),
            ("tcp", 53),
            ("tls", 853),
            ("https", 443),
            ("h3", 443),
        ] {
            for custom_port in [None, Some(5353)] {
                literal(ip, scheme, default_port, custom_port);
            }
        }
    }
}
fn literal(ip: IpAddr, scheme: &str, default_port: u16, custom_port: Option<u16>) {
    let authority = match custom_port {
        Some(port) => format!("[{ip}]:{port}"),
        None => format!("[{ip}]"),
    };
    let url = ParsedDnsUrl::parse(&format!("{scheme}://{authority}")).unwrap();
    assert!(!url.has_hostname(), "{scheme}://{authority}");
    let addr = match url.to_parsed_server(None).unwrap() {
        ParsedDnsServer::Udp { addr }
        | ParsedDnsServer::Tcp { addr }
        | ParsedDnsServer::Tls { addr, .. }
        | ParsedDnsServer::Https { addr, .. }
        | ParsedDnsServer::H3 { addr, .. } => addr,
        ParsedDnsServer::System => panic!("expected an upstream address"),
    };
    assert_eq!(
        addr,
        SocketAddr::new(ip, custom_port.unwrap_or(default_port))
    );
}

#[test]
fn test_parse_ipv6_with_server_name_override() {
    for scheme in ["tls", "https", "h3"] {
        let url = ParsedDnsUrl::parse_with_server_name(
            &format!("{scheme}://[2001:db8::53]/dns-query"),
            Some("dns.example.com"),
        )
        .unwrap();
        match url.to_parsed_server(None).unwrap() {
            ParsedDnsServer::Tls { server_name, .. }
            | ParsedDnsServer::Https { server_name, .. }
            | ParsedDnsServer::H3 { server_name, .. } => {
                assert_eq!(&*server_name, "dns.example.com");
            }
            _ => panic!("expected an encrypted DNS upstream"),
        }
    }
}

#[test]
fn test_parse_tls_ip() {
    let url = ParsedDnsUrl::parse("tls://1.1.1.1").unwrap();
    let server = url.to_parsed_server(None).unwrap();
    match server {
        ParsedDnsServer::Tls { addr, server_name } => {
            assert_eq!(addr.ip().to_string(), "1.1.1.1");
            assert_eq!(addr.port(), 853);
            assert_eq!(&*server_name, "1.1.1.1");
        }
        _ => panic!("expected Tls"),
    }
}

#[test]
fn test_parse_https_ip() {
    let url = ParsedDnsUrl::parse("https://1.1.1.1/dns-query").unwrap();
    let server = url.to_parsed_server(None).unwrap();
    match server {
        ParsedDnsServer::Https {
            addr,
            server_name,
            path,
        } => {
            assert_eq!(addr.ip().to_string(), "1.1.1.1");
            assert_eq!(addr.port(), 443);
            assert_eq!(&*server_name, "1.1.1.1");
            assert_eq!(&*path, "/dns-query");
        }
        _ => panic!("expected Https"),
    }
}

#[test]
fn test_parse_https_root_path() {
    // URL parser returns "/" when no path is specified
    let url = ParsedDnsUrl::parse("https://8.8.8.8").unwrap();
    let server = url.to_parsed_server(None).unwrap();
    match server {
        ParsedDnsServer::Https { path, .. } => {
            assert_eq!(&*path, "/");
        }
        _ => panic!("expected Https"),
    }
}

#[test]
fn test_parse_h3_ip() {
    let url = ParsedDnsUrl::parse("h3://1.1.1.1/dns-query").unwrap();
    let server = url.to_parsed_server(None).unwrap();
    match server {
        ParsedDnsServer::H3 {
            addr,
            server_name,
            path,
        } => {
            assert_eq!(addr.ip().to_string(), "1.1.1.1");
            assert_eq!(addr.port(), 443);
            assert_eq!(&*server_name, "1.1.1.1");
            assert_eq!(&*path, "/dns-query");
        }
        _ => panic!("expected H3"),
    }
}

#[test]
fn test_parse_h3_hostname() {
    let url = ParsedDnsUrl::parse("h3://cloudflare-dns.com/dns-query").unwrap();
    assert!(url.has_hostname());
    match &url {
        ParsedDnsUrl::H3 {
            host,
            port,
            server_name,
            path,
        } => {
            assert!(matches!(host, DnsHost::Hostname(h) if h == "cloudflare-dns.com"));
            assert_eq!(*port, 443);
            assert_eq!(server_name, "cloudflare-dns.com");
            assert_eq!(path, "/dns-query");
        }
        _ => panic!("expected H3"),
    }
}

#[test]
fn test_parse_hostname() {
    let url = ParsedDnsUrl::parse("tls://dns.google").unwrap();
    assert!(url.has_hostname());
    match &url {
        ParsedDnsUrl::Tls {
            host, server_name, ..
        } => {
            assert!(matches!(host, DnsHost::Hostname(h) if h == "dns.google"));
            assert_eq!(server_name, "dns.google");
        }
        _ => panic!("expected Tls"),
    }

    // Without resolved IP, should error
    let result = url.to_parsed_server(None);
    assert!(result.is_err());

    resolved_tls(&url);
}
fn resolved_tls(url: &ParsedDnsUrl) {
    // With resolved IP, should succeed
    let ip: IpAddr = "8.8.8.8".parse().unwrap();
    let server = url.to_parsed_server(Some(ip)).unwrap();
    match server {
        ParsedDnsServer::Tls { addr, server_name } => {
            assert_eq!(addr.ip().to_string(), "8.8.8.8");
            assert_eq!(&*server_name, "dns.google");
        }
        _ => panic!("expected Tls"),
    }
}

#[test]
fn test_parse_with_server_name_override() {
    let url =
        ParsedDnsUrl::parse_with_server_name("tls://1.2.3.4", Some("dns.example.com")).unwrap();
    match url {
        ParsedDnsUrl::Tls { server_name, .. } => {
            assert_eq!(server_name, "dns.example.com");
        }
        _ => panic!("expected Tls"),
    }
}

#[test]
fn test_parse_invalid_scheme() {
    let result = ParsedDnsUrl::parse("quic://8.8.8.8");
    assert!(result.is_err());
    assert!(matches!(
        result.unwrap_err(),
        DnsConfigError::UnsupportedScheme(_)
    ));
}

#[test]
fn test_ip_strategy_serde() {
    // Test deserialization
    assert_eq!(
        serde_json::from_str::<IpStrategy>(r#""ipv4_only""#).unwrap(),
        IpStrategy::Ipv4Only
    );
    assert_eq!(
        serde_json::from_str::<IpStrategy>(r#""ipv6_only""#).unwrap(),
        IpStrategy::Ipv6Only
    );
    assert_eq!(
        serde_json::from_str::<IpStrategy>(r#""ipv4_and_ipv6""#).unwrap(),
        IpStrategy::Ipv4AndIpv6
    );
    assert_eq!(
        serde_json::from_str::<IpStrategy>(r#""ipv4_then_ipv6""#).unwrap(),
        IpStrategy::Ipv4ThenIpv6
    );
    assert_eq!(
        serde_json::from_str::<IpStrategy>(r#""ipv6_then_ipv4""#).unwrap(),
        IpStrategy::Ipv6ThenIpv4
    );
}

#[test]
fn test_ip_strategy_serde_invalid() {
    let result = serde_json::from_str::<IpStrategy>(r#""invalid""#);
    assert!(result.is_err());
}

#[test]
fn test_ip_strategy_default() {
    assert_eq!(IpStrategy::default(), IpStrategy::Ipv4ThenIpv6);
}

#[test]
fn test_ip_strategy_to_hickory() {
    assert!(matches!(
        IpStrategy::Ipv4Only.to_hickory(),
        LookupIpStrategy::Ipv4Only
    ));
    assert!(matches!(
        IpStrategy::Ipv6Only.to_hickory(),
        LookupIpStrategy::Ipv6Only
    ));
    assert!(matches!(
        IpStrategy::Ipv4AndIpv6.to_hickory(),
        LookupIpStrategy::Ipv4AndIpv6
    ));
    assert!(matches!(
        IpStrategy::Ipv4ThenIpv6.to_hickory(),
        LookupIpStrategy::Ipv4thenIpv6
    ));
    assert!(matches!(
        IpStrategy::Ipv6ThenIpv4.to_hickory(),
        LookupIpStrategy::Ipv6thenIpv4
    ));
}
