use blazecore_test_support::port_helper::PortHelper;
use blazecore_test_support::test_fixture::start_blazecore_server;
use hickory_resolver::proto::op::{Edns, Message, Query, ResponseCode};
use hickory_resolver::proto::rr::rdata::opt::EdnsOption;
use hickory_resolver::proto::rr::{Name, RData, RecordType};
use std::{io, net::SocketAddrV4, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

fn hello() -> Vec<u8> {
    hello_with_sni(true)
}

fn http_request() -> Vec<u8> {
    b"GET / HTTP/1.1\r\nHost: sniff.invalid\r\n\r\n".to_vec()
}

async fn nested_exchange<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut stream: S,
    payload: &[u8],
) -> io::Result<()> {
    stream.write_all(payload).await?;
    let mut response = [0; 12];
    stream.read_exact(&mut response).await?;
    assert_eq!(&response, b"nested reply");
    stream.shutdown().await
}

fn hello_with_sni(sni: bool) -> Vec<u8> {
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    config.enable_sni = sni;
    let mut client =
        rustls::ClientConnection::new(Arc::new(config), "sniff.invalid".try_into().unwrap())
            .unwrap();
    let mut bytes = Vec::new();
    client.write_tls(&mut bytes).unwrap();
    bytes
}

fn dns_query(id: u16, max_frame: bool) -> Vec<u8> {
    let mut query = Message::query();
    query.metadata.id = id;
    query.add_query(Query::query(
        Name::from_ascii("restored.invalid.").unwrap(),
        RecordType::A,
    ));
    pad_dns(&mut query, max_frame);
    let payload = query.to_vec().unwrap();
    if max_frame {
        assert_eq!(payload.len(), 65_535);
    }
    let mut framed = (payload.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&payload);
    framed
}

fn pad_dns(query: &mut Message, max_frame: bool) {
    if max_frame {
        let mut edns = Edns::new();
        edns.options_mut().insert(EdnsOption::Unknown(12, vec![]));
        query.edns = Some(edns);
        let padding = u16::MAX as usize - query.to_vec().unwrap().len();
        let options = query.edns.as_mut().unwrap().options_mut();
        options.remove(12.into());
        options.insert(EdnsOption::Unknown(12, vec![0; padding]));
    }
}

#[tokio::test]
async fn nested_tls_connect_inherits_fake_dns_and_sniff_but_uses_child_rules() -> io::Result<()> {
    timeout(Duration::from_secs(20), nested::check_nested()).await?
}

#[tokio::test]
async fn fake_dns_sniff_routes_without_rewriting_restored_targets() -> io::Result<()> {
    for protocol in ["socks", "http"] {
        for (sniff, kind, pipelined) in SNIFF_CASES {
            let case = format!("{protocol}/{kind}/sniff={sniff}/pipelined={pipelined}");
            eprintln!("running {case}");
            timeout(
                Duration::from_secs(10),
                fake_dns_sniff_case(protocol, SniffOptions { sniff, pipelined }, kind),
            )
            .await
            .unwrap_or_else(|_| panic!("{case}: timed out"))
            .unwrap_or_else(|error| panic!("{case}: {error}"));
        }
    }
    Ok(())
}

async fn fake_dns_sniff_case(
    protocol: &str,
    SniffOptions { sniff, pipelined }: SniffOptions,
    kind: &str,
) -> io::Result<()> {
    let exit = TcpListener::bind("0.0.0.0:0").await?;
    let exit_port = exit.local_addr()?.port();
    let real_dns = UdpSocket::bind("0.0.0.0:0").await?;
    let dns_port = real_dns.local_addr()?.port();
    let mut ports = PortHelper::new();
    let (_, port) = ports.get_localhost_listener_port();
    let config = sniff_config(protocol, sniff, kind, (port, dns_port, exit_port));
    let (_process, _config) = start_blazecore_server(&config.to_string())?;
    ports.wait_for_all_ports().await?;

    let unknown: SocketAddrV4 = "198.18.0.250:443".parse().unwrap();
    assert_unknown_fake_ip_rejected(port, protocol, unknown).await?;
    let fake_target = query_fake_ip_over_tcp(port, protocol, unknown).await?;
    let payload = sniff_payload(kind);
    tokio::try_join!(
        assert_restored_upstream(&exit, &payload),
        assert_restored_client(port, (protocol, kind), pipelined, fake_target, &payload),
    )?;
    assert_dns_idle(real_dns).await
}

fn sniff_payload(kind: &str) -> Vec<u8> {
    match kind {
        "http" | "supplied-hostname-http" => http_request(),
        "http-duplicate" => {
            b"GET / HTTP/1.1\r\nHost: sniff.invalid\r\nHost: other.invalid\r\n\r\n".to_vec()
        }
        "http-invalid-target" => b"GET /bad%zz HTTP/1.1\r\nHost: sniff.invalid\r\n\r\n".to_vec(),
        "http-missing" => b"GET / HTTP/1.1\r\n\r\n".to_vec(),
        "http-partial" => b"GET / HTTP/1.1\r\nHost: sniff.invalid\r\n".to_vec(),
        "tls" | "supplied-hostname" => hello(),
        "no-sni" => hello_with_sni(false),
        "partial" => hello()[..5].to_vec(),
        _ => b"not TLS".to_vec(),
    }
}

async fn assert_dns_idle(real_dns: tokio::net::UdpSocket) -> io::Result<()> {
    assert!(
        timeout(Duration::from_millis(20), real_dns.recv(&mut [0; 512]))
            .await
            .is_err()
    );
    Ok(())
}

async fn assert_unknown_fake_ip_rejected(
    port: u16,
    protocol: &str,
    unknown: SocketAddrV4,
) -> io::Result<()> {
    use super::plain_tcp_relay::send_request_to;

    for prefix in [Vec::new(), hello(), http_request()] {
        let mut client = TcpStream::connect(("127.0.0.1", port)).await?;
        send_request_to(&mut client, protocol, unknown, &prefix).await?;
        let mut reply = Vec::new();
        if let Err(error) = client.read_to_end(&mut reply).await {
            assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        }
        if protocol == "socks" {
            assert_eq!(reply, [5, 4, 0, 1, 0, 0, 0, 0, 0, 0]);
        } else {
            assert!(
                reply.is_empty(),
                "unknown fake address received an optimistic reply"
            );
        }
    }
    Ok(())
}

async fn query_fake_ip_over_tcp(
    port: u16,
    protocol: &str,
    unknown: SocketAddrV4,
) -> io::Result<SocketAddrV4> {
    use super::plain_tcp_relay::request_to;

    // The same unknown address at port 53 must dispatch locally before restoration or rules.
    let mut dns = TcpStream::connect(("127.0.0.1", port)).await?;
    request_to(
        &mut dns,
        protocol,
        SocketAddrV4::new(*unknown.ip(), 53),
        &[],
    )
    .await?;
    let first = dns_query(41, false);
    dns.write_all(&first[..1]).await?;
    for chunk in first[1..].chunks(3) {
        dns.write_all(chunk).await?;
    }
    dns.write_all(&dns_query(42, true)).await?;
    assert_consistent_answers(dns).await
}

async fn assert_consistent_answers(mut dns: tokio::net::TcpStream) -> io::Result<SocketAddrV4> {
    let mut fake_ip = None;
    for id in [41, 42] {
        let ip = read_fake_dns_answer(&mut dns, id).await?;
        if let Some(previous) = fake_ip {
            assert_eq!(previous, ip);
        }
        fake_ip = Some(ip);
    }
    dns.shutdown().await?;
    Ok(SocketAddrV4::new(fake_ip.unwrap(), 443))
}

async fn read_fake_dns_answer(dns: &mut TcpStream, id: u16) -> io::Result<std::net::Ipv4Addr> {
    let length = dns.read_u16().await?;
    let mut response = vec![0; length as usize];
    dns.read_exact(&mut response).await?;
    let response = Message::from_vec(&response).map_err(io::Error::other)?;
    assert_eq!(response.metadata.id, id);
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(response.answers.len(), 1);
    let RData::A(ip) = &response.answers[0].data else {
        panic!("missing synthesized A record")
    };
    assert_eq!(ip.0.octets()[..2], [198, 18]);
    Ok(ip.0)
}

async fn request_supplied_hostname(client: &mut TcpStream, protocol: &str) -> io::Result<()> {
    if protocol == "http" {
        client
            .write_all(
                b"CONNECT restored.invalid:443 HTTP/1.1\r\nHost: restored.invalid:443\r\n\r\n",
            )
            .await?;
        let mut headers = Vec::new();
        while !headers.ends_with(b"\r\n\r\n") {
            headers.push(client.read_u8().await?);
        }
        assert!(headers.starts_with(b"HTTP/1.1 200"));
    } else {
        socks_hostname(client).await?;
    }
    Ok(())
}

async fn assert_restored_upstream(exit: &TcpListener, expected: &[u8]) -> io::Result<()> {
    let (mut socket, _) = exit.accept().await?;
    accept_restored_socks_request(&mut socket).await?;
    let mut received = Vec::new();
    socket.read_to_end(&mut received).await?;
    assert_eq!(received, expected);
    socket.write_all(b"after half-close").await?;
    socket.shutdown().await
}

async fn accept_restored_socks_request(socket: &mut TcpStream) -> io::Result<()> {
    let mut greeting = [0; 3];
    socket.read_exact(&mut greeting).await?;
    assert_eq!(greeting, [5, 1, 0]);
    socket.write_all(&[5, 0]).await?;
    let mut header = [0; 4];
    socket.read_exact(&mut header).await?;
    assert_eq!(header, [5, 1, 0, 3]);
    let length = socket.read_u8().await?;
    let mut hostname = vec![0; length as usize];
    socket.read_exact(&mut hostname).await?;
    assert_eq!(hostname, b"restored.invalid");
    assert_eq!(socket.read_u16().await?, 443);
    socket
        .write_all(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00greeting")
        .await?;
    Ok(())
}

async fn assert_restored_client(
    port: u16,
    (protocol, kind): (&str, &str),
    pipelined: bool,
    fake_target: SocketAddrV4,
    payload: &[u8],
) -> io::Result<()> {
    use super::plain_tcp_relay::request_to;

    let mut client = TcpStream::connect(("127.0.0.1", port)).await?;
    if kind.starts_with("supplied-hostname") {
        request_supplied_hostname(&mut client, protocol).await?;
    } else {
        request_to(
            &mut client,
            protocol,
            fake_target,
            if pipelined { payload } else { &[] },
        )
        .await?;
    }
    verify_restored_client_relay(&mut client, kind, pipelined, payload).await
}

async fn verify_restored_client_relay(
    client: &mut TcpStream,
    kind: &str,
    pipelined: bool,
    payload: &[u8],
) -> io::Result<()> {
    if !pipelined && kind != "server-first" {
        client.write_all(payload).await?;
    }
    let mut response = Vec::new();
    if matches!(kind, "server-first" | "partial" | "http-partial") {
        response.resize(8, 0);
        client.read_exact(&mut response).await?;
        assert_eq!(response, b"greeting");
        if kind == "server-first" {
            client.write_all(payload).await?;
        }
    }
    client.shutdown().await?;
    client.read_to_end(&mut response).await?;
    assert_eq!(response, b"greetingafter half-close");
    Ok(())
}

#[tokio::test]
async fn listener_config_enables_route_only_sniffing_for_gated_and_pipelined_clients()
-> io::Result<()> {
    for (protocol, kind, bytes) in [
        ("socks", "tls", hello()),
        ("http", "tls", hello()),
        ("socks", "http", http_request()),
        ("http", "http", http_request()),
    ] {
        listener_cases(protocol, kind, &bytes).await;
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct SniffOptions {
    sniff: bool,
    pipelined: bool,
}

#[path = "hostname_sniffing/nested.rs"]
mod nested;

const SNIFF_CASES: [(bool, &str, bool); 18] = [
    (false, "tls", true),
    (false, "http", true),
    (true, "http", true),
    (true, "http", false),
    (true, "http-duplicate", false),
    (true, "http-invalid-target", false),
    (true, "http-missing", false),
    (true, "http-partial", false),
    (true, "supplied-hostname-http", false),
    (true, "tls", true),
    (true, "tls", false),
    (true, "plain", true),
    (true, "plain", false),
    (true, "no-sni", true),
    (true, "no-sni", false),
    (true, "partial", false),
    (true, "server-first", false),
    (true, "supplied-hostname", false),
];

async fn socks_hostname(client: &mut TcpStream) -> io::Result<()> {
    client.write_all(&[5, 1, 0]).await?;
    let mut method = [0; 2];
    client.read_exact(&mut method).await?;
    assert_eq!(method, [5, 0]);
    client
        .write_all(b"\x05\x01\x00\x03\x10restored.invalid\x01\xbb")
        .await?;
    let mut reply = [0; 10];
    client.read_exact(&mut reply).await?;
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    Ok(())
}

#[path = "hostname_sniffing/routing.rs"]
mod routing;
use routing::*;
