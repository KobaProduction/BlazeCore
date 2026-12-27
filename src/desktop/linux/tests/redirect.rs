use super::*;
pub(super) async fn redirect_dual_stack_limit(
    port: u16,
    session: &Session,
    admission: &tokio::sync::Semaphore,
) -> io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let before = redirect_counts(session).await?;
    let mut first = tokio::net::TcpStream::connect(("198.51.100.2", port)).await?;
    first.write_all(b"one").await?;
    let mut bytes = [0; 3];
    tokio::time::timeout(Duration::from_secs(3), first.read_exact(&mut bytes)).await??;
    assert_eq!(&bytes, b"one");
    verify_tun_blocked().await;
    verify_ipv6_tcp_waits_for_redirect(port, session, &mut bytes).await?;
    first.write_all(b"one").await?;
    tokio::time::timeout(Duration::from_secs(3), first.read_exact(&mut bytes)).await??;
    verify_redirect_counters(session, before).await?;
    close_limited_tcp(first, admission).await?;
    verify_redirect_waits_for_tun(port, admission, &mut bytes).await
}

async fn verify_ipv6_tcp_waits_for_redirect(
    port: u16,
    session: &Session,
    bytes: &mut [u8; 3],
) -> io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    if session.redirect_ports[1].is_some() {
        let mut second = tokio::net::TcpStream::connect(("fd00:2::2", port)).await?;
        let _ = second.write_all(b"two").await;
        assert!(
            !matches!(tokio::time::timeout(Duration::from_secs(2), second.read(bytes)).await?, Ok(n) if n > 0),
            "{}",
            run(
                "nft",
                &["-j", "list", "table", "inet", &session.record.table()]
            )?
        );
    } else {
        verify_v6_blocked(port).await;
    }
    Ok(())
}

async fn verify_redirect_counters(session: &Session, before: [Option<u64>; 2]) -> io::Result<()> {
    let after = redirect_counts(session).await?;
    for family in 0..2 {
        if session.redirect_ports[family].is_some() {
            assert!(
                after[family].unwrap() > before[family].unwrap(),
                "flow must traverse REDIRECT: {before:?} -> {after:?}"
            );
        } else {
            assert_eq!(after[family], None, "fallback must have no REDIRECT rule");
        }
    }
    Ok(())
}

async fn close_limited_tcp(
    stream: tokio::net::TcpStream,
    admission: &tokio::sync::Semaphore,
) -> io::Result<()> {
    socket2::SockRef::from(&stream).set_linger(Some(Duration::ZERO))?;
    drop(stream);
    drop(
        tokio::time::timeout(Duration::from_secs(3), admission.acquire())
            .await?
            .unwrap(),
    );
    Ok(())
}

async fn open_checked_tun_dns() -> io::Result<tokio::net::TcpStream> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut dns = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::TcpStream::connect(("fd73::2", 53)),
    )
    .await??;
    let query = hickory_resolver::proto::op::Message::query()
        .to_vec()
        .unwrap();
    dns.write_u16(query.len() as u16).await?;
    dns.write_all(&query).await?;
    let length = tokio::time::timeout(Duration::from_secs(3), dns.read_u16()).await??;
    let mut answer = vec![0; length as usize];
    dns.read_exact(&mut answer).await?;
    check_format_error(&answer);
    Ok(dns)
}

async fn verify_redirect_waits_for_tun(
    port: u16,
    admission: &tokio::sync::Semaphore,
    bytes: &mut [u8; 3],
) -> io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let dns = open_checked_tun_dns().await?;
    assert_eq!(admission.available_permits(), 0);
    let mut redirected = tokio::net::TcpStream::connect(("198.51.100.2", port)).await?;
    let _ = redirected.write_all(b"two").await;
    assert!(
        !matches!(tokio::time::timeout(Duration::from_secs(2), redirected.read(bytes)).await?, Ok(n) if n > 0),
        "REDIRECT admitted TCP while TUN held the only permit",
    );
    close_limited_tcp(dns, admission).await
}

pub(super) async fn firewall_listing(session: &Session) -> io::Result<serde_json::Value> {
    let bytes = command::run(
        session.journal.lease(),
        &session.nft,
        &["-j", "list", "table", "inet", &session.record.table()],
        &[],
    )
    .await?;
    serde_json::from_slice(&bytes).map_err(io::Error::other)
}

pub(super) async fn redirect_counts(session: &Session) -> io::Result<[Option<u64>; 2]> {
    let listing = firewall_listing(session).await?;
    let mut counts = [None; 2];
    for rule in listing["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|entry| entry.get("rule"))
    {
        if rule["chain"] != "redirect" {
            continue;
        }
        count_redirect(rule, &mut counts);
    }
    Ok(counts)
}

async fn probe_process_capture(
    target: std::net::SocketAddr,
    expected: &[u8; 7],
) -> Result<(), (&'static str, io::Error)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let stage = |name| move |error| (name, error);
    let timeout = Duration::from_secs(3);
    let mut stream = tokio::time::timeout(timeout, tokio::net::TcpStream::connect(target))
        .await
        .map_err(|error| ("TCP connect timeout", error.into()))?
        .map_err(stage("TCP connect"))?;
    stream
        .write_all(b"process")
        .await
        .map_err(stage("TCP write"))?;
    let mut bytes = [0; 7];
    tokio::time::timeout(timeout, stream.read_exact(&mut bytes))
        .await
        .map_err(|error| ("TCP read timeout", error.into()))?
        .map_err(stage("TCP read"))?;
    assert_eq!(&bytes, expected);

    probe_udp(target, expected, &mut bytes).await
}
async fn probe_udp(
    target: std::net::SocketAddr,
    expected: &[u8; 7],
    bytes: &mut [u8; 7],
) -> Result<(), (&'static str, io::Error)> {
    let stage = |name| move |error| (name, error);
    let timeout = Duration::from_secs(3);
    let socket = probe_socket(target).await.map_err(stage("UDP bind"))?;
    socket
        .send_to(b"process", target)
        .await
        .map_err(stage("UDP send"))?;
    let (length, peer) = tokio::time::timeout(timeout, socket.recv_from(bytes))
        .await
        .map_err(|error| ("UDP receive timeout", error.into()))?
        .map_err(stage("UDP receive"))?;
    assert_eq!(peer, target);
    assert_eq!(&bytes[..length], expected);
    Ok(())
}

async fn probe_socket(target: std::net::SocketAddr) -> io::Result<tokio::net::UdpSocket> {
    let bind = if target.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    tokio::net::UdpSocket::bind(bind).await
}

pub(super) async fn captured_process_traffic(
    child: &mut tokio::process::Child,
    phase: &str,
    shutdown_signal: libc::c_int,
    port: u16,
    expected: &[u8; 7],
) -> io::Result<()> {
    for destination in ["198.51.100.2", "fd00:2::2"] {
        let target = std::net::SocketAddr::new(destination.parse().unwrap(), port);
        for attempt in 1..=4 {
            if let Err((operation, error)) = probe_process_capture(target, expected).await {
                eprintln!(
                    "managed process capture failed: phase={phase}, shutdown_signal={shutdown_signal}, target={target}, attempt={attempt}, operation={operation}, child={:?}: {error}",
                    child.try_wait(),
                );
                report_capture();
                return Err(error);
            }
        }
    }
    Ok(())
}

pub(super) fn process_capture_rules() -> io::Result<Vec<serde_json::Value>> {
    let ruleset: serde_json::Value =
        serde_json::from_str(&run("nft", &["-j", "list", "ruleset"])?)?;
    let entries = ruleset["nftables"]
        .as_array()
        .ok_or_else(|| io::Error::other("nft ruleset has no entries"))?;
    Ok(entries
        .iter()
        .filter_map(|entry| entry.get("rule"))
        .filter(|rule| {
            rule["table"]
                .as_str()
                .is_some_and(|table| table.starts_with("blazecore_"))
                && rule["expr"].as_array().is_some_and(|expressions| {
                    expressions.iter().any(|expression| {
                        expression.get("counter").is_some() || expression.get("redirect").is_some()
                    })
                })
        })
        .cloned()
        .collect())
}

fn managed_loopback_listeners() -> [io::Result<Vec<u16>>; 2] {
    // /proc/net/tcp{,6} prints the address as native-endian 32-bit words.
    let ipv4 = u32::from_ne_bytes(std::net::Ipv4Addr::LOCALHOST.octets());
    let ipv6_tail = u32::from_ne_bytes([0, 0, 0, 1]);
    [
        loopback_listeners("/proc/net/tcp", &format!("{ipv4:08X}")),
        loopback_listeners(
            "/proc/net/tcp6",
            &format!("{}{ipv6_tail:08X}", "0".repeat(24)),
        ),
    ]
}

fn loopback_listeners(path: &str, address: &str) -> io::Result<Vec<u16>> {
    Ok(std::fs::read_to_string(path)?
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_ascii_whitespace().skip(1);
            let (local_address, port) = fields.next()?.split_once(':')?;
            let state = fields.nth(1)?;
            if local_address == address && state == "0A" {
                u16::from_str_radix(port, 16).ok()
            } else {
                None
            }
        })
        .collect())
}

async fn verify_tun_blocked() {
    assert!(
        tokio::time::timeout(
            Duration::from_millis(200),
            tokio::net::TcpStream::connect(("10.233.0.2", 53)),
        )
        .await
        .is_err(),
        "TUN admitted TCP while REDIRECT held the only permit",
    );
}
async fn verify_v6_blocked(port: u16) {
    assert!(
        tokio::time::timeout(
            Duration::from_millis(200),
            tokio::net::TcpStream::connect(("fd00:2::2", port)),
        )
        .await
        .is_err(),
        "IPv6 TUN admitted TCP while IPv4 REDIRECT held the only permit"
    );
}
fn check_format_error(answer: &[u8]) {
    assert_eq!(
        hickory_resolver::proto::op::Message::from_vec(answer)
            .unwrap()
            .response_code,
        hickory_resolver::proto::op::ResponseCode::FormErr,
    );
}
fn count_redirect(rule: &serde_json::Value, counts: &mut [Option<u64>; 2]) {
    let expressions = rule["expr"].as_array().unwrap();
    let ipv6 = expressions
        .iter()
        .any(|expr| expr["match"]["left"]["rt"]["family"] == "ip6");
    counts[usize::from(ipv6)] = Some(
        expressions
            .iter()
            .find_map(|expr| expr["counter"]["packets"].as_u64())
            .unwrap(),
    );
}
fn report_capture() {
    eprintln!(
        "managed nft counters and REDIRECT rules: {:?}",
        process_capture_rules()
    );
    eprintln!(
        "managed loopback listener ports: {:?}",
        managed_loopback_listeners()
    );
}
