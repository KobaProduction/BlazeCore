use super::*;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

pub(super) async fn capture(remote: u16, tls: bool) -> io::Result<CaptureSession> {
    let listener = TcpListener::bind("0.0.0.0:0").await?;
    let port = listener.local_addr()?.port();
    let (sender, receiver) = mpsc::unbounded_channel();
    let mut tasks = JoinSet::new();
    tasks.spawn(capture_loop(listener, remote, tls, sender));
    Ok((port, receiver, tasks))
}

pub(super) fn check_capture(
    request: &str,
    header: Option<&str>,
    expected_max: usize,
    client: Kind,
    destination: (u8, SocketAddr),
) {
    let decoded = decode_header(request, header);
    // Xray sends no early data unless the complete 26-byte IPv4 VLESS header fits.
    if expected_max == 0 || (client == Kind::Xray && expected_max < 26) {
        assert!(decoded.is_empty());
        return;
    }
    check_prefix(decoded, client, expected_max, destination);
}

pub(super) fn check_prefix(
    decoded: Vec<u8>,
    client: Kind,
    expected_max: usize,
    destination: (u8, SocketAddr),
) {
    let (command, target) = destination;
    // Independent VLESS version + UUID + empty addons, not the production encoder.
    let mut expected = vec![
        0, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x41, 0x11, 0x81, 0x11, 0x11, 0x11, 0x11, 0x11,
        0x11, 0x11, 0,
    ];
    verify_common_prefix(&expected, &decoded, expected_max);
    if client == Kind::BlazeCore {
        let SocketAddr::V4(target) = target else {
            panic!("expected IPv4 fixture")
        };
        expected.push(command);
        expected.extend(target.port().to_be_bytes());
        expected.push(1);
        expected.extend(target.ip().octets());
        expected.truncate(expected_max);
        assert_eq!(decoded, expected, "wrong BlazeCore first-flight prefix");
    }
}

fn verify_common_prefix(expected: &[u8], decoded: &[u8], expected_max: usize) {
    let common = expected.len().min(expected_max);
    assert!(
        decoded.len() >= common,
        "truncated early prefix: {decoded:?}"
    );
    assert!(decoded.len() <= expected_max);
    assert_eq!(&decoded[..common], &expected[..common]);
}

pub(super) fn decode_header(request: &str, header: Option<&str>) -> Vec<u8> {
    let first = request.lines().next().unwrap();
    let encoded = if let Some(header) = header {
        assert_eq!(first, "GET /ws HTTP/1.1");
        request
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(key, _)| key.eq_ignore_ascii_case(header))
            .map(|(_, value)| value.trim())
            .unwrap_or("")
    } else {
        first
            .strip_prefix("GET /ws")
            .unwrap()
            .strip_suffix(" HTTP/1.1")
            .unwrap()
    };
    URL_SAFE_NO_PAD.decode(encoded).unwrap()
}

pub(super) async fn capture_loop(
    listener: tokio::net::TcpListener,
    remote: u16,
    tls: bool,
    sender: mpsc::UnboundedSender<String>,
) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            _accepted = listener.accept() => {
                let (client, _) = _accepted.unwrap();
                let sender = sender.clone();
                connections.spawn(forward_client(client,remote,tls,sender));
            }
            _result = connections.join_next(), if !connections.is_empty() => {
                _result.unwrap().unwrap();
            }
        }
    }
}

pub(super) async fn forward_client(
    mut client: tokio::net::TcpStream,
    remote: u16,
    tls: bool,
    sender: mpsc::UnboundedSender<String>,
) {
    let mut server = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, remote))
        .await
        .unwrap();
    if !tls {
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            assert!(header.len() < 32768);
            let Ok(byte) = client.read_u8().await else {
                return;
            };
            header.push(byte);
        }
        sender
            .send(String::from_utf8(header.clone()).unwrap())
            .unwrap();
        server.write_all(&header).await.unwrap();
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
}

type CaptureSession = (u16, Captures, JoinSet<()>);
