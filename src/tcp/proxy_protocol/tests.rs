use super::*;
use crate::async_stream::AsyncStream;
use serde_json::json;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

const V1: &[u8] = b"PROXY TCP4 192.0.2.1 198.51.100.2 12345 443\r\n";
const V2: &[u8] =
    b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c\xc0\0\x02\x01\xc6\x33\x64\x02\x30\x39\x01\xbb";
const HTTP: &[u8] = b"GET / HTTP/1.1\r\nX-Forwarded-For: 192.0.2.44\r\n\r\n";

fn ipv4() -> Endpoints {
    Endpoints {
        source: "192.0.2.1:12345".parse().unwrap(),
        destination: "198.51.100.2:443".parse().unwrap(),
    }
}

fn ipv6() -> Endpoints {
    Endpoints {
        source: "[2001:db8::1]:65535".parse().unwrap(),
        destination: "[2001:db8:1::2]:0".parse().unwrap(),
    }
}

fn config(peer: &str) -> Config {
    serde_json::from_value(json!({"trusted_peers":[peer]})).unwrap()
}

async fn sockets() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (writer, (reader, _)) =
        tokio::try_join!(TcpStream::connect(address), listener.accept()).unwrap();
    (writer, reader)
}

async fn trusted() -> (TcpStream, Trusted) {
    let (writer, reader) = sockets().await;
    (writer, config("127.0.0.1/32").authorize(reader).unwrap())
}

#[test]
fn trust_requires_explicit_canonical_peers_and_matches_mapped_ipv4() {
    for peers in [
        json!([]),
        json!(["0.0.0.0/0"]),
        json!(["::/0"]),
        json!(["192.0.2.1/24"]),
        json!(["::ffff:192.0.2.1/128"]),
        json!(["proxy.example"]),
        json!(vec!["192.0.2.1/32"; 257]),
    ] {
        assert!(serde_json::from_value::<Config>(json!({"trusted_peers": peers})).is_err());
    }
    let peers = config("192.0.2.0/24");
    assert!(peers.trusts("::ffff:192.0.2.1".parse().unwrap()));
    assert!(!peers.trusts("192.0.3.1".parse().unwrap()));
    assert!(config("2001:db8::/32").trusts(ipv6().source.ip()));
}

#[test]
fn only_network_inbounds_allow_proxy_protocol() {
    use crate::config::{TcpConfig, transport::ServerTcpConfig};
    let tcp = json!({"proxy_protocol":{"trusted_peers":["127.0.0.1/32"]}});
    assert!(serde_json::from_value::<TcpConfig>(tcp.clone()).is_err());
    assert!(
        serde_json::from_value::<ServerTcpConfig>(json!({}))
            .unwrap()
            .proxy_protocol
            .is_none()
    );
    let invalid = json!({"proxy_protocol": null});
    assert!(serde_json::from_value::<ServerTcpConfig>(invalid).is_err());
    check_listeners(tcp);
}

fn check_listeners(tcp: serde_json::Value) {
    use crate::config::create_server_configs;
    for (mut server, valid) in [
        (json!({"path":"/tmp/listener"}), false),
        (json!({"address":"127.0.0.1:443","transport":"quic"}), false),
        (json!({"address":"127.0.0.1:443"}), true),
    ] {
        server["protocol"] = json!({"type":"http"});
        server["tcp_settings"] = tcp.clone();
        let configs = serde_json::from_value(json!([server])).unwrap();
        assert_eq!(create_server_configs(configs).is_ok(), valid);
    }
}

#[tokio::test]
async fn untrusted_socket_is_rejected_before_receiving_any_header() {
    let (_writer, reader) = sockets().await;
    assert!(config("192.0.2.0/24").authorize(reader).is_none());
}

#[tokio::test(start_paused = true)]
async fn incomplete_header_has_a_single_deadline() {
    let (mut writer, reader) = trusted().await;
    writer.write_all(b"PROXY TCP4 ").await.unwrap();
    let error = reader.receive().await.err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

#[test]
fn output_matches_wire_vectors_and_rejects_mixed_families() {
    let pair = ipv4();
    for (version, wire) in [(Version::V1, V1), (Version::V2, V2)] {
        assert_eq!(
            encode(version, pair.source, pair.destination).unwrap(),
            wire
        );
        assert!(encode(version, pair.source, ipv6().destination).is_err());
    }
}

#[tokio::test]
async fn only_consume_one_header_and_ignore_http_source_claims() {
    for pair in [ipv4(), ipv6()] {
        for version in [Version::V1, Version::V2] {
            let header = encode(version, pair.source, pair.destination).unwrap();
            check_forwarded(&header, pair).await;
        }
    }
}

async fn check_forwarded(header: &[u8], pair: Endpoints) {
    let (mut writer, reader) = trusted().await;
    let tail = [V1, HTTP].concat();
    let bytes = [header, &tail].concat();
    writer.write_all(&bytes).await.unwrap();
    writer.shutdown().await.unwrap();
    let mut stream = reader.receive().await.unwrap();
    assert_eq!(stream.peer_addr(), Some(pair.source));
    assert_eq!(stream.local_addr(), writer.peer_addr().ok());
    assert_eq!(stream.proxy_destination(), Some(pair.destination));
    let mut remaining = Vec::new();
    stream.read_to_end(&mut remaining).await.unwrap();
    assert_eq!(remaining, tail);
}

#[tokio::test]
async fn v2_ignores_framed_authority_tlv_and_reads_fragmented_data() {
    let mut bytes = V2.to_vec();
    bytes[15] += 6;
    bytes.extend_from_slice(b"\x02\0\x03abc");
    check_forwarded(&bytes, ipv4()).await;
    for header in [V1, bytes.as_slice()] {
        let (mut writer, reader) = trusted().await;
        let send = async {
            for byte in header {
                writer.write_u8(*byte).await.unwrap();
                tokio::task::yield_now().await;
            }
        };
        let ((), stream) = tokio::join!(send, reader.receive());
        assert_eq!(stream.unwrap().peer_addr(), Some(ipv4().source));
    }
}

#[tokio::test]
async fn health_checks_discard_address_claims_and_keep_socket_endpoints() {
    let local = b"\r\n\r\n\0\r\nQUIT\n\x20\x11\0\x03abc";
    for header in [b"PROXY UNKNOWN 1.2.3.4\r\n".as_slice(), local] {
        let (mut writer, reader) = trusted().await;
        writer.write_all(header).await.unwrap();
        let stream = reader.receive().await.unwrap();
        assert_eq!(stream.peer_addr(), Some(writer.local_addr().unwrap()));
        assert_eq!(stream.local_addr(), Some(writer.peer_addr().unwrap()));
    }
}

async fn reject(header: &[u8]) {
    let (mut writer, reader) = trusted().await;
    writer.write_all(header).await.unwrap();
    writer.shutdown().await.unwrap();
    assert!(reader.receive().await.is_err());
}

#[tokio::test]
async fn reject_missing_oversized_truncated_and_malformed_text() {
    reject(HTTP).await;
    reject(b"PROXY TCP4 192.0.2.1 198.51.100.2 1 2\n").await;
    reject(b"PROXY TCP4 192.0.2.1 198.51.100.2 1").await;
    reject(format!("PROXY UNKNOWN {}\r\n", "a".repeat(92)).as_bytes()).await;
    for bad in ["+1", "01", "65536", "80 ", "-1"] {
        reject(format!("PROXY TCP4 192.0.2.1 198.51.100.2 {bad} 2\r\n").as_bytes()).await;
    }
    reject(b"PROXY TCP6 192.0.2.1 198.51.100.2 1 2\r\n").await;
}

#[tokio::test]
async fn reject_invalid_v2_signature_command_family_size_and_tlv() {
    for (index, bad) in [
        (9, 0),
        (12, 0x11),
        (12, 0x22),
        (13, 0x12),
        (13, 0x21),
        (15, 11),
    ] {
        let mut bytes = V2.to_vec();
        bytes[index] = bad;
        reject(&bytes).await;
    }
    reject(&V2[..V2.len() - 1]).await;
    let mut invalid_tlv = V2.to_vec();
    invalid_tlv[15] += 3;
    invalid_tlv.extend_from_slice(&[0x01, 0, 1]);
    reject(&invalid_tlv).await;
}

#[tokio::test]
async fn oversized_v2_length_is_rejected_without_waiting_for_the_body() {
    let (mut writer, reader) = trusted().await;
    writer
        .write_all(b"\r\n\r\n\0\r\nQUIT\n\x21\x11\x10\x01")
        .await
        .unwrap();
    assert_eq!(
        reader.receive().await.err().unwrap().kind(),
        io::ErrorKind::InvalidData
    );
}
