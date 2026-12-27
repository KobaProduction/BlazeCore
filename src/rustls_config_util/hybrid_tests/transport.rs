use super::*;
use crate::crypto::{CryptoTlsStream, TlsConnection, TlsReadMode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[tokio::test]
async fn crypto_stream_handles_fragmented_hybrid_handshakes() {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        for name in ["X25519MLKEM768", "SecP256r1MLKEM768"] {
            fragmented(name).await;
        }
    })
    .await
    .unwrap();
}
async fn fragmented(name: &str) {
    let (client, server) = connections(name);
    let (client_io, server_io) = tokio::io::duplex(43);
    let (mut client, mut server) = tokio::try_join!(
        CryptoTlsStream::handshake(client_io, client, TlsReadMode::Stream, &[]),
        CryptoTlsStream::handshake(server_io, server, TlsReadMode::Stream, &[]),
    )
    .unwrap();
    let send = async {
        client.write_all(b"hybrid").await.unwrap();
        client.flush().await.unwrap();
    };
    let receive = async {
        let mut data = [0; 6];
        server.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"hybrid");
    };
    tokio::join!(send, receive);
}
fn connections(name: &str) -> (TlsConnection, TlsConnection) {
    let (client, mut server) = configs(name, name);
    // Keep this tiny duplex focused on handshake fragmentation, not post-handshake tickets.
    server.send_tls13_tickets = 0;
    let client = TlsConnection::new(
        ClientConnection::new(Arc::new(client), "localhost".try_into().unwrap()).unwrap(),
    );
    let server = TlsConnection::new(ServerConnection::new(Arc::new(server)).unwrap());
    (client, server)
}
#[tokio::test]
async fn quic_hybrid_data_and_disjoint_group_rejection() {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        for (client_name, server_name, success) in [
            ("X25519MLKEM768", "X25519MLKEM768", true),
            ("SecP256r1MLKEM768", "SecP256r1MLKEM768", true),
            ("X25519MLKEM768", "X25519", false),
            ("X25519", "SecP256r1MLKEM768", false),
            ("", "X25519", true),
        ] {
            check_quic(client_name, server_name, success).await;
        }
    })
    .await
    .unwrap();
}
fn endpoints(client_name: &str, server_name: &str) -> (quinn::Endpoint, quinn::Endpoint) {
    let (client, server) = configs(client_name, server_name);
    let server = quinn::crypto::rustls::QuicServerConfig::try_from(server).unwrap();
    let server = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(server)),
        "0.0.0.0:0".parse().unwrap(),
    )
    .unwrap();
    let client = {
        let config = quinn::crypto::rustls::QuicClientConfig::try_from(client).unwrap();
        let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(config)));
        endpoint
    };
    (client, server)
}
async fn check_quic(client_name: &str, server_name: &str, success: bool) {
    let (client, server) = endpoints(client_name, server_name);
    let target = (
        std::net::Ipv4Addr::LOCALHOST,
        server.local_addr().unwrap().port(),
    )
        .into();
    let connect = client.connect(target, "localhost").unwrap();
    let accept = async { server.accept().await.unwrap().await };
    let (outbound, inbound) = tokio::join!(connect, accept);
    assert_eq!(outbound.is_ok(), success);
    assert_eq!(inbound.is_ok(), success);
    if success {
        send_quic(outbound.unwrap(), inbound.unwrap()).await;
    }
    client.close(0u32.into(), b"done");
    server.close(0u32.into(), b"done");
    client.wait_idle().await;
    server.wait_idle().await;
}
async fn send_quic(outbound: quinn::Connection, inbound: quinn::Connection) {
    let mut send = outbound.open_uni().await.unwrap();
    send.write_all(b"quic hybrid").await.unwrap();
    send.finish().unwrap();
    let mut receive = inbound.accept_uni().await.unwrap();
    assert_eq!(receive.read_to_end(1024).await.unwrap(), b"quic hybrid");
}
