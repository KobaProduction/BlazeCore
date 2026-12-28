//! A TCP handshake alone does not make an XHTTP proxy address usable.
use std::{io, net::SocketAddr, path::Path, time::Duration};

use blazecore_test_support::{
    certs::generate_test_cert_files, test_fixture::start_blazecore_server, xray,
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const REQUEST: &[u8] = b"one request";
const RESPONSE: &[u8] = b"response via the second address";

#[tokio::test]
async fn retries_next_proxy_ip_after_tls_eof() -> io::Result<()> {
    let origin = TcpListener::bind("127.0.0.1:0").await?;
    let socks = TcpListener::bind("127.0.0.1:0").await?;
    let proxy = TcpListener::bind("127.0.0.1:0").await?;
    let port = proxy.local_addr()?.port();
    let first = TcpListener::bind(("::1", port)).await?;
    let entry = socks.local_addr()?;
    let (cert, key) = generate_test_cert_files()?;
    let config = document(entry, port, &cert, &key);
    drop((proxy, socks));
    let _server = start_blazecore_server(&config.to_string())?;
    xray::wait_socks(entry).await?;
    timeout(Duration::from_secs(10), exchange(entry, first, origin)).await?
}

fn document(entry: SocketAddr, port: u16, cert: &Path, key: &Path) -> Value {
    let tls = json!({"type":"tls", "default_target":{"cert":cert,"key":key,"protocol":xhttp()}});
    let client =
        json!({"type":"tls","verify":false,"sni_hostname":"test.local","protocol":xhttp()});
    json!({
        "version":1,
        "dns":{"proxy_bootstrap":"edge","groups":{"edge":{
            "servers":"udp://127.0.0.1:9","hosts":{"proxy.test":["::1","127.0.0.1"]}
        }}},
        "inbounds":{
            "entry":{"listen":entry,"protocol":{"type":"socks"},"routing":"tunnel"},
            "peer":{"listen":format!("127.0.0.1:{port}"),"protocol":tls,"routing":"exit"}
        },
        "outbounds":{"edge":{"server":format!("proxy.test:{port}"),"protocol":client}},
        "routing":{
            "tunnel":{"default":{"type":"route","target":"edge"}},
            "exit":{"default":{"type":"route","target":"direct"}}
        }
    })
}

fn xhttp() -> Value {
    json!({
        "type":"xhttp","path":"/fallback","host":"test.local",
        "http_version":"h2","mode":"packet-up",
        "protocol":{"type":"vless","user_id":"550e8400-e29b-41d4-a716-446655440000"}
    })
}

async fn exchange(entry: SocketAddr, first: TcpListener, origin: TcpListener) -> io::Result<()> {
    let target = origin.local_addr()?;
    let (_, _, stream) = tokio::try_join!(
        close_after_client_hello(first),
        request(entry, target),
        respond(&origin),
    )?;
    // A replay on the same connection or a second queued connection is a failure.
    match stream.try_read(&mut [0]) {
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
        result => assert_eq!(result?, 0, "replayed payload"),
    }
    assert_eq!(
        origin.into_std()?.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    Ok(())
}

async fn close_after_client_hello(first: TcpListener) -> io::Result<()> {
    let (mut stream, _) = first.accept().await?;
    // Drain the entire record so closing the socket sends FIN rather than RST.
    let mut header = [0; 5];
    stream.read_exact(&mut header).await?;
    assert_eq!(header[0], 22, "expected TLS handshake");
    let len = u16::from_be_bytes([header[3], header[4]]);
    let mut record = vec![0; usize::from(len)];
    stream.read_exact(&mut record).await?;
    assert_eq!(record.first(), Some(&1), "expected ClientHello");
    stream.shutdown().await
}

async fn request(entry: SocketAddr, target: SocketAddr) -> io::Result<()> {
    let mut stream = xray::connect(entry, target).await?;
    stream.write_all(REQUEST).await?;
    let mut reply = [0; RESPONSE.len()];
    stream.read_exact(&mut reply).await?;
    assert_eq!(reply, RESPONSE);
    Ok(())
}

async fn respond(origin: &TcpListener) -> io::Result<TcpStream> {
    let (mut stream, _) = origin.accept().await?;
    let mut request = [0; REQUEST.len()];
    stream.read_exact(&mut request).await?;
    assert_eq!(request, REQUEST);
    stream.write_all(RESPONSE).await?;
    Ok(stream)
}
