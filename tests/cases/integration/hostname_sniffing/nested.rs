use super::*;
use tokio_rustls::{TlsAcceptor, TlsConnector};
struct Tls {
    files: tempfile::TempDir,
    connector: TlsConnector,
    acceptor: TlsAcceptor,
}
#[derive(Copy, Clone)]
struct Case {
    fake: bool,
    inner_http: bool,
}
pub(super) async fn check_nested() -> io::Result<()> {
    let tls = setup()?;
    for (fake, inner_http) in [(false, false), (true, false), (false, true), (true, true)] {
        run_case(&tls, Case { fake, inner_http }).await?;
    }
    Ok(())
}
fn setup() -> io::Result<Tls> {
    let cert =
        rcgen::generate_simple_self_signed(vec!["outer.example".into(), "sniff.invalid".into()])
            .map_err(io::Error::other)?;
    let files = certificate_files(cert.cert.pem(), cert.signing_key.serialize_pem())?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(cert.cert.der().clone())
        .map_err(io::Error::other)?;
    let connector = make_connector(provider.clone(), roots);
    let acceptor = make_acceptor(
        provider,
        cert.cert.der().clone(),
        cert.signing_key.serialize_der(),
    )?;
    Ok(Tls {
        files,
        connector,
        acceptor,
    })
}
fn make_connector(
    provider: Arc<rustls::crypto::CryptoProvider>,
    roots: rustls::RootCertStore,
) -> TlsConnector {
    let client_tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(client_tls))
}
async fn run_case(tls: &Tls, case: Case) -> io::Result<()> {
    let exit = TcpListener::bind("0.0.0.0:0").await?;
    let mut ports = PortHelper::new();
    let (_, port) = ports.get_localhost_listener_port();
    let config = nested_config(&tls.files, case.fake, port, exit.local_addr()?.port());
    let (_process, _config) = start_blazecore_server(&config.to_string())?;
    ports.wait_for_all_ports().await?;
    let target = if case.fake {
        fake_target(port, &tls.connector).await?
    } else {
        "192.0.2.9:443".into()
    };
    let upstream = check_upstream(&exit, case, &tls.acceptor);
    let client = check_client(port, &target, case.inner_http, &tls.connector);
    tokio::try_join!(upstream, client)?;
    Ok(())
}
fn nested_config(
    files: &tempfile::TempDir,
    fake: bool,
    port: u16,
    exit_port: u16,
) -> serde_json::Value {
    use serde_json::json;
    let cert_path = files.path().join("cert.pem");
    let key_path = files.path().join("key.pem");
    json!([
        {"client_group":"exit", "client_chains":[{"address":format!("127.0.0.1:{}", exit_port), "protocol":{"type":"socks"}}]},
        {"address":format!("0.0.0.0:{port}"), "sniff":true,
         "dns":{"fake_ip":fake, "servers":"udp://127.0.0.1:9"},
         "rules":[{"mask":"0.0.0.0/0", "action":"block"}],
         "protocol":{"type":"tls", "tls_targets":{"outer.example":{
             "cert":cert_path, "key":key_path, "protocol":{"type":"http"},
             "override_rules":[{"mask":"sniff.invalid", "client_chain":"exit"}]
         }}}}
    ])
}
async fn fake_target(port: u16, connector: &TlsConnector) -> io::Result<String> {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
    let mut dns = connector
        .connect("outer.example".try_into().unwrap(), tcp)
        .await?;
    dns.write_all(b"CONNECT dns.invalid:53 HTTP/1.1\r\nHost: dns.invalid:53\r\n\r\n")
        .await?;
    check_connect_headers(&mut dns).await?;
    dns.write_all(&dns_query(88, false)).await?;
    let length = dns.read_u16().await?;
    let mut bytes = vec![0; length as usize];
    dns.read_exact(&mut bytes).await?;
    let reply = Message::from_vec(&bytes).map_err(io::Error::other)?;
    assert_eq!(reply.metadata.id, 88);
    let RData::A(ip) = reply.answers[0].data else {
        panic!("missing fake address")
    };
    dns.shutdown().await?;
    Ok(format!("{}:443", ip.0))
}
async fn check_upstream(
    exit: &TcpListener,
    Case { fake, inner_http }: Case,
    acceptor: &TlsAcceptor,
) -> io::Result<()> {
    let (mut stream, _) = exit.accept().await?;
    let mut greeting = [0; 3];
    stream.read_exact(&mut greeting).await?;
    assert_eq!(greeting, [5, 1, 0]);
    stream.write_all(&[5, 0]).await?;
    let mut header = [0; 4];
    stream.read_exact(&mut header).await?;
    assert_eq!(&header[..3], &[5, 1, 0]);
    check_address(&mut stream, fake, header).await?;
    assert_eq!(stream.read_u16().await?, 443);
    stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    respond_nested(stream, inner_http, acceptor).await
}

async fn check_address(
    stream: &mut tokio::net::TcpStream,
    fake: bool,
    header: [u8; 4],
) -> io::Result<()> {
    if fake {
        assert_eq!(header[3], 3);
        let len = stream.read_u8().await?;
        let mut name = vec![0; len as usize];
        stream.read_exact(&mut name).await?;
        assert_eq!(name, b"restored.invalid");
    } else {
        assert_eq!(header[3], 1);
        let mut ip = [0; 4];
        stream.read_exact(&mut ip).await?;
        assert_eq!(ip, [192, 0, 2, 9]);
    }
    Ok(())
}

async fn respond_nested(
    mut stream: tokio::net::TcpStream,
    inner_http: bool,
    acceptor: &TlsAcceptor,
) -> io::Result<()> {
    if inner_http {
        let mut payload = vec![0; http_request().len()];
        stream.read_exact(&mut payload).await?;
        assert_eq!(payload, http_request());
        stream.write_all(b"nested reply").await?;
        stream.shutdown().await
    } else {
        let mut tls = acceptor.accept(stream).await?;
        assert_eq!(tls.get_ref().1.server_name(), Some("sniff.invalid"));
        let mut payload = [0; 12];
        tls.read_exact(&mut payload).await?;
        assert_eq!(&payload, b"nested hello");
        tls.write_all(b"nested reply").await?;
        tls.shutdown().await
    }
}
async fn check_client(
    port: u16,
    target: &str,
    inner_http: bool,
    connector: &TlsConnector,
) -> io::Result<()> {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
    let mut outer = connector
        .connect("outer.example".try_into().unwrap(), tcp)
        .await?;
    outer
        .write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
        .await?;
    check_connect_headers(&mut outer).await?;
    if inner_http {
        nested_exchange(outer, &http_request()).await
    } else {
        let inner = connector
            .connect("sniff.invalid".try_into().unwrap(), outer)
            .await?;
        nested_exchange(inner, b"nested hello").await
    }
}

fn make_acceptor(
    provider: Arc<rustls::crypto::CryptoProvider>,
    cert: rustls::pki_types::CertificateDer<'static>,
    key: Vec<u8>,
) -> io::Result<TlsAcceptor> {
    let server_tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert],
            rustls::pki_types::PrivatePkcs8KeyDer::from(key).into(),
        )
        .map_err(io::Error::other)?;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls));
    Ok(acceptor)
}

async fn check_connect_headers(
    outer: &mut tokio_rustls::client::TlsStream<TcpStream>,
) -> io::Result<()> {
    let mut headers = Vec::new();
    while !headers.ends_with(b"\r\n\r\n") {
        headers.push(outer.read_u8().await?);
    }
    assert!(headers.starts_with(b"HTTP/1.1 200"));
    Ok(())
}

fn certificate_files(certificate: String, key: String) -> io::Result<tempfile::TempDir> {
    let files = tempfile::tempdir()?;
    let cert_path = files.path().join("cert.pem");
    let key_path = files.path().join("key.pem");
    std::fs::write(&cert_path, certificate)?;
    std::fs::write(&key_path, key)?;
    Ok(files)
}
