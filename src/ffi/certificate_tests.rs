use super::start_from_config;
use std::{
    net::{SocketAddr, TcpListener},
    os::fd::{AsRawFd, RawFd},
    os::unix::net::UnixDatagram,
    path::Path,
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn managed_http01_config(
    state_dir: &Path,
    challenge: SocketAddr,
    proxy: SocketAddr,
    tunnel_fds: &[RawFd],
) -> String {
    use serde_json::json;

    let mut configs = vec![json!({
        "certificate_source": "managed", "type": "acme", "domains": ["proxy.test"],
        "directory_url": "http://127.0.0.1:9/directory", "state_dir": state_dir,
        "challenge": {"type": "http01", "listen": [challenge.to_string()]}
    })];
    configs.extend(
        tunnel_fds.iter().map(
            |fd| json!({"device_fd": fd, "packet_information": false, "rules": ["block-all"]}),
        ),
    );
    configs.push(json!({
        "address": proxy.to_string(),
        "protocol": {"type": "tls", "tls_targets": {"proxy.test": {
            "certificate_source": "managed", "protocol": {"type": "socks"}
        }}}
    }));
    blazecore_test_support::config::to_string(&configs).unwrap()
}

#[tokio::test]
async fn invalid_tun_count_rejects_before_preparing_acme_resources() {
    let (_first_peer, first_tun) = UnixDatagram::pair().unwrap();
    let (_second_peer, second_tun) = UnixDatagram::pair().unwrap();
    let fds = [first_tun.as_raw_fd(), second_tun.as_raw_fd()];

    for (tunnel_fds, expected) in [
        (&fds[..0], "No TUN config found"),
        (
            &fds[..],
            "Multiple TUN configs found - only one is allowed for mobile",
        ),
    ] {
        reject_count(tunnel_fds, expected).await;
    }
}
async fn reject_count(tunnel_fds: &[RawFd], expected: &str) {
    let directory = tempfile::tempdir().unwrap();
    let state_dir = directory.path().join("state");
    // An early attempt to bind either configured listener must fail with AddrInUse.
    let challenge = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let config = managed_http01_config(
        &state_dir,
        challenge.local_addr().unwrap(),
        proxy.local_addr().unwrap(),
        tunnel_fds,
    );
    check_rejection(&config, expected, &state_dir).await;
}
async fn check_rejection(config: &str, expected: &str, state_dir: &Path) {
    let (_shutdown, shutdown_rx) = tokio::sync::oneshot::channel();
    let error = tokio::time::timeout(
        Duration::from_secs(15),
        start_from_config(config, shutdown_rx),
    )
    .await
    .expect("invalid mobile startup stalled")
    .unwrap_err();

    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData, "{error}");
    assert_eq!(error.to_string(), expected);
    assert!(
        !state_dir.join("lock").try_exists().unwrap(),
        "ACME lock created"
    );
    assert!(
        !state_dir.try_exists().unwrap(),
        "ACME state directory created"
    );
}
#[test]
fn managed_sources_release_listeners_and_storage_on_stop_and_rollback() {
    const CHILD: &str = "BLAZECORE_FFI_CERTIFICATES_CHILD";
    if std::env::var_os(CHILD).is_none() {
        blazecore_test_support::isolated::run_isolated(
            "ffi::common::certificate_tests::managed_sources_release_listeners_and_storage_on_stop_and_rollback",
            CHILD,
            "1",
        );
        return;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    run_case(runtime, rollback());
}
fn run_case(runtime: tokio::runtime::Runtime, work: impl std::future::Future<Output = ()>) {
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(15), work)
            .await
            .unwrap()
    });
}
async fn rollback() {
    let directory = tempfile::tempdir().unwrap();
    let (_wire, tun) = UnixDatagram::pair().unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = listener.local_addr().unwrap();
    let challenge = reserve_proxy();
    let config = managed_http01_config(
        &directory.path().join("state"),
        challenge,
        proxy,
        &[tun.as_raw_fd()],
    );
    reject_start(&config, challenge).await;
    drop(listener);
    for _ in 0..2 {
        restart(config.clone(), challenge, proxy, &tun).await;
    }
}
async fn reject_start(config: &str, challenge: SocketAddr) {
    let (_shutdown, shutdown_rx) = tokio::sync::oneshot::channel();
    assert!(start_from_config(config, shutdown_rx).await.is_err());
    assert!(std::net::TcpListener::bind(challenge).is_ok());
}
type Service = tokio_util::task::AbortOnDropHandle<std::io::Result<()>>;
fn launch(config: String) -> (tokio::sync::oneshot::Sender<()>, Service) {
    let (shutdown, shutdown_rx) = tokio::sync::oneshot::channel();
    let service = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
        start_from_config(&config, shutdown_rx).await
    }));
    (shutdown, service)
}
async fn connect(address: SocketAddr, service: &Service) -> tokio::net::TcpStream {
    loop {
        if let Ok(connection) = tokio::net::TcpStream::connect(address).await {
            break connection;
        }
        assert!(!service.is_finished(), "FFI startup failed");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
async fn restart(config: String, challenge: SocketAddr, proxy: SocketAddr, tun: &UnixDatagram) {
    let (shutdown, service) = launch(config);
    let mut connection = connect(challenge, &service).await;
    connection
        .write_all(b"GET /.well-known/acme-challenge/unknown HTTP/1.1\r\nHost: proxy.test\r\n\r\n")
        .await
        .unwrap();
    let mut response = String::new();
    connection.read_to_string(&mut response).await.unwrap();
    assert!(response.starts_with("HTTP/1.1 404"));
    assert!(tokio::net::TcpStream::connect(proxy).await.is_ok());
    shutdown.send(()).unwrap();
    service.await.unwrap().unwrap();
    assert!(std::net::TcpListener::bind(challenge).is_ok());
    assert!(std::net::TcpListener::bind(proxy).is_ok());
    assert!(unsafe { libc::fcntl(tun.as_raw_fd(), libc::F_GETFD) } >= 0);
}

#[test]
fn file_watches_rotate_embedded_tls_without_restarting_the_instance() {
    const CHILD: &str = "BLAZECORE_FFI_FILE_CERTIFICATES_CHILD";
    if std::env::var_os(CHILD).is_none() {
        blazecore_test_support::isolated::run_isolated(
            "ffi::common::certificate_tests::file_watches_rotate_embedded_tls_without_restarting_the_instance",
            CHILD,
            "1",
        );
        return;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    run_case(runtime, rotate());
}
type Certificate = rcgen::CertifiedKey<rcgen::KeyPair>;
struct Paths {
    cert: std::path::PathBuf,
    key: std::path::PathBuf,
}
impl Paths {
    fn write(&self, key: &Certificate) {
        std::fs::write(&self.cert, key.cert.pem()).unwrap();
        std::fs::write(&self.key, key.signing_key.serialize_pem()).unwrap();
    }
    fn config(&self, tun: &UnixDatagram, address: SocketAddr) -> String {
        blazecore_test_support::config::to_string(&serde_json::json!([
            {"certificate_source":"shared", "type":"files", "cert":self.cert, "key":self.key},
            {"device_fd":tun.as_raw_fd(), "packet_information":false, "rules":["block-all"]},
            {"address":address.to_string(), "protocol":{"type":"tls", "default_tls_target":{
                "certificate_source":"shared", "protocol":{"type":"socks"}
            }}}
        ]))
        .unwrap()
    }
}
async fn rotate() {
    let directory = tempfile::tempdir().unwrap();

    let first = rcgen::generate_simple_self_signed(vec!["proxy.test".into()]).unwrap();
    let second = rcgen::generate_simple_self_signed(vec!["proxy.test".into()]).unwrap();
    let paths = Paths {
        cert: directory.path().join("cert.pem"),
        key: directory.path().join("key.pem"),
    };
    paths.write(&first);
    let (_wire, tun) = UnixDatagram::pair().unwrap();
    let address = reserve_proxy();
    let (shutdown, service) = launch(paths.config(&tun, address));
    drop(connect(address, &service).await);
    check_rotation(&paths, address, &first, &second).await;
    shutdown.send(()).unwrap();
    service.await.unwrap().unwrap();
    assert!(std::net::TcpListener::bind(address).is_ok());
    assert!(unsafe { libc::fcntl(tun.as_raw_fd(), libc::F_GETFD) } >= 0);
}

fn reserve_proxy() -> SocketAddr {
    let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    reserved.local_addr().unwrap()
}
fn connector(first: &Certificate, second: &Certificate) -> tokio_rustls::TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(first.cert.der().clone()).unwrap();
    roots.add(second.cert.der().clone()).unwrap();
    let client = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    tokio_rustls::TlsConnector::from(std::sync::Arc::new(client))
}
async fn tls(
    connector: &tokio_rustls::TlsConnector,
    address: SocketAddr,
) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    connector
        .connect(
            "proxy.test".try_into().unwrap(),
            tokio::net::TcpStream::connect(address).await.unwrap(),
        )
        .await
        .unwrap()
}
async fn check_rotation(
    paths: &Paths,
    address: SocketAddr,
    first: &Certificate,
    second: &Certificate,
) {
    let connector = connector(first, second);
    let mut old = tls(&connector, address).await;
    assert_eq!(
        old.get_ref().1.peer_certificates().unwrap()[0],
        *first.cert.der()
    );
    paths.write(second);
    wait_rotation(&connector, address, second).await;
    old.write_all(&[5, 1, 0]).await.unwrap();
    let mut response = [0; 2];
    old.read_exact(&mut response).await.unwrap();
    assert_eq!(response, [5, 0]);
    drop(old);
}
async fn wait_rotation(
    connector: &tokio_rustls::TlsConnector,
    address: SocketAddr,
    second: &Certificate,
) {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let stream = tls(connector, address).await;
            if stream.get_ref().1.peer_certificates().unwrap()[0] == *second.cert.der() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}
