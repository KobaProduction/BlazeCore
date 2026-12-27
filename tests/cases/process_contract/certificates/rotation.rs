use super::*;

pub(super) async fn rotation_roundtrip(case: RotationCase) {
    timeout(Duration::from_secs(20), rotate(case))
        .await
        .unwrap();
}

async fn rotate(RotationCase { named, no_reload }: RotationCase) {
    let identity = write_initial();
    let echo = blazecore_test_support::test_servers::start_tcp_stream_echo_server("127.0.0.1", 0)
        .await
        .unwrap();
    let rotation = bind_endpoints(identity);
    let config = rotation.config(echo.local_addr().to_string(), named);
    write_config(&rotation.identity.path, &config);
    let mut child = Process::start(
        &rotation.identity.path,
        if no_reload { &["--no-reload"] } else { &[] },
    );
    child.wait_for("Servers ready").await;
    rotation
        .check_connections(&mut child, config, RotationCase { named, no_reload })
        .await;
}

fn bind_endpoints(identity: Identity) -> Rotation {
    let tcp = available_address();
    let quic = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    Rotation {
        identity,
        tcp,
        quic,
    }
}

fn write_initial() -> Identity {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let cert_path = directory.path().join("cert.pem");
    let key_path = directory.path().join("key.pem");
    let first = rcgen::generate_simple_self_signed(vec!["proxy.test".into()]).unwrap();
    let second = rcgen::generate_simple_self_signed(vec!["proxy.test".into()]).unwrap();
    std::fs::write(&cert_path, first.cert.pem()).unwrap();
    std::fs::write(&key_path, first.signing_key.serialize_pem()).unwrap();
    Identity {
        directory,
        path,
        cert_path,
        key_path,
        first,
        second,
    }
}

type Tls = tokio_rustls::client::TlsStream<TcpStream>;
type Streams = (quinn::SendStream, quinn::RecvStream);
struct Rotation {
    identity: Identity,
    tcp: std::net::SocketAddr,
    quic: std::net::SocketAddr,
}
impl Rotation {
    fn config(&self, echo: String, named: bool) -> Value {
        let mut config = json!([
            {"certificate_source":"shared", "type":"files", "cert":self.identity.cert_path, "key":self.identity.key_path},
            {"address":self.tcp.to_string(), "protocol":{"type":"tls", "tls_targets":{"proxy.test":{
                "certificate_source":"shared", "protocol":{"type":"forward", "target":echo}
            }}}},
            {"address":self.quic.to_string(), "transport":"quic", "quic_settings":{"certificate_source":"shared", "num_endpoints":1},
                "protocol":{"type":"forward", "target":echo}}
        ]);
        if !named {
            self.inline_keys(&mut config);
        }
        config
    }
    fn inline_keys(&self, config: &mut Value) {
        let target = config[1]["protocol"]["tls_targets"]["proxy.test"]
            .as_object_mut()
            .unwrap();
        target.remove("certificate_source");
        target.insert("cert".into(), json!(self.identity.cert_path));
        target.insert("key".into(), json!(self.identity.key_path));
        let quic = config[2]["quic_settings"].as_object_mut().unwrap();
        quic.remove("certificate_source");
        quic.insert("cert".into(), json!(self.identity.cert_path));
        quic.insert("key".into(), json!(self.identity.key_path));
        config.as_array_mut().unwrap().remove(0);
    }
    fn clients(&self) -> (rustls::RootCertStore, tokio_rustls::TlsConnector) {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.identity.first.cert.der().clone()).unwrap();
        roots.add(self.identity.second.cert.der().clone()).unwrap();
        let tls_config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_config));
        (roots, connector)
    }
    async fn tls(&self, connector: &tokio_rustls::TlsConnector) -> Tls {
        connector
            .connect(
                "proxy.test".try_into().unwrap(),
                TcpStream::connect(self.tcp).await.unwrap(),
            )
            .await
            .unwrap()
    }
    async fn partial_update(&self, connector: &tokio_rustls::TlsConnector) -> Tls {
        std::fs::write(&self.identity.cert_path, self.identity.second.cert.pem()).unwrap();
        tokio::time::sleep(Duration::from_millis(1300)).await;
        let unchanged = self.tls(connector).await;
        assert_eq!(
            unchanged.get_ref().1.peer_certificates().unwrap()[0],
            *self.identity.first.cert.der()
        );
        std::fs::write(
            self.identity.directory.path().join("new.key"),
            self.identity.second.signing_key.serialize_pem(),
        )
        .unwrap();
        std::fs::rename(
            self.identity.directory.path().join("new.key"),
            &self.identity.key_path,
        )
        .unwrap();
        unchanged
    }
    async fn renewed_tls(&self, connector: &tokio_rustls::TlsConnector) -> Tls {
        timeout(Duration::from_secs(5), async {
            loop {
                let stream = self.tls(connector).await;
                if stream.get_ref().1.peer_certificates().unwrap()[0]
                    == *self.identity.second.cert.der()
                {
                    break stream;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .unwrap()
    }
    async fn renewed_quic(
        &self,
        endpoint: &quinn::Endpoint,
        old_quic: &quinn::Connection,
    ) -> quinn::Connection {
        let new_quic = endpoint
            .connect(self.quic, "proxy.test")
            .unwrap()
            .await
            .unwrap();
        let peer = new_quic
            .peer_identity()
            .unwrap()
            .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
            .unwrap();
        assert_eq!(peer[0], *self.identity.second.cert.der());
        assert!(old_quic.close_reason().is_none());
        new_quic
    }
    async fn check_connections(&self, child: &mut Process, config: Value, case: RotationCase) {
        let (roots, connector) = self.clients();

        let mut old_tls = self.tls(&connector).await;
        assert_eq!(
            old_tls.get_ref().1.peer_certificates().unwrap()[0],
            *self.identity.first.cert.der()
        );
        let (endpoint, old_quic, mut streams) = self.open_quic(roots).await;
        let _unchanged = self.partial_update(&connector).await;
        let mut new_tls = self.renewed_tls(&connector).await;
        let _new_quic = self.renewed_quic(&endpoint, &old_quic).await;
        check_traffic(&mut old_tls, &mut new_tls, &mut streams).await;
        self.reject_reload(child, config, case).await;
        self.shutdown(child, &mut old_tls, &old_quic, endpoint)
            .await;
    }
    async fn open_quic(
        &self,
        roots: rustls::RootCertStore,
    ) -> (quinn::Endpoint, quinn::Connection, Streams) {
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(
            quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap(),
        );
        let old_quic = endpoint
            .connect(self.quic, "proxy.test")
            .unwrap()
            .await
            .unwrap();
        let (mut send, mut recv) = old_quic.open_bi().await.unwrap();
        send.write_all(b"before").await.unwrap();
        let mut bytes = [0; 6];
        recv.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"before");
        (endpoint, old_quic, (send, recv))
    }
    async fn reject_reload(
        &self,
        child: &mut Process,
        mut config: Value,
        RotationCase { named, no_reload }: RotationCase,
    ) {
        if !no_reload {
            assert_no_reload(child, Duration::from_millis(5500), "live rotation").await;
        }
        while let Ok(line) = child.lines.try_recv() {
            assert!(
                !line.contains("Servers ready"),
                "certificate rotation must not reload listeners"
            );
        }
        config[usize::from(named)]["protocol"]["tls_targets"]["proxy.test"]["certificate_source"] =
            json!("missing");
        write_config(&self.identity.path, &config);
        child.signal(libc::SIGHUP);
        child.wait_for("Reload rejected").await;
    }
    async fn shutdown(
        &self,
        child: &mut Process,
        old_tls: &mut Tls,
        old_quic: &quinn::Connection,
        endpoint: quinn::Endpoint,
    ) {
        let mut bytes = [0; 6];

        old_tls.write_all(b"still!").await.unwrap();
        old_tls.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"still!");
        assert!(old_quic.close_reason().is_none());
        child.signal(libc::SIGTERM);
        assert!(child.exit().await.success());
        endpoint.close(0u32.into(), b"done");
        endpoint.wait_idle().await;
        assert!(std::net::TcpListener::bind(self.tcp).is_ok());
        assert!(std::net::UdpSocket::bind(self.quic).is_ok());
    }
}
async fn check_traffic(old_tls: &mut Tls, new_tls: &mut Tls, (send, recv): &mut Streams) {
    let mut bytes = [0; 6];

    for stream in [old_tls, new_tls] {
        stream.write_all(b"after!").await.unwrap();
        stream.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"after!");
    }
    send.write_all(b"after!").await.unwrap();
    recv.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"after!");
}

struct Identity {
    directory: tempfile::TempDir,
    path: std::path::PathBuf,
    cert_path: std::path::PathBuf,
    key_path: std::path::PathBuf,
    first: Pair,
    second: Pair,
}
