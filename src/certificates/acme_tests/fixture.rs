use super::*;
impl Fixture {
    pub(super) async fn new(challenge_address: SocketAddr, tls_alpn: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("https://{}", listener.local_addr().unwrap());
        let (acceptor, ca_pem) = server_tls();
        let state = Arc::new(Mutex::new(CaState::new(base, challenge_address, tls_alpn)));

        Self::start(listener, acceptor, state, ca_pem)
    }
    fn start(
        listener: TcpListener,
        acceptor: tokio_rustls::TlsAcceptor,
        state: Arc<Mutex<CaState>>,

        ca_pem: String,
    ) -> Self {
        let fail = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(AtomicUsize::new(0));
        let mut tasks = JoinSet::new();
        let server = Server {
            state: state.clone(),
            fail: fail.clone(),
            count: requests.clone(),
            acceptor,
        };
        tasks.spawn(server.serve(listener));
        Self {
            state,
            fail,
            requests,
            tasks,
            ca_pem,
        }
    }
    pub(super) fn config(&self, directory: &Path, tls_alpn: bool) -> AcmeConfig {
        let ca = directory.join("ca.crt");
        std::fs::write(&ca, &self.ca_pem).unwrap();
        let state = self.state.lock();
        AcmeConfig {
            domains: vec!["proxy.test".into()],
            directory_url: format!("{}/directory", state.base),
            state_dir: directory.join("state"),
            terms_of_service: Some("https://ca.test/terms".into()),
            contacts: vec!["mailto:test@example.invalid".into()],
            ca_cert: Some(ca),
            challenge: if tls_alpn {
                ChallengeConfig::TlsAlpn01
            } else {
                ChallengeConfig::Http01 {
                    listen: vec![state.challenge_address],
                }
            },
        }
    }
}
fn server_tls() -> (tokio_rustls::TlsAcceptor, String) {
    let tls = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let tls_config = crate::rustls_config_util::try_create_server_config(
        crate::rustls_config_util::ServerTlsIdentity::pem(
            tls.cert.pem().as_bytes(),
            tls.signing_key.serialize_pem().as_bytes(),
        ),
        crate::rustls_config_util::ServerTlsSettings::new(&Default::default()),
    )
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_config));
    (acceptor, tls.cert.pem())
}
fn issuer() -> rcgen::CertifiedIssuer<'static, rcgen::KeyPair> {
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "BlazeCore local ACME fixture");
    rcgen::CertifiedIssuer::self_signed(params, rcgen::KeyPair::generate().unwrap()).unwrap()
}
impl CaState {
    fn new(base: String, challenge_address: SocketAddr, tls_alpn: bool) -> Self {
        Self {
            base,
            nonce_url: None,
            kind: if tls_alpn { "tls-alpn-01" } else { "http-01" },
            challenge_address,
            issuer: issuer(),
            jwk: None,
            accounts: 0,
            orders: vec![],
            nonces: HashSet::new(),
            ari_requests: 0,
            order_requests: 0,
            challenge_requests: 0,
            behavior: Behavior {
                ari_retry_after: 3600,
                failure_retry_after: Some(120),
                ..Default::default()
            },
        }
    }
}
#[derive(Clone)]
struct Server {
    state: Arc<Mutex<CaState>>,
    fail: Arc<AtomicBool>,
    count: Arc<AtomicUsize>,
    acceptor: tokio_rustls::TlsAcceptor,
}
impl Server {
    async fn serve(self, listener: TcpListener) {
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (stream, _) = accepted.unwrap();
                    assert!(connections.len() < 32);
                    let server = self.clone();
                    connections.spawn(server.handle(stream));
                }
                _ = connections.join_next(), if !connections.is_empty() => {}
            }
        }
    }
    async fn handle(self, stream: TcpStream) {
        let connection = async {
            let stream = self.acceptor.accept(stream).await?;
            let service = hyper::service::service_fn(move |request| {
                assert!(self.count.fetch_add(1, Ordering::SeqCst) < 1000);
                handle(request, self.state.clone(), self.fail.clone())
            });
            hyper::server::conn::http1::Builder::new()
                .max_buf_size(32 * 1024)
                .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                .await
                .map_err(io::Error::other)
        };
        let _ = tokio::time::timeout(Duration::from_secs(15), connection).await;
    }
}
