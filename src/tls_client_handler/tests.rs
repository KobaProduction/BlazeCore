use super::*;

mod identity;
type Handler = Box<dyn TcpClientHandler>;
use crate::reality::RealityClientHandler;
#[derive(Debug)]
struct RejectReuse;

#[async_trait]
impl TcpClientHandler for RejectReuse {
    async fn prepare_target(
        &self,
        _: ResolvedLocation,
        _: &Arc<dyn crate::resolver::Resolver>,
    ) -> std::io::Result<ResolvedLocation> {
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "target rejected",
        ))
    }

    async fn try_reuse_tcp_stream(
        &self,
        _: &ResolvedLocation,
    ) -> std::io::Result<Option<TcpClientSetupResult>> {
        Err(std::io::Error::other("CONNECT rejected"))
    }
    async fn setup_client_tcp_stream(
        &self,
        _: Box<dyn AsyncStream>,
        _: ResolvedLocation,
    ) -> std::io::Result<TcpClientSetupResult> {
        panic!("reuse must not acquire a new transport")
    }
}

#[tokio::test]
async fn only_default_tls_and_reality_handlers_forward_reuse() {
    let config = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
    );
    let target = crate::address::NetLocation::from_str("example.com:443", None)
        .unwrap()
        .into();
    let defaults = default_handlers(config.clone());
    let resolver: Arc<dyn crate::resolver::Resolver> =
        Arc::new(crate::resolver::NativeResolver::new());
    assert_reuse(&defaults, &target).await;
    let wrappers = wrappers(config.clone());
    for handler in defaults.into_iter().chain(wrappers) {
        reject_target(handler, &target, &resolver).await;
    }
    for handler in vision(config) {
        check_vision(handler, &target, &resolver).await;
    }
}
fn default_handlers(config: Arc<rustls::ClientConfig>) -> Vec<Handler> {
    vec![
        Box::new(TlsClientHandler::new(
            config.clone(),
            None,
            "localhost".try_into().unwrap(),
            Box::new(RejectReuse),
        )),
        Box::new(RealityClientHandler::new(
            [0; 32],
            [0; 8],
            "localhost".try_into().unwrap(),
            vec![],
            Box::new(RejectReuse),
        )),
    ]
}
fn wrappers(config: Arc<rustls::ClientConfig>) -> Vec<Handler> {
    vec![
        Box::new(crate::websocket::WebsocketTcpClientHandler::new(
            "localhost:443".into(),
            None,
            None,
            Default::default(),
            Box::new(RejectReuse),
        )),
        Box::new(crate::shadow_tls::ShadowTlsClientHandler::new(
            "password".into(),
            config.clone(),
            "localhost".try_into().unwrap(),
            Box::new(RejectReuse),
        )),
    ]
}
fn vision(config: Arc<rustls::ClientConfig>) -> Vec<Handler> {
    vec![
        Box::new(TlsClientHandler::new_vision_vless(
            config,
            None,
            "localhost".try_into().unwrap(),
            Box::new([0; 16]),
            false,
        )),
        Box::new(reality_vision()),
    ]
}
fn reality_vision() -> RealityClientHandler {
    RealityClientHandler::with_clock(
        crate::reality::RealityClientConfig {
            public_key: [0; 32],
            short_id: [0; 8],
            server_name: "localhost".try_into().unwrap(),
            cipher_suites: vec![],
            fingerprint: None,
            mldsa65_verify: None,
        },
        crate::reality::RealityInnerClientHandler::VisionVless {
            uuid: Box::new([0; 16]),
            udp_enabled: false,
        },
        Arc::default(),
    )
}
async fn reject_target(
    handler: Handler,
    target: &ResolvedLocation,
    resolver: &Arc<dyn crate::resolver::Resolver>,
) {
    assert_eq!(
        handler
            .prepare_target(target.clone(), resolver)
            .await
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::PermissionDenied
    );
}
async fn check_vision(
    handler: Handler,
    target: &ResolvedLocation,
    resolver: &Arc<dyn crate::resolver::Resolver>,
) {
    assert!(!handler.has_session_pool());
    assert_eq!(
        handler
            .prepare_target(target.clone(), resolver)
            .await
            .unwrap()
            .location(),
        target.location()
    );
    assert!(
        handler
            .try_reuse_tcp_stream(target)
            .await
            .unwrap()
            .is_none()
    );
}
async fn assert_reuse(defaults: &[Handler], target: &ResolvedLocation) {
    for handler in defaults {
        assert_eq!(
            handler
                .try_reuse_tcp_stream(target)
                .await
                .err()
                .unwrap()
                .to_string(),
            "CONNECT rejected"
        );
    }
}
