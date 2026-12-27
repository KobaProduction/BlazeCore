use super::*;

pub(super) fn isolated() {
    const CHILD: &str = "BLAZECORE_URL_TEST_QUIC_BUDGET_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "control::probes::tests::url_test_quic_budget_rejection_preserves_health_in_a_fresh_process", "--nocapture"])
                .env(CHILD, "1")
                .output()
                .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("test result: ok. 1 passed;"),
            "{}\n{}",
            stdout,
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    run_child();
}
fn run_child() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(quic());
}
fn quic_generation() -> Arc<Generation> {
    let resources = crate::resources::test_support::new_scope(crate::config::GlobalLimits {
        quic_memory_bytes: Some(1),
        ..Default::default()
    });
    let configs = serde_json::from_value(json!([
                {"client_group":"auto", "type":"url-test", "url":"http://probe.invalid/", "client_chains":[
                    {"name":"quic", "address":"127.0.0.1:443", "transport":"quic", "quic_settings":{"verify":false}, "protocol":{"type":"socks"}}
                ]}
            ])).unwrap();
    let catalog = crate::config::create_server_configs(configs)
        .unwrap()
        .catalog
        .unwrap();
    Arc::new(generation_with_resources(
        catalog,
        Arc::new(Answers(Vec::new())),
        &resources,
    ))
}
async fn quic() {
    let generation = quic_generation();
    let mut service = crate::control::runtime::ControlService::new(Default::default()).unwrap();
    generation
        .catalog
        .selection
        .automatic
        .record("quic", "http://probe.invalid/", Some(5));
    publish_for_api_probes(&service.runtime, &generation).await;
    let error = probe(&service.runtime, &generation, "quic", &query())
        .await
        .unwrap_err();
    assert_quic(&generation, error);
    service.shutdown().await;
}
fn assert_quic(generation: &Generation, error: io::Error) {
    assert!(
        error.to_string().contains("QUIC memory budget exhausted"),
        "{error}"
    );
    assert_eq!(
        generation.catalog.selection.automatic.0["auto"].health("quic"),
        "healthy"
    );
    assert!(generation.probes.history.lock().is_empty());
    assert!(!crate::control::url_test::remote_failure(
        &crate::resources::exhausted()
    ));
}
pub(super) async fn hyper_failure() {
    probe_wrapped_errors(false).await;
}
pub(super) async fn h2_failure() {
    probe_wrapped_errors(true).await;
}
use crate::{
    address::ResolvedLocation,
    async_stream::{AsyncMessageStream, AsyncPing, AsyncStream},
    client_proxy_chain::{ClientProxyChain, InitialHopEntry},
    tcp::socket_connector::SocketConnector,
};
use std::{
    pin::Pin,
    task::{Context, Poll},
};

type ErrorFactory = fn() -> io::Error;

struct FailingStream {
    error: ErrorFactory,
    written: bool,
}

impl tokio::io::AsyncRead for FailingStream {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.written {
            Poll::Ready(Err((self.error)()))
        } else {
            Poll::Pending
        }
    }
}

impl tokio::io::AsyncWrite for FailingStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.written = true;
        cx.waker().wake_by_ref();
        Poll::Ready(Ok(bytes.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncPing for FailingStream {
    fn supports_ping(&self) -> bool {
        false
    }
    fn poll_write_ping(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}
impl AsyncStream for FailingStream {}

#[derive(Debug)]
struct Socket(ErrorFactory);

#[async_trait::async_trait]
impl SocketConnector for Socket {
    async fn connect(
        &self,
        _: &Arc<dyn Resolver>,
        _: &ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncStream>> {
        Ok(Box::new(FailingStream {
            error: self.0,
            written: false,
        }))
    }
    async fn connect_udp_bidirectional(
        &self,
        _: &Arc<dyn Resolver>,
        _: ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        unreachable!()
    }
    fn bind_interface(&self) -> Option<&str> {
        None
    }
}

const CASES: &[(ErrorFactory, bool)] = &[
    (|| io::ErrorKind::ConnectionReset.into(), false),
    (
        || io::Error::new(io::ErrorKind::InvalidInput, "remote protocol rejection"),
        false,
    ),
    (
        || {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "remote authentication rejection",
            )
        },
        false,
    ),
    (|| io::ErrorKind::OutOfMemory.into(), true),
    #[cfg(unix)]
    (|| io::Error::from_raw_os_error(libc::EMFILE), true),
    (|| io::ErrorKind::Unsupported.into(), true),
    (|| io::Error::other(ProbePolicyDenied), true),
    (|| io::Error::other(crate::dns::SyntheticDnsAnswer), true),
    (crate::resources::exhausted, true),
];
async fn probe_wrapped_errors(h2_proxy: bool) {
    for &(make_error, local) in CASES {
        let generation = with_error(make_error, h2_proxy);
        let history = record(&generation);
        let mut service = crate::control::runtime::ControlService::new(Default::default()).unwrap();
        publish_for_api_probes(&service.runtime, &generation).await;
        let error = probe(&service.runtime, &generation, "member-0", &query())
            .await
            .unwrap_err();
        assert_cause(&error, h2_proxy);
        assert_health(&generation, history, &error, local);
        service.shutdown().await;
    }
}
fn with_error(make_error: ErrorFactory, h2_proxy: bool) -> Arc<Generation> {
    let generation = automatic_generation(1, 1, Arc::new(Answers(Vec::new())));
    let socket = Arc::new(Socket(make_error));
    let entry = if h2_proxy {
        proxy_entry(socket, &generation)
    } else {
        InitialHopEntry::Direct(socket)
    };
    let chain = ClientProxyChain::new(vec![entry], vec![]);
    generation.probes.connectors.lock().insert(
        "member-0".into(),
        Arc::new(ClientChainGroup::new(vec![chain])),
    );
    generation
}
fn proxy_entry(socket: Arc<Socket>, generation: &Generation) -> InitialHopEntry {
    let config = crate::config::test_support::from_json(json!({
        "address":"proxy.invalid:80", "protocol":{"type":"http", "http_version":"h2"}
    }))
    .unwrap();
    InitialHopEntry::Proxy {
        socket,
        proxy: Box::new(
            crate::tcp::proxy_connector_impl::ProxyConnectorImpl::from_config(
                config,
                generation.probes.resolver.clone(),
                &generation.probes.resources,
            )
            .unwrap()
            .unwrap(),
        ),
    }
}
fn record(generation: &Generation) -> Value {
    generation
        .catalog
        .selection
        .automatic
        .record("member-0", "http://probe.invalid/", Some(5));
    generation
        .probes
        .record("member-0", "http://probe.invalid/", 5, true);
    generation
        .probes
        .url_history("member-0", "http://probe.invalid/")
}
fn assert_cause(error: &io::Error, h2_proxy: bool) {
    if h2_proxy {
        let recovered = error
            .get_ref()
            .unwrap()
            .downcast_ref::<crate::http2::transport::RecoveredError>()
            .expect("H2 transport cause was not restored");
        assert!(recovered.error.is_io(), "{error:?}");
    } else {
        assert!(error.get_ref().unwrap().is::<hyper::Error>(), "{error:?}");
    }
}
fn assert_health(generation: &Generation, history: Value, error: &io::Error, local: bool) {
    assert_eq!(
        generation.catalog.selection.automatic.0["auto"].health("member-0"),
        if local { "healthy" } else { "dead" },
        "{error:?}"
    );
    let recorded = generation
        .probes
        .url_history("member-0", "http://probe.invalid/");
    if local {
        assert_eq!(recorded, history);
    } else {
        assert_eq!(recorded.as_array().unwrap().len(), 2);
        assert_eq!(recorded[1]["delay"], 0);
    }
}
fn xhttp_generation() -> Arc<Generation> {
    let configs = serde_json::from_value(json!([
        {"client_group":"auto", "type":"url-test", "url":"http://probe.invalid/", "client_chains":[
            {"name":"xhttp", "address":"proxy.invalid:80", "protocol":{
                "type":"xhttp", "limits":{"max_sessions":1}, "protocol":{"type":"socks"}
            }}
        ]}
    ]))
    .unwrap();
    let catalog = crate::config::create_server_configs(configs)
        .unwrap()
        .catalog
        .unwrap();
    Arc::new(generation(catalog, Arc::new(ScheduledAnswers::default())))
}
pub(super) async fn xhttp() {
    let generation = xhttp_generation();
    let mut service = crate::control::runtime::ControlService::new(Default::default()).unwrap();
    publish_for_api_probes(&service.runtime, &generation).await;
    let query = query();
    let mut occupied = Box::pin(request(&generation, "xhttp", &query));
    assert!(futures::poll!(&mut occupied).is_pending());
    generation
        .catalog
        .selection
        .automatic
        .record("xhttp", "http://probe.invalid/", Some(5));
    let error = probe(&service.runtime, &generation, "xhttp", &query)
        .await
        .unwrap_err();
    assert_exhausted(&generation, error);
    drop(occupied);
    service.shutdown().await;
}
fn assert_exhausted(generation: &Generation, error: io::Error) {
    assert_eq!(error.to_string(), "process resource budget exhausted");
    assert!(crate::resources::is_exhausted(&error));
    assert!(!crate::control::url_test::remote_failure(&error));
    assert_eq!(
        generation.catalog.selection.automatic.0["auto"].health("xhttp"),
        "healthy"
    );
    assert!(generation.probes.history.lock().is_empty());
}
