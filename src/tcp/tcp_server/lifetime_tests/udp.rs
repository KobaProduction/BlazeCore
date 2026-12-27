use super::*;
#[derive(Debug)]
struct StalledMessageShutdown {
    _marker: Arc<()>,
    shutdowns: Arc<AtomicUsize>,
}

impl AsyncReadMessage for StalledMessageShutdown {
    fn poll_read_message(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
    }
}

impl AsyncWriteMessage for StalledMessageShutdown {
    fn poll_write_message(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &[u8],
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncFlushMessage for StalledMessageShutdown {
    fn poll_flush_message(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncShutdownMessage for StalledMessageShutdown {
    fn poll_shutdown_message(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.shutdowns.fetch_add(1, Ordering::Relaxed);
        Poll::Pending
    }
}

impl AsyncPing for StalledMessageShutdown {
    fn supports_ping(&self) -> bool {
        false
    }
    fn poll_write_ping(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncMessageStream for StalledMessageShutdown {}

#[derive(Debug)]
struct UdpHandler {
    remote: NetLocation,
    selector: Arc<ClientProxySelector>,
    marker: Arc<()>,
    shutdowns: Arc<AtomicUsize>,
}

#[async_trait]
impl TcpServerHandler for UdpHandler {
    async fn setup_server_stream(
        &self,
        _: Box<dyn AsyncStream>,
    ) -> io::Result<TcpServerSetupResult> {
        Ok(TcpServerSetupResult::FixedUdp {
            remote_location: self.remote.clone(),
            stream: Box::new(StalledMessageShutdown {
                _marker: self.marker.clone(),
                shutdowns: self.shutdowns.clone(),
            }),
            need_initial_flush: false,
            ingress: FixedUdpIngress::new(self.selector.clone()),
        })
    }
}

#[derive(Debug)]
struct PendingConnector;

#[async_trait]
impl SocketConnector for PendingConnector {
    async fn connect(
        &self,
        _: &Arc<dyn Resolver>,
        _: &crate::address::ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncStream>> {
        unreachable!()
    }
    async fn connect_udp_bidirectional(
        &self,
        _: &Arc<dyn Resolver>,
        _: crate::address::ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        std::future::pending().await
    }
    fn bind_interface(&self) -> Option<&str> {
        None
    }
}

#[tokio::test(start_paused = true)]
async fn fixed_udp_protocol_read_errors_do_not_fall_back_to_routing() {
    let resources = resources();
    let handler = Arc::new(UdpHandler {
        remote: NetLocation::from_str("192.0.2.1:443", None).unwrap(),
        selector: crate::routing::ingress::tests::protocol_failure_selector(false),
        marker: Arc::new(()),
        shutdowns: Arc::new(AtomicUsize::new(0)),
    });
    let (stream, _peer) = tokio::io::duplex(64);
    let error = process_test_stream(
        resources.clone(),
        stream,
        handler,
        Arc::new(PendingResolver),
    )
    .await
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
}

#[derive(Debug)]
struct DeniedConnector;

#[async_trait]
impl SocketConnector for DeniedConnector {
    async fn connect(
        &self,
        _: &Arc<dyn Resolver>,
        _: &crate::address::ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncStream>> {
        unreachable!()
    }

    async fn connect_udp_bidirectional(
        &self,
        _: &Arc<dyn Resolver>,
        _: crate::address::ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "transport denied",
        ))
    }

    fn bind_interface(&self) -> Option<&str> {
        None
    }
}

#[tokio::test(start_paused = true)]
async fn fixed_udp_preserves_transport_permission_denials() {
    let resources = resources();
    for blocked in [true, false] {
        let handler = denied(blocked);
        let error = setup_error(resources.clone(), handler).await;
        let (kind, message) = if blocked {
            (
                io::ErrorKind::ConnectionRefused,
                "Blocked bidirectional udp forward",
            )
        } else {
            (io::ErrorKind::PermissionDenied, "transport denied")
        };
        assert_eq!(error.kind(), kind);
        assert_eq!(error.to_string(), message);
    }
}
fn denied(blocked: bool) -> Arc<UdpHandler> {
    let action = if blocked {
        ConnectAction::Block
    } else {
        deny_transport()
    };
    Arc::new(UdpHandler {
        remote: NetLocation::from_str("192.0.2.1:443", None).unwrap(),
        selector: Arc::new(ClientProxySelector::new(vec![ConnectRule::new(
            vec![crate::address::NetLocationMask::ANY],
            action,
        )])),
        marker: Arc::new(()),
        shutdowns: Arc::new(AtomicUsize::new(0)),
    })
}
fn deny_transport() -> ConnectAction {
    ConnectAction::new_allow(
        None,
        ClientChainGroup::new(vec![ClientProxyChain::new(
            vec![InitialHopEntry::Direct(Arc::new(DeniedConnector))],
            vec![],
        )]),
    )
}
async fn setup_error(resources: Arc<ResourceScope>, handler: Arc<UdpHandler>) -> io::Error {
    let (stream, _peer) = tokio::io::duplex(64);
    process_test_stream(resources, stream, handler, Arc::new(PendingResolver))
        .await
        .unwrap_err()
}
fn pending() -> Arc<ClientProxySelector> {
    use crate::address::NetLocationMask;
    let mut fallback = ConnectRule::new(vec![NetLocationMask::ANY], ConnectAction::Block);
    fallback.policy_default = Some(blazecore_domain::routing::DomainStrategy::IpOnDemand);
    let chain = ClientProxyChain::new(
        vec![InitialHopEntry::Direct(Arc::new(PendingConnector))],
        vec![],
    );
    let network = ConnectRule::new(
        vec![NetLocationMask::from("192.0.2.0/24").unwrap()],
        ConnectAction::new_allow(None, ClientChainGroup::new(vec![chain])),
    );
    Arc::new(ClientProxySelector::new(vec![network, fallback]))
}
#[tokio::test(start_paused = true)]
async fn udp_setup_and_error_cleanup_have_deadlines() {
    let resources = resources();
    for remote in ["pending.test:53", "192.0.2.1:53"] {
        let marker = Arc::new(());
        let shutdowns = Arc::new(AtomicUsize::new(0));
        let selector = pending();
        let handler = Arc::new(UdpHandler {
            remote: NetLocation::from_str(remote, None).unwrap(),
            selector,
            marker: marker.clone(),
            shutdowns: shutdowns.clone(),
        });
        check_timeout(resources.clone(), handler).await;
        assert!(shutdowns.load(Ordering::Relaxed) > 0);
        assert_eq!(Arc::strong_count(&marker), 1);
    }
}
async fn check_timeout(resources: Arc<ResourceScope>, handler: Arc<UdpHandler>) {
    let (stream, _peer) = tokio::io::duplex(64);
    let started = tokio::time::Instant::now();
    let result = timeout(
        Duration::from_secs(66),
        process_test_stream(
            resources.clone(),
            stream,
            handler,
            Arc::new(PendingResolver),
        ),
    )
    .await
    .expect("UDP setup or cleanup retained the stream indefinitely");
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert_eq!(started.elapsed(), Duration::from_secs(65));
}
fn stalled(marker: &Arc<()>, shutdowns: &Arc<AtomicUsize>) -> Box<dyn AsyncMessageStream> {
    Box::new(StalledMessageShutdown {
        _marker: marker.clone(),
        shutdowns: shutdowns.clone(),
    })
}
#[tokio::test(start_paused = true)]
async fn udp_copy_error_cannot_stall_final_shutdown() {
    let marker = Arc::new(());
    let server_shutdowns = Arc::new(AtomicUsize::new(0));
    let client_shutdowns = Arc::new(AtomicUsize::new(0));
    let started = tokio::time::Instant::now();
    let result = timeout(
        Duration::from_secs(6),
        run_udp_copy(
            stalled(&marker, &server_shutdowns),
            stalled(&marker, &client_shutdowns),
            false,
        ),
    )
    .await
    .expect("final UDP shutdown retained streams indefinitely");
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
    assert_eq!(started.elapsed(), crate::util::SHUTDOWN_TIMEOUT);
    assert!(server_shutdowns.load(Ordering::Relaxed) > 0);
    assert!(client_shutdowns.load(Ordering::Relaxed) > 0);
    assert_eq!(Arc::strong_count(&marker), 1);
}
