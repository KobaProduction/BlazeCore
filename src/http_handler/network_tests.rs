use super::*;

#[derive(Debug, Default)]
struct Network(crate::atomic::AtomicU64);

impl Resolver for Network {
    fn network_epoch(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }

    fn resolve_location(&self, _: &NetLocation) -> crate::resolver::ResolveFuture {
        panic!("session reuse must not resolve the HTTP target")
    }
}

#[tokio::test]
async fn new_network_drops_the_old_http2_session_before_reuse() {
    let network = Arc::new(Network::default());
    let handler =
        HttpTcpClientHandler::new(None, None, HttpVersion::H2).with_network(network.clone());
    let (client, peer) = tokio::io::duplex(8192);
    let handshake = H2ClientSession::new(Box::new(client));
    let (session, server) = tokio::join!(handshake, h2::server::handshake(peer));
    let _server = server.unwrap();
    *handler.session.lock() = Some(session.unwrap());
    assert!(handler.current_session().is_some());
    network.0.store(1, Ordering::Relaxed);
    assert!(handler.current_session().is_none());
    assert!(handler.session.lock().is_none());
}
