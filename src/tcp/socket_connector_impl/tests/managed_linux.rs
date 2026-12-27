use super::*;
use crate::socket_policy::LinuxSocketPolicy;

#[derive(Debug)]
struct NoDns;

impl Resolver for NoDns {
    fn resolve_location(&self, _: &NetLocation) -> crate::resolver::ResolveFuture {
        panic!("a pinned UDP peer must not be resolved again");
    }
}

fn managed() -> SocketConnectorImpl {
    let policy = LinuxSocketPolicy::new(
        "fixture-tun".to_owned(),
        1,
        1,
        vec!["::1/128".parse().unwrap()],
        Vec::new(),
    )
    .unwrap();
    let mut connector = SocketConnectorImpl::new_tcp(None, true);
    connector.egress = EgressSockets::ManagedLinux(policy);
    connector
}
async fn reject(
    connector: &SocketConnectorImpl,
    resolver: &Arc<dyn Resolver>,
    target: ResolvedLocation,
) {
    let Err(error) = connector
        .open_direct_udp(resolver, target, DirectUdpMode::DeferredPeerOnly)
        .await
    else {
        panic!("a protected UDP peer was accepted");
    };
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(
        error.to_string(),
        "managed TUN subnet cannot be an outbound target"
    );
}
async fn check_denied(connector: &SocketConnectorImpl, target: NetLocation, denied: SocketAddr) {
    let all_denied: Arc<dyn Resolver> = Arc::new(FixedResolver(vec![denied]));
    let no_dns: Arc<dyn Resolver> = Arc::new(NoDns);
    for (resolver, target) in [
        (&all_denied, target.clone().into()),
        (&no_dns, ResolvedLocation::with_resolved(target, denied)),
    ] {
        reject(connector, resolver, target).await;
    }
}
#[tokio::test]
async fn managed_direct_udp_selects_unprotected_candidate_without_opening_a_socket() {
    let connector = managed();
    let denied = "[::1]:443".parse().unwrap();
    let allowed = "127.0.0.1:443".parse().unwrap();
    let target = NetLocation::from_str("final-peer.test:443", None).unwrap();
    let mixed: Arc<dyn Resolver> = Arc::new(FixedResolver(vec![denied, allowed]));
    let socket = connector
        .open_direct_udp(
            &mixed,
            target.clone().into(),
            DirectUdpMode::DeferredPeerOnly,
        )
        .await
        .unwrap();
    assert_eq!(socket.destination, allowed);
    assert!(socket.peer_only);
    assert!(matches!(socket.socket, UdpSocketState::Deferred { .. }));
    check_denied(&connector, target, denied).await;
}
