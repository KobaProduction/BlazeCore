use super::*;
use crate::socket_policy::WindowsSocketPolicy;
use std::{net::Ipv6Addr, num::NonZeroU32};
fn egress() -> EgressSockets {
    EgressSockets::ManagedWindows(Arc::new(
        WindowsSocketPolicy::new(
            [Some(NonZeroU32::MIN), None],
            [None, None],
            vec!["127.0.0.1/32".parse().unwrap()],
            vec!["192.0.2.53:53".parse().unwrap()],
        )
        .unwrap(),
    ))
}
fn managed(endpoint: Arc<QuicEndpoint>) -> SocketConnectorImpl {
    let egress = egress();
    SocketConnectorImpl {
        egress: egress.clone(),
        bind_interface: None,
        direct_udp_options: DirectUdpOptions::default(),
        direct_ip_family: None,
        transport: TransportConfig::Quic {
            endpoints: QuicEndpoints::Shared {
                egress,
                endpoints: vec![endpoint],
                next_index: AtomicU8::new(0),
            },
            sni_hostname: None,
            native: true,
        },
    }
}
fn check_rotation(
    connector: &SocketConnectorImpl,
    address: SocketAddr,
    endpoint: &Arc<QuicEndpoint>,
) {
    let TransportConfig::Quic { endpoints, .. } = &connector.transport else {
        unreachable!();
    };
    let QuicEndpoints::Shared { next_index, .. } = endpoints else {
        unreachable!();
    };
    assert_eq!(next_index.load(Ordering::Relaxed), 0);
    let allowed = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), address.port());
    assert!(Arc::ptr_eq(
        &endpoints.open(allowed, None).unwrap(),
        endpoint
    ));
    assert_eq!(next_index.load(Ordering::Relaxed), 1);
}
#[tokio::test]
async fn managed_shared_quic_rejects_resolved_peer_before_endpoint_selection() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    let resources = crate::resources::test_support::new_scope(Default::default());
    let endpoint = Arc::new(QuicEndpoint::new(None, socket, 0, resources).unwrap());
    let connector = managed(endpoint.clone());
    let resolver: Arc<dyn Resolver> = Arc::new(FixedResolver(vec![address]));
    let target = NetLocation::from_str("resolved-quic.test:443", None)
        .unwrap()
        .into();
    let Err(error) = connector.connect_quic(&resolver, &target).await else {
        panic!("the protected QUIC candidate was unexpectedly accepted");
    };
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(
        error.to_string(),
        "managed TUN subnet cannot be an outbound target"
    );
    check_rotation(&connector, address, &endpoint);
}
