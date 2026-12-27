use super::*;
use crate::address::NetLocationMask;
use crate::client_proxy_selector::{ClientProxySelector, ConnectAction, ConnectRule};
use crate::dns::DnsRoute;
use crate::routing::ingress::DatagramCapability;
use std::net::SocketAddr;
use std::pin::Pin;
use tokio::net::UdpSocket;

#[derive(Debug)]
struct ResolverRoles(SocketAddr);

impl Resolver for ResolverRoles {
    fn route_resolver(&self, route: DnsRoute) -> Option<Arc<dyn Resolver>> {
        assert_eq!(route, DnsRoute::Direct, "unexpected proxy lookup");
        None
    }

    fn resolve_location(&self, _: &NetLocation) -> crate::resolver::ResolveFuture {
        let destination = self.0;
        Box::pin(async move { Ok(vec![destination]) })
    }
}

fn mixed() -> ClientProxySelector {
    let socket = crate::tcp::socket_connector_impl::SocketConnectorImpl::new_tcp(None, true);
    let initial = InitialHopEntry::Direct(Arc::new(socket));
    let group = ClientChainGroup::new(vec![
        ClientProxyChain::new(vec![initial], vec![]),
        ClientProxyChain::new(vec![proxy_entry(1080, true)], vec![]),
    ]);
    ClientProxySelector::new(vec![ConnectRule::new(
        vec![NetLocationMask::ANY],
        ConnectAction::new_allow(None, group),
    )])
}

#[tokio::test]
async fn mixed_group_uses_one_path_for_ip_reply_and_send() {
    let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let destination = receiver.local_addr().unwrap();
    let resolver: Arc<dyn Resolver> = Arc::new(ResolverRoles(destination));
    let selector = mixed();
    let ingress = DatagramCapability::new(&selector, &resolver);
    let name = NetLocation::from_str("mixed.example", Some(destination.port())).unwrap();
    let target = ingress.prepare(name, b"ping").unwrap();
    let mut setup = ingress.connect(target, true, None).await.unwrap();
    assert_eq!(
        setup.reply_identity.to_socket_addr_nonblocking(),
        Some(destination)
    );
    send(&mut *setup.stream, &receiver).await;
}

async fn send(stream: &mut dyn AsyncMessageStream, receiver: &UdpSocket) {
    std::future::poll_fn(|cx| Pin::new(&mut *stream).poll_write_message(cx, b"ping"))
        .await
        .unwrap();
    let mut bytes = [0; 8];
    let len = tokio::time::timeout(std::time::Duration::from_secs(2), receiver.recv(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&bytes[..len], b"ping");
}
