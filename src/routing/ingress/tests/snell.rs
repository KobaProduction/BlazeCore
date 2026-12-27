use super::*;
use crate::async_stream::{AsyncFlushMessage, AsyncReadSourcedMessage, AsyncWriteTargetedMessage};
use crate::snell::snell_udp_stream::{SnellUdpClientStream, SnellUdpStream};
use futures::future::poll_fn;

#[derive(Debug)]
struct DnsAddress;
impl Resolver for DnsAddress {
    fn resolve_location(&self, location: &NetLocation) -> ResolveFuture {
        assert_eq!(location.to_string(), "dns.example:53");
        Box::pin(async { Ok(vec!["192.0.2.53:53".parse().unwrap()]) })
    }
}

#[tokio::test]
async fn snell_dns_hostname_replies_are_resolved_before_ip_only_framing() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    tokio::time::timeout(std::time::Duration::from_secs(5), round_trip(resources))
        .await
        .unwrap();
}
fn dns_selector(resolver: &Arc<dyn Resolver>) -> Arc<ClientProxySelector> {
    let context = Arc::new(DnsContext::new(Default::default(), resolver.clone()).unwrap());
    Arc::new(
        ClientProxySelector::new(vec![])
            .with_fake_dns_context(Some(context))
            .unwrap(),
    )
}
async fn round_trip(resources: Arc<crate::resources::ResourceScope>) {
    let resolver: Arc<dyn Resolver> = Arc::new(DnsAddress);
    let selector = dns_selector(&resolver);
    let (client, server) = tokio::io::duplex(8192);
    let server = SnellUdpStream::new(
        Box::new(crate::vless::VlessMessageStream::new(Box::new(server))),
        4096,
    );
    let _server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(serve(
        server, selector, resolver, resources,
    )));
    let mut client = SnellUdpClientStream::new(
        Box::new(crate::vless::VlessMessageStream::new(Box::new(client))),
        4096,
    );
    send_queries(&mut client).await;
    check_reply(&mut client).await;
}
async fn serve(
    server: SnellUdpStream,
    selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    resources: Arc<crate::resources::ResourceScope>,
) -> io::Result<()> {
    crate::routing::run_udp_routing(
        crate::routing::ServerStream::Targeted(Box::new(server)),
        selector,
        resolver,
        false,
        &resources,
    )
    .await
}

async fn send_queries(client: &mut SnellUdpClientStream) {
    let target = NetLocation::from_str("dns.example:53", None).unwrap();
    for payload in [b"not DNS".to_vec(), query(RecordType::A)] {
        poll_fn(|cx| Pin::new(&mut *client).poll_write_targeted_message(cx, &payload, &target))
            .await
            .unwrap();
        poll_fn(|cx| Pin::new(&mut *client).poll_flush_message(cx))
            .await
            .unwrap();
    }
}
async fn check_reply(client: &mut SnellUdpClientStream) {
    let mut bytes = [0; 4096];
    let mut buf = ReadBuf::new(&mut bytes);
    let source = poll_fn(|cx| Pin::new(&mut *client).poll_read_sourced_message(cx, &mut buf))
        .await
        .unwrap();
    assert_eq!(source, "192.0.2.53:53".parse().unwrap());
    let response = Message::from_vec(buf.filled()).unwrap();
    assert_eq!(response.metadata.id, 42);
    assert_eq!(response.answers.len(), 1);
}
