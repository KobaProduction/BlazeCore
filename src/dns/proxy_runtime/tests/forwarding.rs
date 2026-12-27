use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Debug)]
struct RemoteOnly;
impl Resolver for RemoteOnly {
    fn resolve_location(&self, location: &NetLocation) -> crate::resolver::ResolveFuture {
        assert_eq!(location.address().to_string(), "second.invalid");
        Box::pin(async { Err(io::Error::other("proxy name is only resolvable remotely")) })
    }
}
use tokio::net::{TcpListener, TcpStream};
pub(super) async fn exercise() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let first = listener.local_addr().unwrap();
    let fixture = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(5), serve(listener))
            .await
            .unwrap();
    });
    let provider = provider(first, &resources);
    drop(
        provider
            .connect_tcp("192.0.2.53:80".parse().unwrap(), None, None)
            .await
            .unwrap(),
    );
    fixture.await.unwrap();
}
async fn serve(listener: TcpListener) {
    let (mut stream, _) = listener.accept().await.unwrap();
    for downstream in [true, false] {
        greet(&mut stream, downstream).await;
        target(&mut stream, downstream).await;
        stream
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
            .await
            .unwrap();
    }
    assert!(stream.read_u8().await.is_err());
}
async fn greet(stream: &mut TcpStream, downstream: bool) {
    let mut greeting = [0; 3];
    stream.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 1, 0]);
    stream.write_all(&[5, 0]).await.unwrap();
    let mut header = [0; 4];
    stream.read_exact(&mut header).await.unwrap();
    assert_eq!(header, [5, 1, 0, if downstream { 3 } else { 1 }]);
}
async fn target(stream: &mut TcpStream, downstream: bool) {
    if downstream {
        let length = stream.read_u8().await.unwrap();
        let mut name = vec![0; length as usize];
        stream.read_exact(&mut name).await.unwrap();
        assert_eq!(name, b"second.invalid");
        assert_eq!(stream.read_u16().await.unwrap(), 1080);
    } else {
        let mut address = [0; 4];
        stream.read_exact(&mut address).await.unwrap();
        assert_eq!(address, [192, 0, 2, 53]);
        assert_eq!(stream.read_u16().await.unwrap(), 80);
    }
}
fn provider(first: SocketAddr, resources: &Arc<ResourceScope>) -> ProxyRuntimeProvider {
    let resolver: Arc<dyn Resolver> = Arc::new(RemoteOnly);
    let clock = Arc::default();
    use crate::tcp::chain_builder::ClientTransportFactory;
    use crate::thread_util::WorkerCount;
    let factory = ClientTransportFactory::new(
        resources,
        WorkerCount::STANDALONE,
        &clock,
        &EgressSockets::Standalone,
    );
    let chains = chains(first, &factory, &resolver);
    ProxyRuntimeProvider::with_bootstrap(chains, resolver, Duration::from_secs(2), resources)
}
fn chains(
    first: SocketAddr,
    factory: &crate::tcp::chain_builder::ClientTransportFactory<'_>,
    resolver: &Arc<dyn Resolver>,
) -> Arc<ClientChainGroup> {
    let chain = crate::config::test_support::from_json(serde_json::json!([
        {"address": first.to_string(), "protocol": {"type": "socks"}},
        {"address": "second.invalid:1080", "protocol": {"type": "socks"}}
    ]))
    .unwrap();

    Arc::new(
        factory
            .build_group(
                crate::option_util::NoneOrSome::One(chain),
                resolver.clone(),
                Default::default(),
            )
            .unwrap(),
    )
}
