use super::*;
use crate::address::NetLocation;
use crate::async_stream::AsyncStream;
use std::sync::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TRANSPORT_DATA: &[u8] = b"transport";

mod pinned_fallback;
mod selection;
mod transports;
type Calls = Arc<Mutex<Vec<String>>>;
fn location(address: &str) -> NetLocation {
    NetLocation::from_str(address, None).unwrap()
}
fn proxy(
    calls: &Calls,
    address: &str,
    lazy: bool,
    early_data: Option<Vec<u8>>,
) -> Box<dyn ProxyConnector> {
    Box::new(Proxy {
        location: location(address),
        lazy,
        early_data,
        calls: calls.clone(),
    })
}
#[test]
fn unselected_large_pools_keep_constant_time_round_robin() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let sockets: Vec<Arc<dyn SocketConnector>> = (0..10_000)
        .map(|index| Arc::new(Socket(index, events.clone())) as Arc<dyn SocketConnector>)
        .collect();
    let chain = pool(&sockets);
    for index in 0..20_000 {
        for udp in [false, true] {
            let path = chain.select(udp).unwrap();
            assert!(Arc::ptr_eq(
                path.initial.socket(),
                &sockets[index % sockets.len()]
            ));
        }
    }
}
fn pool(sockets: &[Arc<dyn SocketConnector>]) -> ClientProxyChain {
    ClientProxyChain::new(
        sockets
            .iter()
            .cloned()
            .map(InitialHopEntry::Direct)
            .collect(),
        Vec::new(),
    )
}
#[derive(Debug)]
struct Socket(usize, Arc<Mutex<Vec<String>>>);
#[async_trait::async_trait]
impl SocketConnector for Socket {
    async fn connect(
        &self,
        _: &Arc<dyn Resolver>,
        target: &ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncStream>> {
        self.1
            .lock()
            .unwrap()
            .push(format!("socket {} -> {}", self.0, target));
        let (stream, mut peer) = tokio::io::duplex(64);
        peer.write_all(TRANSPORT_DATA).await?;
        Ok(Box::new(stream))
    }
    async fn connect_udp_bidirectional(
        &self,
        _: &Arc<dyn Resolver>,
        _: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        unreachable!()
    }
    fn bind_interface(&self) -> Option<&str> {
        None
    }
}

#[derive(Debug)]
struct Proxy {
    location: NetLocation,
    lazy: bool,
    early_data: Option<Vec<u8>>,
    calls: Arc<Mutex<Vec<String>>>,
}
#[async_trait::async_trait]
impl ProxyConnector for Proxy {
    fn proxy_location(&self) -> &NetLocation {
        &self.location
    }
    fn supports_udp(&self) -> bool {
        true
    }
    fn needs_carrier_dialer(&self) -> bool {
        self.lazy
    }
    async fn prepare_target(
        &self,
        target: ResolvedLocation,
        _: &Arc<dyn Resolver>,
    ) -> std::io::Result<ResolvedLocation> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("prepare {} -> {}", self.location, target));
        Ok(target)
    }
    async fn setup_tcp_stream(
        &self,
        stream: Box<dyn AsyncStream>,
        target: &ResolvedLocation,
    ) -> std::io::Result<TcpClientSetupResult> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("{} -> {}", self.location, target));
        Ok(TcpClientSetupResult {
            client_stream: stream,
            early_data: self.early_data.clone(),
        })
    }
    async fn connect_tcp_with_dialer(
        &self,
        dialer: Arc<dyn CarrierDialer>,
        target: &ResolvedLocation,
    ) -> std::io::Result<TcpClientSetupResult> {
        if self.lazy {
            drop(dialer.open_stream().await?);
        }
        self.setup_tcp_stream(dialer.open_stream().await?, target)
            .await
    }
    async fn setup_udp_bidirectional(
        &self,
        mut stream: Box<dyn AsyncStream>,
        target: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("udp {} -> {}", self.location, target));
        let mut bytes = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            stream.read_to_end(&mut bytes),
        )
        .await
        .expect("UDP chain transport did not reach EOF")?;
        assert_eq!(bytes, TRANSPORT_DATA, "intermediate early data leaked");
        Ok(Box::new(crate::vless::VlessMessageStream::new(stream)))
    }
}

#[tokio::test]
async fn redial_replays_exact_selected_prefix_without_round_robin_or_direct_bypass() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let chain = lazy_chain(&calls);
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    for index in 0..2 {
        chain
            .connect_tcp(location("target.test:80").into(), &resolver)
            .await
            .unwrap();
        assert_eq!(*calls.lock().unwrap(), expected_redial(index));
        calls.lock().unwrap().clear();
    }
}
fn lazy_chain(calls: &Calls) -> ClientProxyChain {
    ClientProxyChain::new(
        (0..2)
            .map(|i| InitialHopEntry::Proxy {
                socket: Arc::new(Socket(i, calls.clone())),
                proxy: proxy(calls, "first.test:80", false, None),
            })
            .collect(),
        vec![vec![proxy(calls, "xhttp.test:443", true, None)]],
    )
}
fn expected_redial(index: usize) -> Vec<String> {
    vec![
        "prepare xhttp.test:443 -> target.test:80".into(),
        "prepare first.test:80 -> xhttp.test:443".into(),
        format!("socket {index} -> first.test:80"),
        "first.test:80 -> xhttp.test:443".into(),
        "prepare first.test:80 -> xhttp.test:443".into(),
        format!("socket {index} -> first.test:80"),
        "first.test:80 -> xhttp.test:443".into(),
        "xhttp.test:443 -> target.test:80".into(),
    ]
}

#[cfg(unix)]
#[tokio::test]
async fn pinned_later_endpoint_does_not_replace_the_same_directly_dialed_hostname() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let chain = repeated_host(&calls);
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let mut route = chain.select(false).unwrap().selected_route(&resolver);
    route.pinned_proxies = Some(pinned());
    route
        .connect(NetLocation::from_str("192.0.2.1:80", None).unwrap().into())
        .await
        .unwrap();
    let calls = calls.lock().unwrap();
    assert!(
        calls.iter().any(|call| call == "socket 0 -> same.test:443"),
        "{calls:?}"
    );
    assert!(
        calls
            .iter()
            .any(|call| call == "same.test:443 -> 127.0.0.2:443"),
        "{calls:?}"
    );
}
#[cfg(unix)]
fn pinned() -> Arc<PinnedProxies> {
    Arc::new(PinnedProxies {
        endpoints: std::collections::HashMap::from([(
            NetLocation::from_str("same.test:443", None).unwrap(),
            vec!["127.0.0.2:443".parse().unwrap()],
        )]),
        extra_attempts: tokio::sync::Semaphore::new(1),
    })
}
#[cfg(unix)]
fn repeated_host(calls: &Calls) -> ClientProxyChain {
    let proxy = || proxy(calls, "same.test:443", false, None);
    ClientProxyChain::new(
        vec![InitialHopEntry::Proxy {
            socket: Arc::new(Socket(0, calls.clone())),
            proxy: proxy(),
        }],
        vec![vec![proxy()]],
    )
}

#[test]
fn pooled_prefix_keys_include_each_selected_connector_identity() {
    let chain = mixed_pool();
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let mut keys = std::collections::HashSet::new();
    let paths = [chain.select(false).unwrap(), chain.select(false).unwrap()];
    for indices in [[0, 0, 0], [0, 1, 0], [1, 0, 0], [1, 1, 0]] {
        let mut path = paths[indices[0]].clone().into_owned();
        path.subsequent[0] = paths[indices[1]].subsequent[0].clone();
        let key = || prefix_key(&path, &resolver);
        let first = key();
        assert_eq!(first, key());
        assert!(
            keys.insert(first),
            "different prefix collapsed: {indices:?}"
        );
    }
}
fn prefix_key(path: &SelectedPath, resolver: &Arc<dyn Resolver>) -> RouteKey {
    path.selected_route(resolver)
        .prefix(NetLocation::from_str("same.test:443", None).unwrap().into())
        .route_key()
        .clone()
}
fn mixed_pool() -> ClientProxyChain {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let proxy = || proxy(&calls, "same.test:443", true, None);
    ClientProxyChain::new(
        vec![
            InitialHopEntry::Direct(Arc::new(Socket(0, calls.clone()))),
            InitialHopEntry::Direct(Arc::new(Socket(1, calls.clone()))),
        ],
        vec![vec![proxy(), proxy()], vec![proxy()]],
    )
}

#[test]
fn pooled_prefix_does_not_retain_its_own_proxy() {
    let chain = single_proxy();
    let initial = Arc::downgrade(&chain.select(false).unwrap().initial);
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let prefix = chain
        .select(false)
        .unwrap()
        .selected_route(&resolver)
        .prefix(
            NetLocation::from_str("xhttp.test:443", None)
                .unwrap()
                .into(),
        );
    drop(chain);
    assert!(initial.upgrade().is_none());
    assert_eq!(prefix.route_key().0.len(), 1);
}
fn single_proxy() -> ClientProxyChain {
    let calls = Arc::new(Mutex::new(Vec::new()));
    ClientProxyChain::new(
        vec![InitialHopEntry::Proxy {
            socket: Arc::new(Socket(0, calls.clone())),
            proxy: Box::new(Proxy {
                location: NetLocation::from_str("xhttp.test:443", None).unwrap(),
                lazy: true,
                early_data: None,
                calls,
            }),
        }],
        vec![],
    )
}
