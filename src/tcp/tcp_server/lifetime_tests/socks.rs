use super::*;
use crate::tcp::ingress::tests::failure_selector;
use tokio::io::{AsyncReadExt, DuplexStream};

#[tokio::test]
async fn socks_direct_connect_reports_the_target_peer_address() {
    timeout(Duration::from_secs(5), async {
        let resources = resources();
        let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
        for (bind, profiled) in [("127.0.0.1:0", false), ("[::1]:0", true)] {
            check_target(bind, profiled, &resources, resolver.clone()).await;
        }
    })
    .await
    .unwrap();
}
async fn check_target(
    bind: &str,
    profiled: bool,
    resources: &Arc<ResourceScope>,
    resolver: Arc<dyn Resolver>,
) {
    let listener = tokio::net::TcpListener::bind(bind).await.unwrap();
    let destination = listener.local_addr().unwrap();
    let selector = direct(profiled, resources, resolver.clone());
    let handler = proxy(profiled, selector, resolver.clone(), resources);
    let (mut peer, task) = start(resources.clone(), handler, resolver);
    let bound = socks_connect_bound(&mut peer, destination).await;
    let (mut target, accepted_peer) = listener.accept().await.unwrap();
    assert_eq!(bound, accepted_peer);
    check_payload(&mut peer, &mut target, profiled).await;
    drop((peer, target));
    task.await.unwrap().unwrap();
}

fn direct(
    profiled: bool,
    resources: &Arc<ResourceScope>,
    resolver: Arc<dyn Resolver>,
) -> Arc<ClientProxySelector> {
    use blazecore_domain::anti_dpi::{HttpHostCase, ProfileStrategies, Strategy};
    let profile = profiled.then(|| {
        ProfileStrategies::single(Strategy::HttpHostCase(
            HttpHostCase::with_host_options(Some("HOST"), Default::default()).unwrap(),
        ))
    });
    let direct = crate::tcp::chain_builder::build_direct_chain_group(resolver.clone(), resources)
        .with_anti_dpi(profile);
    Arc::new(ClientProxySelector::new(vec![ConnectRule::new(
        vec![crate::address::NetLocationMask::ANY],
        ConnectAction::new_allow(None, direct),
    )]))
}
fn proxy(
    profiled: bool,
    selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
) -> Arc<dyn TcpServerHandler> {
    if profiled {
        Arc::new(crate::mixed_handler::MixedTcpServerHandler::new(
            None, None, selector, resolver, resources,
        ))
    } else {
        Arc::new(crate::socks_handler::SocksTcpServerHandler::new(
            None, None, selector, resolver, resources,
        ))
    }
}
fn start(
    resources: Arc<ResourceScope>,
    handler: Arc<dyn TcpServerHandler>,
    resolver: Arc<dyn Resolver>,
) -> (DuplexStream, Forwarding) {
    spawn_with_capacity(resources, handler, resolver, 128)
}
async fn check_payload(
    peer: &mut DuplexStream,
    target: &mut tokio::net::TcpStream,
    profiled: bool,
) {
    let payload = b"GET / HTTP/1.1\r\nHost: local.test\r\n\r\n";
    peer.write_all(payload).await.unwrap();
    let mut received = vec![0; payload.len()];
    target.read_exact(&mut received).await.unwrap();
    if profiled {
        assert_eq!(
            received.as_slice(),
            b"GET / HTTP/1.1\r\nHOST: local.test\r\n\r\n"
        );
    } else {
        assert_eq!(received.as_slice(), payload);
    }
}
async fn socks_connect_bound(
    peer: &mut tokio::io::DuplexStream,
    destination: SocketAddr,
) -> SocketAddr {
    let mut request = vec![5, 1, 0, 5, 1, 0];
    request.extend(
        crate::socks_handler::write_location_to_vec(&NetLocation::from_ip_addr(
            destination.ip(),
            destination.port(),
        ))
        .unwrap(),
    );
    peer.write_all(&request).await.unwrap();
    let mut reply = [0; 5];
    peer.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 0, 5, 0, 0]);
    crate::socks_handler::read_location_direct(peer)
        .await
        .unwrap()
        .to_socket_addr_nonblocking()
        .unwrap()
}
const MIXED: &str = r#"[
  {
    "client_group": "choose",
    "type": "selector",
    "default": "DIRECT",
    "client_chains": [
      {
        "chain": [
          {
            "name": "upstream",
            "address": "127.0.0.1:8000",
            "protocol": {
              "type": "socks"
            }
          }
        ]
      },
      {
        "chain": [
          "direct"
        ]
      }
    ]
  },
  {
    "address": "127.0.0.1:1080",
    "protocol": {
      "type": "socks"
    },
    "rules": [
      {
        "mask": "0.0.0.0/0",
        "action": "allow",
        "client_chain": "choose"
      }
    ]
  }
]"#;
fn mixed_selector(
    resolver: Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
) -> Arc<ClientProxySelector> {
    let mut validated =
        crate::config::create_server_configs(serde_json::from_str(MIXED).unwrap()).unwrap();
    let crate::config::ResolvedConfig::Server(server) = validated.configs.remove(0) else {
        panic!("expected one SOCKS server");
    };
    let selector = crate::tcp::tcp_client_handler_factory::create_test_selector(
        server.rules.into_vec(),
        resolver.clone(),
        resources,
    )
    .unwrap();
    Arc::new(selector)
}
#[tokio::test]
async fn socks_direct_connect_reports_bound_address_from_mixed_selector() {
    let resources = resources();
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let selector = mixed_selector(resolver.clone(), &resources);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = listener.local_addr().unwrap();
    let handler = proxy(false, selector, resolver.clone(), &resources);
    let (mut peer, task) = start(resources, handler, resolver);
    timeout(Duration::from_secs(5), async {
        let bound = socks_connect_bound(&mut peer, destination).await;
        let (target, accepted_peer) = listener.accept().await.unwrap();
        assert_eq!(bound, accepted_peer);
        drop((peer, target));
        task.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_dial_failures_flush_exact_reply_before_eof() {
    let resources = resources();
    timeout(Duration::from_secs(5), async {
        for (blocked, kind, expected) in [
            (true, io::ErrorKind::Other, 2),
            (false, io::ErrorKind::PermissionDenied, 2),
            (false, io::ErrorKind::NetworkUnreachable, 3),
            (false, io::ErrorKind::HostUnreachable, 4),
            (false, io::ErrorKind::ConnectionRefused, 5),
            (false, io::ErrorKind::TimedOut, 1),
            (false, io::ErrorKind::Other, 1),
        ] {
            check_reply(resources.clone(), (!blocked).then_some(kind), expected).await;
        }
    })
    .await
    .unwrap();
}
async fn check_reply(resources: Arc<ResourceScope>, error: Option<io::ErrorKind>, expected: u8) {
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let selector = failure_selector(false, error);
    let handler = proxy(false, selector, resolver.clone(), &resources);
    let (stream, mut peer, flushes) = flush_stream(1024);
    let task = tokio::spawn(process_test_stream(resources, stream, handler, resolver));
    assert_failure(&mut peer, expected).await;
    assert!(flushes.load(Ordering::Relaxed) >= 2);
    let result = task.await.unwrap();
    match error {
        Some(kind) => assert_eq!(result.unwrap_err().kind(), kind),
        None => result.unwrap(),
    }
}
async fn assert_failure(peer: &mut DuplexStream, expected: u8) {
    peer.write_all(&[5, 1, 0, 5, 1, 0, 1, 203, 0, 113, 1, 1, 187, 42])
        .await
        .unwrap();
    let mut reply = Vec::new();
    peer.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 0, 5, expected, 0, 1, 0, 0, 0, 0, 0, 0]);
}
