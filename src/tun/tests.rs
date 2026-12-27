use super::*;
use crate::{address::NetLocation, routing::packet_tcp::handle_tcp_connection};
#[cfg(unix)]
use std::os::fd::AsRawFd;
use tokio::task::JoinSet;

#[cfg(unix)]
fn compiled_config(yaml: &str) -> ResolvedTunConfig {
    let mut config: ResolvedTunConfig = crate::config::test_support::from_json_str(yaml).unwrap();
    for rule in config.rules.iter_mut() {
        rule.compile(&mut crate::rules::Compiler::default())
            .unwrap();
    }
    config
}
#[cfg(unix)]
mod descriptors;
mod relay;
#[cfg(unix)]
#[tokio::test]
async fn startup_acknowledges_initialization_and_returns_errors() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let invalid = compiled_config(r#"{"resource_limits":{"tcp_buffer_size":0}}"#);
    let error = start_tun_server(invalid, resolver.clone(), &resources)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    let (_peer, device) = std::os::unix::net::UnixDatagram::pair().unwrap();
    let task = start_tun_server_with_owned_fd(
        compiled_config(r#"{"packet_information":false}"#),
        device.into(),
        resolver,
        &resources,
    )
    .await
    .unwrap();
    assert!(!task.is_finished());
    task.abort();
    let _ = task.await;
}

#[cfg(unix)]
#[test]
fn invalid_raw_descriptors_return_errors_without_aborting() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    const CHILD: &str = "BLAZECORE_INVALID_TUN_FD_CHILD";
    if std::env::var_os(CHILD).is_none() {
        descriptors::check_isolated(CHILD);
        return;
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            for fd in [-1, -2, i32::MAX] {
                for close in [false, true] {
                    descriptors::check_invalid(fd, close, &resources).await;
                }
            }
        });
}

#[cfg(unix)]
#[tokio::test]
async fn device_failure_propagates_before_and_after_readiness() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    for fail_before_start in [false, true] {
        descriptors::check_failure(fail_before_start, &resources).await;
    }
}

#[tokio::test]
async fn proxy_handshake_bytes_reach_the_tun_connection_before_relay_data() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let route = relay::socks_route(&proxy, &resources);
    let control = Arc::new(tcp_conn::TcpConnectionControl::new(1024, 1024));
    let (wake, _wake_rx) = wake::Wake::new().unwrap();
    let connection = tcp_conn::TcpConnection::new(control.clone(), wake);
    let (release, released) = tokio::sync::oneshot::channel();
    let mut tasks = JoinSet::new();
    tasks.spawn(relay::serve(proxy, released));
    let target = NetLocation::from_str("127.0.0.1:80", None).unwrap();
    tasks.spawn(relay::forward(connection, target, route, resources));
    let mut received = Vec::new();
    receive_tun_bytes(&control, &mut received, b"greeting").await;
    release.send(()).unwrap();
    receive_tun_bytes(&control, &mut received, b"greetinglater").await;
    tasks.shutdown().await;
}

#[tokio::test]
async fn sniffed_ip_routes_and_replays_through_the_stack_connection() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        relay::check_replay(resources).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn fake_dns_adapter_contract() {
    use crate::tcp::ingress::tests::FakeTcpCase;
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        for case in [
            FakeTcpCase::Dns,
            FakeTcpCase::Tls,
            FakeTcpCase::Http,
            FakeTcpCase::Plain,
            FakeTcpCase::Unknown,
        ] {
            relay::check_case(case).await;
        }
    })
    .await
    .unwrap();
}

async fn receive_tun_bytes(
    control: &tcp_conn::TcpConnectionControl,
    received: &mut Vec<u8>,
    expected: &[u8],
) {
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        while received.len() < expected.len() {
            let mut bytes = [0; 64];
            let count = control.dequeue_send_data(&mut bytes);
            received.extend_from_slice(&bytes[..count]);
            control.wake_sender();
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(received, expected);
}

#[cfg(unix)]
#[tokio::test]
async fn startup_propagates_required_offload_validation_failure() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (_peer, device) = std::os::unix::net::UnixDatagram::pair().unwrap();
    let config = compiled_config(&format!(
        r#"{{"device_fd":{},"segmentation_offload":true}}"#,
        device.as_raw_fd()
    ));
    let resolver = Arc::new(crate::resolver::NativeResolver::new());
    let result = start_tun_server(config, resolver, &resources).await;
    match result {
        Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput),
        Ok(handle) => {
            handle.abort();
            let _ = handle.await;
            panic!("TUN startup incorrectly succeeded");
        }
    }
    assert!(unsafe { libc::fcntl(device.as_raw_fd(), libc::F_GETFD) } >= 0);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn startup_propagates_device_creation_failure() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let config = compiled_config(&format!(
        r#"{{"device_name":"{}","segmentation_offload":true}}"#,
        "x".repeat(libc::IFNAMSIZ + 1)
    ));
    let result = start_tun_server(
        config,
        Arc::new(crate::resolver::NativeResolver::new()),
        &resources,
    )
    .await;
    match result {
        Err(error) => assert!(error.to_string().contains("Failed to create TUN device")),
        Ok(handle) => {
            handle.abort();
            let _ = handle.await;
            panic!("TUN startup incorrectly succeeded");
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn startup_initializes_device_before_returning_and_abort_releases_it() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    use std::io::Read;
    let (mut peer, device) = std::os::unix::net::UnixStream::pair().unwrap();
    peer.set_nonblocking(true).unwrap();
    let fd = device.as_raw_fd();
    let handle = descriptors::start(device.into(), &resources).await;
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    assert_eq!(
        peer.read(&mut [0]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    handle.abort();
    assert!(handle.await.unwrap_err().is_cancelled());
    assert!(flags >= 0 && flags & libc::O_NONBLOCK != 0);
    assert_eq!(peer.read(&mut [0]).unwrap(), 0);
}

#[cfg(unix)]
#[tokio::test]
async fn owned_tun_fd_closes_on_unpolled_drop_and_selector_failure() {
    use std::{io::Read, os::unix::net::UnixStream, time::Duration};

    let resources = crate::resources::test_support::new_scope(Default::default());
    for run in [false, true] {
        let (mut peer, device) = UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let startup = descriptors::uncompiled(device.into(), &resources);
        if run {
            let error = startup.await.unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
            descriptors::assert_uncompiled(error);
        } else {
            drop(startup);
        }
        assert_eq!(peer.read(&mut [0]).unwrap(), 0, "run={run}");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn borrowed_tun_fd_remains_open_after_stop() {
    const CHILD: &str = "BLAZECORE_BORROWED_TUN_FD_CHILD";
    if std::env::var_os(CHILD).is_none() {
        blazecore_test_support::isolated::run_isolated(
            "tun::tests::borrowed_tun_fd_remains_open_after_stop",
            CHILD,
            "1",
        );
        return;
    }

    let resources = crate::resources::test_support::new_scope(Default::default());
    for close in [false, true] {
        check_borrowed(&resources, close).await;
    }
}
#[cfg(unix)]
async fn check_borrowed(resources: &Arc<crate::resources::ResourceScope>, close: bool) {
    let (peer, client) = std::os::unix::net::UnixStream::pair().unwrap();
    peer.set_read_timeout(Some(std::time::Duration::from_secs(1)))
        .unwrap();
    let config = TunServerConfig::new()
        .raw_fd(client.as_raw_fd())
        .close_fd_on_drop(close);
    let (tx, rx) = oneshot::channel();
    tx.send(()).unwrap();
    descriptors::run_borrowed(config, rx, resources).await;
    check_descriptor_lifetime(peer, client);
}
#[cfg(unix)]
fn check_descriptor_lifetime(
    mut peer: std::os::unix::net::UnixStream,
    mut client: std::os::unix::net::UnixStream,
) {
    use std::io::{Read, Write};
    let mut received = [0];
    client.write_all(b"x").unwrap();
    peer.read_exact(&mut received).unwrap();
    assert_eq!(received, *b"x");
    drop(client);
    assert_eq!(
        peer.read(&mut [0]).unwrap(),
        0,
        "stack leaked its duplicate descriptor"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn explicit_offload_rejects_provided_fd_before_taking_ownership() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    for close in [false, true] {
        let (_peer, client) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let config = TunServerConfig::new()
            .raw_fd(client.as_raw_fd())
            .close_fd_on_drop(close)
            .segmentation_offload(true);
        let (_tx, rx) = oneshot::channel();
        let error = run_tun_server(
            config,
            Arc::new(ClientProxySelector::new(Vec::new())),
            Arc::new(crate::resolver::NativeResolver::new()),
            rx,
            &resources,
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert!(unsafe { libc::fcntl(client.as_raw_fd(), libc::F_GETFD) } >= 0);
    }
}
