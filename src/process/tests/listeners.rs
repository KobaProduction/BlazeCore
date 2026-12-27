use super::*;
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
fn available_address() -> SocketAddr {
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = reservation.local_addr().unwrap();
    drop(reservation);
    address
}
pub(super) async fn shared() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let address = available_address();
    std::fs::write(&path, socks_document(address).to_string()).unwrap();
    let paths = [path.to_str().unwrap().to_owned()];
    let mut previous = prepare(&paths, None).await.unwrap();
    let mut running = RunningServers::default();
    running.start(&mut previous).await.unwrap();
    let mut next = prepare(&paths, Some(&previous)).await.unwrap();
    next.tcp = TcpListeners::prepare(&next.validated.configs, &previous.tcp, &[]).unwrap();
    running.stop().await;
    previous.tcp.retain_shared(&next.tcp);
    let mut queued = tokio::net::TcpStream::connect(address).await.unwrap();
    queued.write_all(&[5, 1, 0]).await.unwrap();
    drop(previous);
    assert!(std::net::TcpListener::bind(address).is_err());
    activate(running, next, queued, address).await;
}
async fn activate(
    mut running: RunningServers,
    mut next: PreparedServers,
    mut queued: TcpStream,
    address: SocketAddr,
) {
    running.start(&mut next).await.unwrap();
    let mut response = [0; 2];
    assert!(
        tokio::time::timeout(Duration::from_millis(50), queued.read_exact(&mut response))
            .await
            .is_err()
    );
    next.tcp.activate();
    queued.read_exact(&mut response).await.unwrap();
    assert_eq!(response, [5, 0]);
    drop(queued);
    running.shutdown(&[&next]).await.unwrap();
    drop(next);
    crate::socket_util::new_tcp_listener(address, 128, None).unwrap();
}
#[cfg(unix)]
pub(super) async fn uncommitted(shutdown: bool) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let paths = [path.to_str().unwrap().to_owned()];
    let (mut previous, mut running) = start(&path, &paths).await;
    let address = available_address();
    let unix_path = directory.path().join("listener.sock");
    write_candidate(&path, directory.path(), address, &unix_path);
    let candidate = prepare(&paths, Some(&previous)).await.unwrap();
    let clients = check_uncommitted(
        &mut running,
        &mut previous,
        candidate,
        address,
        &unix_path,
        shutdown,
    )
    .await;
    reacquire(running, previous, clients, &paths, &unix_path).await;
}

#[cfg(unix)]
async fn check_uncommitted(
    running: &mut RunningServers,
    previous: &mut PreparedServers,
    mut candidate: PreparedServers,
    address: SocketAddr,
    unix_path: &Path,
    shutdown: bool,
) -> Clients {
    let resolver = std::sync::Arc::downgrade(&candidate.dns.get_by_name("candidate").unwrap());
    let clients = connect(running, previous, &mut candidate, address, unix_path).await;
    reject(running, previous, &mut candidate, shutdown).await;
    drop(candidate);
    assert!(resolver.upgrade().is_none());
    clients
}

#[cfg(unix)]
async fn start(path: &Path, paths: &[String]) -> (PreparedServers, RunningServers) {
    std::fs::write(path, socks_document("127.0.0.1:0").to_string()).unwrap();
    let mut previous = prepare(paths, None).await.unwrap();
    let mut running = RunningServers::default();
    running.start(&mut previous).await.unwrap();
    (previous, running)
}
#[cfg(unix)]
fn write_candidate(path: &Path, directory: &Path, address: SocketAddr, unix_path: &Path) {
    std::fs::write(
        path,
        json!({
            "version": 1,
            "dns": {"groups": {"candidate": {"servers": "udp://127.0.0.1:9", "fake_ip": {
                "state_file": directory.join("state.json"), "max_entries": 16
            }}}},
            "inbounds": {
                "tcp": {"listen": address.to_string(), "protocol": {"type": "socks"},
                    "dns": {"servers": "candidate"}, "routing": "main"},
                "unix": {"path": unix_path, "protocol": {"type": "socks"},
                    "dns": {"servers": "candidate"}, "routing": "main"}
            },
            "routing": {"main": direct_policy(json!([]))}
        })
        .to_string(),
    )
    .unwrap();
}
#[cfg(unix)]
type Clients = (TcpStream, tokio::net::UnixStream);
#[cfg(unix)]
async fn connect(
    running: &mut RunningServers,
    previous: &mut PreparedServers,
    candidate: &mut PreparedServers,
    address: SocketAddr,
    unix_path: &Path,
) -> Clients {
    candidate.tcp =
        TcpListeners::prepare(&candidate.validated.configs, &previous.tcp, &[]).unwrap();
    running.stop().await;
    previous.tcp.retain_shared(&candidate.tcp);
    running.start(candidate).await.unwrap();
    let mut tcp = tokio::net::TcpStream::connect(address).await.unwrap();
    let mut unix = tokio::net::UnixStream::connect(unix_path).await.unwrap();
    // Pipelined negotiation would open a lease-owning DNS stream without the gate.
    let request = [5, 1, 0, 5, 1, 0, 1, 198, 18, 0, 1, 0, 53];
    tcp.write_all(&request).await.unwrap();
    unix.write_all(&request).await.unwrap();
    assert_blocked(&mut tcp, &mut unix).await;
    (tcp, unix)
}
#[cfg(unix)]
async fn assert_blocked(tcp: &mut TcpStream, unix: &mut tokio::net::UnixStream) {
    for stream in [tcp as &mut dyn crate::async_stream::AsyncStream, unix] {
        assert!(
            tokio::time::timeout(Duration::from_millis(50), stream.read_u8())
                .await
                .is_err(),
            "uncommitted listener admitted a flow"
        );
    }
}
#[cfg(unix)]
async fn reject(
    running: &mut RunningServers,
    previous: &mut PreparedServers,
    candidate: &mut PreparedServers,
    shutdown: bool,
) {
    if shutdown {
        running.shutdown(&[previous, candidate]).await.unwrap();
    } else {
        // Covers failure after listener startup but before activation commits.
        Box::pin(blazecore_application::runtime::restore(
            &mut ReloadEffects::default(),
            previous,
            candidate,
            running,
        ))
        .await
        .unwrap();
    }
}
#[cfg(unix)]
async fn reacquire(
    mut running: RunningServers,
    previous: PreparedServers,
    (tcp, unix): Clients,
    paths: &[String],
    unix_path: &Path,
) {
    // Queued clients stay open while the same persistent pool is acquired again.
    let mut next = prepare(paths, Some(&previous)).await.unwrap();
    running.stop().await;
    next.tcp = TcpListeners::prepare(&next.validated.configs, &previous.tcp, &[]).unwrap();
    running.start(&mut next).await.unwrap();
    let mut queued = tokio::net::UnixStream::connect(unix_path).await.unwrap();
    queued.write_all(&[5, 1, 0]).await.unwrap();
    next.tcp.activate();
    let mut response = [0; 2];
    queued.read_exact(&mut response).await.unwrap();
    assert_eq!(response, [5, 0]);
    drop((tcp, unix, queued));
    running.shutdown(&[&previous, &next]).await.unwrap();
}
fn scoped_document(path: &Path) {
    std::fs::write(
        path,
        inbound_document(
            json!({"listen": "[fe80::1%2]:8080-8081", "protocol": {"type": "http"}}),
            direct_policy(json!([])),
        )
        .to_string(),
    )
    .unwrap();
}
pub(super) async fn scoped() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    scoped_document(&path);
    let prepared = prepare(&[path.to_str().unwrap().to_owned()], None)
        .await
        .unwrap();
    assert_scope(&prepared)
}
fn assert_scope(prepared: &PreparedServers) {
    let crate::config::ResolvedConfig::Server(server) = &prepared.validated.configs[0] else {
        panic!()
    };
    let BindLocation::Address(addresses) = &server.bind_location else {
        panic!()
    };
    let resolved: Vec<_> = addresses
        .iter()
        .flat_map(|address| address.to_socket_addrs().unwrap())
        .collect();
    assert_eq!(
        resolved,
        [
            "[fe80::1%2]:8080".parse().unwrap(),
            "[fe80::1%2]:8081".parse().unwrap()
        ]
    );
}
