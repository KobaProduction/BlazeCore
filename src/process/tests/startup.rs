use super::*;
#[cfg(any(unix, windows))]
use tokio::sync::oneshot;
pub(super) async fn deferred_binds() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let challenge = occupied.local_addr().unwrap();
    let ntp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let old = socks_document(challenge);
    std::fs::write(&path, old.to_string()).unwrap();
    let paths = [path.to_str().unwrap().to_owned()];
    let previous = prepare(&paths, None).await.unwrap();
    write_certificate(&path, directory.path(), &ntp, challenge);
    let mut candidate = candidate(&paths, &previous).await;
    check_activation(&ntp, &mut candidate, &previous).await;
}
fn write_certificate(
    path: &Path,
    directory: &Path,
    ntp: &tokio::net::UdpSocket,
    challenge: std::net::SocketAddr,
) {
    let mut config = inbound_document(
        json!({"listen": "127.0.0.1:0", "protocol": {"type": "tls", "default_tls_target": {
            "certificate_source": "managed", "protocol": {"type": "socks"}
        }}}),
        direct_policy(json!([])),
    );
    config["settings"] =
        json!({"ntp": {"server": ntp.local_addr().unwrap().to_string(), "timeout_secs": 1}});
    config["certificates"] = json!({"managed": {
        "type": "acme", "domains": ["proxy.test"],
        "directory_url": "http://127.0.0.1:9/directory", "state_dir": directory.join("state"),
        "challenge": {"type": "http01", "listen": [challenge.to_string()]}
    }});
    std::fs::write(path, config.to_string()).unwrap();
}
async fn candidate(paths: &[String], previous: &PreparedServers) -> PreparedServers {
    prepare_tracking(
        paths,
        config::load_config_candidate(paths, true).await.unwrap(),
        Some(&previous.dns),
        &mut |_, _, _| {},
        &mut None,
        PreparationServices {
            previous_servers: Some(previous),
            browser: &previous.browser,
            security: &previous.security,
            egress: &previous.egress,
            network: &crate::desktop::NetworkSession::default(),
            resources: &previous.resources,
            workers: previous.workers,
        },
    )
    .await
    .unwrap()
}
async fn check_activation(
    ntp: &tokio::net::UdpSocket,
    candidate: &mut PreparedServers,
    previous: &PreparedServers,
) {
    let mut packet = [0; 48];
    assert!(
        tokio::time::timeout(Duration::from_millis(20), ntp.recv_from(&mut packet))
            .await
            .is_err()
    );
    let mut running = RunningServers::default();
    let error = running.start(candidate).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
    assert!(error.to_string().contains("HTTP-01 bind"), "{error}");
    tokio::time::timeout(Duration::from_secs(1), ntp.recv_from(&mut packet))
        .await
        .unwrap()
        .unwrap();
    running.shutdown(&[candidate, previous]).await.unwrap();
}
#[cfg(any(unix, windows))]
pub(super) async fn cancelled_stop() {
    let (shutdown, stop) = oneshot::channel();
    let (stopping, stop_requested) = oneshot::channel();
    let (finish, allow_exit) = oneshot::channel();
    let (cleaned_up, mut cleanup) = oneshot::channel();
    let task = tokio::spawn(async move {
        stop.await.unwrap();
        stopping.send(()).unwrap();
        allow_exit.await.unwrap();
        cleaned_up.send(()).unwrap();
        Ok(())
    });
    let mut running = RunningServers::default();
    let worker = crate::tun::TunTask::cooperative(shutdown, task);
    running.tun.push(worker);
    cancel(&mut running, stop_requested).await;
    resume(&mut running, finish).await;
    cleanup.try_recv().unwrap();
    assert!(running.tun.is_empty());
}
#[cfg(any(unix, windows))]
async fn cancel(running: &mut RunningServers, stop_requested: tokio::sync::oneshot::Receiver<()>) {
    let deadline = Duration::from_secs(5);
    let stopping = running.stop_listeners();
    tokio::pin!(stopping);
    assert!(futures::poll!(&mut stopping).is_pending());
    tokio::time::timeout(deadline, stop_requested)
        .await
        .unwrap()
        .unwrap();
}
#[cfg(any(unix, windows))]
async fn resume(running: &mut RunningServers, finish: tokio::sync::oneshot::Sender<()>) {
    let deadline = Duration::from_secs(5);
    let stopping = running.stop_listeners();
    tokio::pin!(stopping);
    assert!(futures::poll!(&mut stopping).is_pending());
    finish.send(()).unwrap();
    tokio::time::timeout(deadline, stopping).await.unwrap();
}
