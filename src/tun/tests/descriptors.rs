use super::*;
use crate::resources::ResourceScope;

type Task = tokio::task::JoinHandle<std::io::Result<()>>;
pub(super) fn check_isolated(key: &str) {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "tun::tests::invalid_raw_descriptors_return_errors_without_aborting",
        ])
        .env(key, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("test result: ok. 1 passed;"),
        "raw descriptor test failed: {}\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}
pub(super) async fn check_invalid(fd: i32, close: bool, resources: &Arc<ResourceScope>) {
    let mut config = TunServerConfig::new();
    config.raw_fd = Some(fd);
    config.close_fd_on_drop = close;
    let (_shutdown, stopped) = oneshot::channel();
    let error = run_tun_server(
        config,
        Arc::new(ClientProxySelector::new(Vec::new())),
        Arc::new(crate::resolver::NativeResolver::new()),
        stopped,
        resources,
    )
    .await
    .unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EBADF));
}
pub(super) async fn check_failure(fail_before_start: bool, resources: &Arc<ResourceScope>) {
    let (peer, tun) = std::os::unix::net::UnixStream::pair().unwrap();
    let mut peer = Some(peer);
    if fail_before_start {
        peer.take();
    }
    let config = compiled_config(r#"{"packet_information":false}"#);
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let started = start_tun_server_with_owned_fd(config, tun.into(), resolver, resources).await;
    let error = if fail_before_start {
        started.unwrap_err()
    } else {
        let task = started.unwrap();
        peer.take();
        after_ready(task).await
    };
    assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
}
async fn after_ready(task: Task) -> std::io::Error {
    tokio::time::timeout(std::time::Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err()
}
pub(super) async fn start(device: std::os::fd::OwnedFd, resources: &Arc<ResourceScope>) -> Task {
    start_tun_server_with_owned_fd(
        compiled_config(r#"{"packet_information":false}"#),
        device,
        Arc::new(crate::resolver::NativeResolver::new()),
        resources,
    )
    .await
    .unwrap()
}
pub(super) async fn uncompiled(
    device: std::os::fd::OwnedFd,
    resources: &Arc<ResourceScope>,
) -> std::io::Result<Task> {
    let mut config = compiled_config(r#"{"rules":[{"masks":"0.0.0.0/0","action":"block"}]}"#);
    config.rules.iter_mut().next().unwrap().criteria.compiled = None;
    start_tun_server_with_owned_fd(
        config,
        device,
        Arc::new(crate::resolver::NativeResolver::new()),
        resources,
    )
    .await
}
pub(super) fn assert_uncompiled(error: std::io::Error) {
    assert_eq!(
        error.to_string(),
        "routing predicates must be compiled during config preparation"
    );
}
pub(super) async fn run_borrowed(
    config: TunServerConfig,
    rx: oneshot::Receiver<()>,
    resources: &Arc<ResourceScope>,
) {
    run_tun_server(
        config,
        Arc::new(ClientProxySelector::new(Vec::new())),
        Arc::new(crate::resolver::NativeResolver::new()),
        rx,
        resources,
    )
    .await
    .unwrap();
}
