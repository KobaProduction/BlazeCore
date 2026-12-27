use super::*;
use std::time::Duration;
use tokio::io::AsyncReadExt;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redirect_stop_waits_for_active_connection_resources() -> io::Result<()> {
    let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await?);
    let address = listener.local_addr()?;
    let admission = Arc::new(Semaphore::new(1));
    let generation = Arc::new(());
    let retired_generation = Arc::downgrade(&generation);
    let (task, entered_rx, release_tx) = blocking_redirect(listener, admission.clone(), generation);
    let deadline = Duration::from_secs(5);
    let mut client = TcpStream::connect(address).await?;
    tokio::time::timeout(deadline, entered_rx).await?.unwrap();
    assert_eq!(admission.available_permits(), 0);

    wait_for_stop(task, release_tx).await?;
    assert_eq!(admission.available_permits(), 1);
    assert!(retired_generation.upgrade().is_none());
    assert_eq!(
        tokio::time::timeout(deadline, client.read(&mut [0])).await??,
        0
    );
    Ok(())
}

type BlockingRedirect = (TunTask, oneshot::Receiver<()>, std::sync::mpsc::Sender<()>);
fn blocking_redirect(
    listener: Arc<TcpListener>,
    admission: Arc<Semaphore>,
    generation: Arc<()>,
) -> BlockingRedirect {
    let (entered_tx, entered_rx) = oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let mut connection_signals = Some((entered_tx, release_rx));
    let task = start_redirect(listener, Some(admission), move |stream, _| {
        let (entered, release) = connection_signals.take().unwrap();
        let generation = generation.clone();
        Some(async move {
            let _connection_resources = (stream, generation);
            entered.send(()).unwrap();
            // Keep this poll in progress without occupying a Tokio worker.
            tokio::task::block_in_place(|| {
                let _ = release.recv();
            });
            std::future::pending::<()>().await;
        })
    });
    (task, entered_rx, release_tx)
}
async fn wait_for_stop(
    mut task: TunTask,
    release_tx: std::sync::mpsc::Sender<()>,
) -> io::Result<()> {
    let deadline = Duration::from_secs(5);
    task.request_stop();
    let stopped = task.wait();
    tokio::pin!(stopped);
    assert!(
        tokio::time::timeout(Duration::from_millis(100), &mut stopped)
            .await
            .is_err(),
        "redirect listener stopped while its connection was still running"
    );
    release_tx.send(()).unwrap();
    tokio::time::timeout(deadline, stopped).await???;
    Ok(())
}
#[tokio::test]
async fn redirect_accept_recovers_after_descriptor_exhaustion() -> io::Result<()> {
    const CHILD: &str = "BLAZECORE_REDIRECT_EXHAUSTION";
    if std::env::var_os(CHILD).is_none() {
        return run_exhaustion_child(CHILD);
    }
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let client = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
    let files = exhaust_descriptors();
    let accept = accept(&listener);
    tokio::pin!(accept);
    assert!(futures::poll!(&mut accept).is_pending());
    drop(files);
    let (_, peer) = tokio::time::timeout(std::time::Duration::from_secs(2), accept).await?;
    assert_eq!(peer, client.local_addr()?);
    Ok(())
}
fn run_exhaustion_child(child: &str) -> io::Result<()> {
    let output = std::process::Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "desktop::linux::ingress::tests::redirect_accept_recovers_after_descriptor_exhaustion",
            "--nocapture",
        ])
        .env(child, "1")
        .output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("test result: ok. 1 passed;"),
        "redirect exhaustion test failed: {}\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}
fn exhaust_descriptors() -> Vec<std::fs::File> {
    let limit = libc::rlimit {
        rlim_cur: 128,
        rlim_max: 128,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);
    let mut files = Vec::new();
    loop {
        match std::fs::File::open("/dev/null") {
            Ok(file) => files.push(file),
            Err(error) => {
                assert_eq!(error.raw_os_error(), Some(libc::EMFILE));
                break;
            }
        }
    }
    files
}
