use super::*;
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};
#[cfg(target_os = "linux")]
const PID: &str = "BLAZECORE_TEST_CURL_PID";
#[cfg(target_os = "linux")]
const BODY_SIZE: usize = 2 << 20;

#[cfg(target_os = "linux")]
fn run_fake_curl_child(name: &str, marker: &str, script_contents: &str) {
    use std::os::unix::fs::PermissionsExt;

    let directory = tempfile::tempdir().unwrap();
    let script = directory.path().join("curl");
    std::fs::write(&script, script_contents).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture"])
        .env(marker, "1")
        .env("BLAZECORE_TEST_CURL_BIN", script)
        .env("BLAZECORE_TEST_CURL_PID", directory.path().join("pid"))
        .output()
        .unwrap();
    crate::isolated::assert_one_test_passed(&output);
}

#[tokio::test]
async fn post_body_closes_stdin_and_preserves_response_bytes() {
    let server = crate::test_servers::start_local_http_server("0.0.0.0", 0)
        .await
        .unwrap();
    let payload: Vec<_> = (0..131071).map(|index| (index * 37) as u8).collect();
    let output = run_echo(server.local_addr().port(), &payload).await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, payload);
}

async fn run_echo(port: u16, payload: &[u8]) -> Output {
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        run_curl(
            &format!("http://127.0.0.1:{}/echo", port),
            CurlOptions::new()
                .post_data(payload.to_vec())
                .fail_on_http_error(true)
                .timeout(5),
        ),
    )
    .await
    .unwrap()
    .unwrap()
}

#[cfg(target_os = "linux")]
#[test]
fn cancellation_terminates_curl_during_output_and_stdin_waits() {
    const CHILD: &str = "BLAZECORE_CURL_CANCEL_CHILD";

    if std::env::var_os(CHILD).is_none() {
        run_fake_curl_child(
            "curl::tests::cancellation_terminates_curl_during_output_and_stdin_waits",
            CHILD,
            "#!/bin/sh\nprintf '%s\\n' \"$$\" > \"$BLAZECORE_TEST_CURL_PID\"\nexec sleep 30\n",
        );
        return;
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let pid_file = std::path::PathBuf::from(std::env::var_os(PID).unwrap());
    for post in [false, true] {
        cancel(&runtime, &pid_file, post);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn post_stdin_failure_terminates_and_reaps_curl() {
    const CHILD: &str = "BLAZECORE_CURL_STDIN_FAILURE_CHILD";

    if std::env::var_os(CHILD).is_none() {
        run_fake_curl_child(
            "curl::tests::post_stdin_failure_terminates_and_reaps_curl",
            CHILD,
            "#!/bin/sh\nprintf '%s' \"$$\" > \"$BLAZECORE_TEST_CURL_PID\"\nexec 0<&-\nexec sleep 30\n",
        );
        return;
    }
    let (result, elapsed) = post_failure();
    let (alive, waited, wait_error) = inspect_child();
    check_failure(result, elapsed, alive, waited, wait_error);
}

#[cfg(target_os = "linux")]
fn post_failure() -> (
    Result<std::io::Result<Output>, tokio::time::error::Elapsed>,
    Duration,
) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let started = Instant::now();
    let result = runtime.block_on(async {
        tokio::time::timeout(
            Duration::from_secs(5),
            run_curl(
                "http://127.0.0.1/",
                CurlOptions::new().post_data(vec![0; 1 << 20]),
            ),
        )
        .await
    });
    let elapsed = started.elapsed();
    (result, elapsed)
}

#[cfg(target_os = "linux")]
fn inspect_child() -> (bool, libc::pid_t, Option<i32>) {
    let pid: libc::pid_t = std::fs::read_to_string(std::env::var_os(PID).unwrap())
        .unwrap()
        .parse()
        .unwrap();
    let alive = unsafe { libc::kill(pid, 0) } == 0;
    let mut status = 0;
    let waited = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
    let wait_error = std::io::Error::last_os_error().raw_os_error();
    // Cleans up the deliberately persistent fixture even when testing a broken helper.
    if waited == 0 {
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            libc::waitpid(pid, &mut status, 0);
        }
    }
    (alive, waited, wait_error)
}

#[cfg(target_os = "linux")]
fn check_failure(
    result: Result<std::io::Result<Output>, tokio::time::error::Elapsed>,
    elapsed: Duration,
    alive: bool,
    waited: libc::pid_t,
    wait_error: Option<i32>,
) {
    assert_eq!(
        result
            .expect("curl stdin failure stalled")
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::BrokenPipe
    );
    assert!(!alive, "curl child survived the stdin error");
    assert_eq!(waited, -1, "curl child was not reaped before helper return");
    assert_eq!(wait_error, Some(libc::ECHILD));
    assert!(elapsed < Duration::from_secs(5));
}

#[test]
fn extracts_last_response_status() {
    let headers = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/2 200\r\n";
    assert_eq!(
        response_status_from_headers(headers.split(|b| *b == b'\n')),
        Some(200)
    );
}

#[test]
fn ignores_non_header_numbers() {
    let headers = b"response 500\ncurl completed in 200ms";
    assert_eq!(
        response_status_from_headers(headers.split(|b| *b == b'\n')),
        None
    );
}

#[cfg(target_os = "linux")]
fn cancel(runtime: &tokio::runtime::Runtime, pid_file: &std::path::Path, post: bool) {
    let options = cancel_options(post);
    let mut request = Box::pin(run_curl("http://127.0.0.1/", options));
    let pid: libc::pid_t = runtime.block_on(await_pid(pid_file, &mut request));
    let capacity = pipe_capacity(post, pid);
    let pending = runtime.block_on(async { futures::poll!(&mut request).is_pending() });
    drop(request);
    let exited = runtime
        .block_on(async { tokio::time::timeout(Duration::from_secs(3), await_exit(pid)).await });
    reap(pid);
    assert!(
        pending,
        "post={post}: request completed before cancellation"
    );
    check_cancel(capacity, exited, post);
    std::fs::remove_file(pid_file).unwrap();
}

#[cfg(target_os = "linux")]
fn cancel_options(post: bool) -> CurlOptions {
    if post {
        CurlOptions::new().post_data(vec![0; BODY_SIZE])
    } else {
        CurlOptions::new()
    }
}

#[cfg(target_os = "linux")]
fn pipe_capacity(post: bool, pid: libc::pid_t) -> Option<std::io::Result<i32>> {
    use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};
    post.then(|| {
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(format!("/proc/{pid}/fd/0"))
            .map(|stdin| unsafe { libc::fcntl(stdin.as_raw_fd(), libc::F_GETPIPE_SZ) })
    })
}

#[cfg(target_os = "linux")]
fn reap(pid: libc::pid_t) {
    // Reaps the observed exit, or disposes the still-owned child before failing.
    let mut status = 0;
    if unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) } == 0 {
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            libc::waitpid(pid, &mut status, 0);
        }
    }
}

#[cfg(target_os = "linux")]
fn check_cancel(
    capacity: Option<std::io::Result<i32>>,
    exited: Result<bool, tokio::time::error::Elapsed>,
    post: bool,
) {
    if let Some(capacity) = capacity {
        let capacity = capacity.unwrap();
        assert!(capacity > 0 && (capacity as usize) < BODY_SIZE);
    }
    assert_eq!(exited, Ok(true), "post={post}: curl survived cancellation");
}

#[cfg(target_os = "linux")]
async fn read_pid(pid_file: &std::path::Path) -> libc::pid_t {
    loop {
        if let Ok(value) = std::fs::read_to_string(pid_file)
            && let Some(value) = value.strip_suffix('\n')
            && let Ok(pid) = value.parse()
        {
            break pid;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[cfg(target_os = "linux")]
async fn await_pid(
    pid_file: &std::path::Path,
    request: &mut (impl Future<Output = std::io::Result<Output>> + Unpin),
) -> libc::pid_t {
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::select! {
            _result = request => panic!("curl exited before cancellation: {_result:?}"),
            _pid = read_pid(pid_file) => _pid,
        }
    })
    .await
    .unwrap()
}

#[cfg(target_os = "linux")]
async fn await_exit(pid: libc::pid_t) -> bool {
    loop {
        let mut information = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
        let result = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                information.as_mut_ptr(),
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if result != 0 {
            break std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD);
        }
        if unsafe { information.assume_init().si_pid() } == pid {
            break true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
