use super::*;
#[path = "tests/session.rs"]
mod session;
use session::*;
use std::io::BufRead;
use std::os::unix::process::ExitStatusExt;
use std::sync::mpsc;

/// Runs a shell in `directory` that installs `trap` and then idles for about 20 seconds,
/// so a failed stop cannot leak it.
fn spawn_shell_with_trap(directory: &Path, trap: &str) -> io::Result<Child> {
    let child = Command::new("sh")
        .arg("-c")
        .arg(format!(
            "{trap}; : > ready; i=0; while [ $i -lt 400 ]; do sleep 0.05; i=$((i + 1)); done"
        ))
        .current_dir(directory)
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while !directory.join("ready").exists() {
        assert!(
            Instant::now() < deadline,
            "the child never installed its trap"
        );
        thread::sleep(Duration::from_millis(10));
    }
    Ok(child)
}

#[test]
fn graceful_stop_lets_the_child_handle_sigterm() -> io::Result<()> {
    for graceful in [true, false] {
        let directory = tempfile::tempdir()?;
        let mut child = spawn_shell_with_trap(directory.path(), "trap ': > stopped; exit 0' TERM")?;
        stop_child(&mut child, graceful, "graceful-stop-test");
        child.wait()?;
        assert_eq!(
            directory.path().join("stopped").exists(),
            graceful,
            "graceful={graceful}"
        );
    }
    Ok(())
}

#[test]
fn graceful_stop_falls_back_when_sigterm_is_ignored() -> io::Result<()> {
    let directory = tempfile::tempdir()?;
    let mut child = spawn_shell_with_trap(directory.path(), "trap '' TERM")?;
    stop_child(&mut child, true, "ignored-sigterm-test");
    assert_eq!(child.wait()?.signal(), Some(libc::SIGKILL));
    Ok(())
}

fn blocked_startup_process() -> io::Result<ProcessGuard> {
    let child = Command::new("sh")
        .args(["-c", "read -r ignored"])
        .stdin(Stdio::piped())
        .spawn()?;
    Ok(ProcessGuard::new(child, "startup-test"))
}

#[tokio::test]
async fn mihomo_startup_waits_for_post_up_marker() -> io::Result<()> {
    let directory = tempfile::tempdir()?;
    let ready_file = directory.path().join("ready");
    let mut guard = blocked_startup_process()?;
    let startup = wait_for_mihomo_startup(guard.child_mut(), &ready_file, Duration::from_secs(2));
    tokio::pin!(startup);

    assert!(futures::poll!(startup.as_mut()).is_pending());
    fs::write(&ready_file, "ready\n")?;
    startup.await
}

#[tokio::test]
async fn mihomo_startup_reports_early_exit() -> io::Result<()> {
    let directory = tempfile::tempdir()?;
    let ready_file = directory.path().join("ready");
    let child = Command::new("sh").args(["-c", "exit 7"]).spawn()?;
    let mut guard = ProcessGuard::new(child, "startup-exit-test");
    let error = wait_for_mihomo_startup(guard.child_mut(), &ready_file, Duration::from_secs(2))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Other);
    assert!(
        error
            .to_string()
            .contains("exited before routing became ready")
    );
    Ok(())
}

#[tokio::test]
async fn mihomo_startup_has_bounded_deadline() -> io::Result<()> {
    let directory = tempfile::tempdir()?;
    let ready_file = directory.path().join("ready");
    let mut guard = blocked_startup_process()?;
    let error = wait_for_mihomo_startup(guard.child_mut(), &ready_file, Duration::from_millis(25))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    Ok(())
}

const NESTED_SERVICE_SCRIPT: &str = r#"
set -eu
descendant_file=$1
trap '' TERM
sh -c '
set -eu
descendant_file=$1
trap "" TERM
sleep 30 &
leaf=$!
printf "%s\n" "$leaf" > "$descendant_file"
wait "$leaf"
' nested-child "$descendant_file" &
middle=$!
wait "$middle"
"#;

#[test]
fn process_group_guard_kills_term_resistant_nested_descendants() -> io::Result<()> {
    let startup = Startup::new()?;
    let descendant_file = tempfile::NamedTempFile::new()?;
    fs::write(&startup.ready, [])?;
    let supervisor = spawn_nested(&startup, &descendant_file)?;

    let (mut guard, process_group_id) = startup.acquire(supervisor, "nested-process-test")?;
    startup.continue_service(&mut guard)?;
    let descendant_id = wait_for_pid_file(descendant_file.path(), Duration::from_secs(2))?;
    assert_eq!(unsafe { libc::getpgid(descendant_id) }, process_group_id);

    drop(guard);

    assert!(!process_exists(descendant_id));
    assert!(!process_group_exists(process_group_id, false)?);
    Ok(())
}

#[test]
fn cancelled_startup_never_executes_service() -> io::Result<()> {
    let startup = Startup::new()?;
    let service_marker = startup.directory.path().join("service-executed");

    let delayed_script = format!("sleep 0.2\n{PRIVILEGED_SESSION_SCRIPT}");
    let mut supervisor = spawn_delayed(&startup, &service_marker, &delayed_script)?;

    let result =
        wait_for_session_process_group(&mut supervisor, &startup.group, Duration::from_millis(50));
    cancel_privileged_start(&mut supervisor, &startup.ack);
    let error = result.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);

    assert!(!startup.ready.exists());
    assert!(!service_marker.exists());
    Ok(())
}

#[test]
fn session_leader_reserves_process_group_after_service_exit() -> io::Result<()> {
    let startup = Startup::new()?;
    fs::write(&startup.ready, [])?;
    let supervisor = spawn_persistent(&startup)?;

    let (mut guard, process_group_id) = startup.acquire(supervisor, "persistent-session-test")?;
    startup.continue_service(&mut guard)?;
    thread::sleep(Duration::from_millis(100));

    assert!(!child_exited_without_reaping(guard.child_mut().id() as i32)?);
    assert!(process_group_exists(process_group_id, false)?);
    assert_eq!(unsafe { libc::getsid(process_group_id) }, process_group_id);

    drop(guard);
    assert!(!process_group_exists(process_group_id, false)?);
    Ok(())
}

#[test]
fn readiness_failure_keeps_process_group_reserved() -> io::Result<()> {
    let mut startup = Startup::new()?;
    startup.ready = "/dev/full".into();
    let supervisor = spawn_unready(&startup)?;

    let supervisor_pid = supervisor.id() as i32;
    let (mut guard, process_group_id) = startup.acquire(supervisor, "readiness-failure-test")?;
    assert_eq!(supervisor_pid, process_group_id);
    check_readiness_failure(&mut guard, &startup.ack)?;
    observe_child_running_without_reaping(process_group_id, Duration::from_millis(500))?;
    assert!(process_group_exists(process_group_id, false)?);
    assert_eq!(unsafe { libc::getsid(process_group_id) }, process_group_id);

    drop(guard);
    assert!(!process_group_exists(process_group_id, false)?);
    Ok(())
}

fn check_readiness_failure(
    guard: &mut ProcessGuard,
    acknowledgement_file: &std::path::Path,
) -> io::Result<()> {
    let (stderr_reader, stderr_rx) = read_stderr(guard);
    publish_startup_acknowledgement(acknowledgement_file, "continue")?;
    let readiness_error = stderr_rx
        .recv_timeout(Duration::from_secs(2))
        .map_err(|error| io::Error::new(io::ErrorKind::TimedOut, error))??;
    stderr_reader
        .join()
        .map_err(|_| io::Error::other("stderr reader panicked"))?;

    assert!(readiness_error.contains("printf"), "{readiness_error:?}");
    Ok(())
}

fn read_stderr(
    guard: &mut ProcessGuard,
) -> (thread::JoinHandle<()>, mpsc::Receiver<io::Result<String>>) {
    let stderr = guard
        .child_mut()
        .stderr
        .take()
        .expect("missing supervisor stderr");
    let (stderr_tx, stderr_rx) = mpsc::channel();
    let stderr_reader = thread::spawn(move || {
        let mut line = String::new();
        let result = std::io::BufReader::new(stderr)
            .read_line(&mut line)
            .map(|_| line);
        let _ = stderr_tx.send(result);
    });
    (stderr_reader, stderr_rx)
}

#[test]
fn session_leader_survives_term_before_acknowledgement() -> io::Result<()> {
    let startup = Startup::new()?;
    let service_marker = startup.directory.path().join("service-executed");
    fs::write(&startup.ready, [])?;
    let supervisor = spawn_before_ack(&startup, &service_marker)?;

    let (mut guard, process_group_id) = startup.acquire(supervisor, "term-before-ack-test")?;

    signal_process_group(process_group_id, libc::SIGTERM, false)?;
    thread::sleep(Duration::from_millis(100));
    assert!(process_group_exists(process_group_id, false)?);
    startup.continue_service(&mut guard)?;
    wait_for_nonempty_file(&service_marker, Duration::from_secs(2))?;

    drop(guard);
    assert!(!process_group_exists(process_group_id, false)?);
    Ok(())
}

#[test]
fn cancelled_stalled_leader_exits_after_handoff_removal() -> io::Result<()> {
    let startup = Startup::new()?;
    fs::write(&startup.ready, [])?;
    let supervisor = spawn_stalled(&startup)?;

    let (mut guard, process_group_id) = startup.acquire(supervisor, "stalled-session-test")?;
    resume_cancelled_session(startup, &mut guard, process_group_id)?;

    guard.disarm_process_group();
    drop(guard);
    assert!(!process_group_exists(process_group_id, false)?);
    Ok(())
}

fn resume_cancelled_session(
    startup: Startup,
    guard: &mut ProcessGuard,
    process_group_id: i32,
) -> io::Result<()> {
    let stop_result = unsafe { libc::kill(process_group_id, libc::SIGSTOP) };
    if stop_result != 0 {
        return Err(io::Error::last_os_error());
    }

    cancel_privileged_start_with_timeout(
        guard.child_mut(),
        &startup.ack,
        Duration::from_millis(50),
    );
    drop(startup);
    let continue_result = unsafe { libc::kill(process_group_id, libc::SIGCONT) };
    if continue_result != 0 {
        return Err(io::Error::last_os_error());
    }
    wait_for_process_exit(process_group_id, Duration::from_secs(2))?;
    Ok(())
}

#[test]
fn session_leader_survives_term_without_changing_service_handling() -> io::Result<()> {
    let startup = Startup::new()?;
    let service_pid_file = startup.directory.path().join("service-pid");
    fs::write(&startup.ready, [])?;
    fs::write(&service_pid_file, [])?;
    let supervisor = spawn_term(&startup, &service_pid_file)?;

    let (mut guard, process_group_id) = startup.acquire(supervisor, "term-session-test")?;
    startup.continue_service(&mut guard)?;
    let service_pid = wait_for_pid_file(&service_pid_file, Duration::from_secs(2))?;

    signal_process_group(process_group_id, libc::SIGTERM, false)?;
    wait_for_process_exit(service_pid, Duration::from_secs(2))?;
    assert!(!child_exited_without_reaping(guard.child_mut().id() as i32)?);
    assert!(process_group_exists(process_group_id, false)?);

    drop(guard);
    assert!(!process_group_exists(process_group_id, false)?);
    Ok(())
}

fn acquire_test_process_group(
    mut supervisor: Child,
    process_group_file: &Path,
    acknowledgement_file: &Path,
    name: &str,
    timeout: Duration,
) -> io::Result<(ProcessGuard, i32)> {
    match wait_for_session_process_group(&mut supervisor, process_group_file, timeout) {
        Ok(process_group_id) => Ok((
            ProcessGuard::with_process_group(supervisor, name, process_group_id, false),
            process_group_id,
        )),
        Err(error) => {
            cancel_privileged_start(&mut supervisor, acknowledgement_file);
            Err(error)
        }
    }
}

fn wait_for_pid_file(path: &Path, timeout: Duration) -> io::Result<i32> {
    let deadline = Instant::now() + timeout;
    loop {
        let contents = fs::read_to_string(path)?;
        if !contents.trim().is_empty() {
            return contents.trim().parse::<i32>().map_err(|error| {
                io::Error::new(io::ErrorKind::InvalidData, format!("invalid PID: {error}"))
            });
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out waiting for descendant PID",
            ));
        }
        thread::sleep(PROCESS_GROUP_POLL_INTERVAL);
    }
}

fn wait_for_nonempty_file(path: &Path, timeout: Duration) -> io::Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        match fs::read(path) {
            Ok(contents) if !contents.is_empty() => return Ok(()),
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out waiting for file contents",
            ));
        }
        thread::sleep(PROCESS_GROUP_POLL_INTERVAL);
    }
}

fn process_exists(process_id: i32) -> bool {
    let result = unsafe { libc::kill(process_id, 0) };
    result == 0 || io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

fn wait_for_process_exit(process_id: i32, timeout: Duration) -> io::Result<()> {
    let deadline = Instant::now() + timeout;
    while process_exists(process_id) {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("process {process_id} did not exit"),
            ));
        }
        thread::sleep(PROCESS_GROUP_POLL_INTERVAL);
    }
    Ok(())
}

fn observe_child_running_without_reaping(process_id: i32, duration: Duration) -> io::Result<()> {
    let deadline = Instant::now() + duration;
    loop {
        if child_exited_without_reaping(process_id)? {
            return Err(io::Error::other(format!(
                "process {process_id} exited during the observation window"
            )));
        }
        if Instant::now() >= deadline {
            return Ok(());
        }
        thread::sleep(PROCESS_GROUP_POLL_INTERVAL);
    }
}

#[path = "tests/spawn.rs"]
mod spawn;
use spawn::*;
