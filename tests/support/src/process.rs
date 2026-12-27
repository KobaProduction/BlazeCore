#[path = "process/peers.rs"]
mod peers;
pub use peers::*;

use std::ffi::{OsStr, OsString};
#[cfg(target_os = "linux")]
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
#[cfg(target_os = "linux")]
use std::thread;
use std::time::Duration;
#[cfg(target_os = "linux")]
use std::time::Instant;

#[cfg(target_os = "linux")]
const PROCESS_GROUP_TERM_TIMEOUT: Duration = Duration::from_secs(1);
#[cfg(target_os = "linux")]
const PROCESS_GROUP_KILL_TIMEOUT: Duration = Duration::from_secs(1);
#[cfg(target_os = "linux")]
const PROCESS_GROUP_POLL_INTERVAL: Duration = Duration::from_millis(50);
#[cfg(target_os = "linux")]
const PRIVILEGED_START_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(target_os = "linux")]
const GRACEFUL_STOP_TIMEOUT: Duration = Duration::from_secs(5);

/// When set, guards stop children with SIGTERM before SIGKILL on Linux, so instrumented
/// binaries can write coverage profiles on exit.
const GRACEFUL_STOP_ENV: &str = "BLAZECORE_TEST_GRACEFUL_STOP";

#[cfg(target_os = "linux")]
const PRIVILEGED_SESSION_SCRIPT: &str = r#"
set -eu
pid_file=$1
ack_file=$2
ready_file=$3
handoff_dir=$4
shift 4
trap ':' TERM
printf '%s\n' "$$" > "$pid_file"
while :; do
    [ -d "$handoff_dir" ] || exit 125
    if [ -f "$ack_file" ]; then
        acknowledgement=$(cat "$ack_file") || continue
        [ "$acknowledgement" = continue ] || exit 125
        break
    fi
    sleep 0.05 || true
done
"$@" &
service=$!
printf 'ready\n' > "$ready_file" || true
wait "$service" || true
while :; do
    sleep 3600 &
    wait "$!" || true
done
"#;

#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
enum CleanupTarget {
    Child,
    ProcessGroup { id: i32, use_sudo: bool },
}

/// Kills and reaps an owned child process when dropped.
pub struct ProcessGuard {
    process: Option<Child>,
    name: String,
    #[cfg(target_os = "linux")]
    cleanup_target: CleanupTarget,
}

impl ProcessGuard {
    pub fn id(&self) -> u32 {
        self.process.as_ref().unwrap().id()
    }

    #[cfg(windows)]
    pub fn child(&self) -> &Child {
        self.process.as_ref().expect("process guard has no child")
    }

    pub fn try_wait(&mut self) -> io::Result<Option<std::process::ExitStatus>> {
        self.child_mut().try_wait()
    }

    #[cfg(target_os = "linux")]
    pub fn process_group_id(&self) -> Option<i32> {
        match self.cleanup_target {
            CleanupTarget::ProcessGroup { id, .. } => Some(id),
            CleanupTarget::Child => None,
        }
    }

    pub fn new(process: Child, name: impl Into<String>) -> Self {
        let name = name.into();
        eprintln!("[GUARD] Created guard for {} (PID: {})", name, process.id());
        Self {
            process: Some(process),
            name,
            #[cfg(target_os = "linux")]
            cleanup_target: CleanupTarget::Child,
        }
    }

    #[cfg(target_os = "linux")]
    fn with_process_group(
        process: Child,
        name: impl Into<String>,
        process_group_id: i32,
        use_sudo: bool,
    ) -> Self {
        let name = name.into();
        eprintln!(
            "[GUARD] Created guard for {} (supervisor PID: {}, process group: {})",
            name,
            process.id(),
            process_group_id
        );
        Self {
            process: Some(process),
            name,
            cleanup_target: CleanupTarget::ProcessGroup {
                id: process_group_id,
                use_sudo,
            },
        }
    }

    fn child_mut(&mut self) -> &mut Child {
        self.process.as_mut().expect("process guard has no child")
    }

    #[cfg(all(test, target_os = "linux"))]
    fn disarm_process_group(&mut self) {
        self.cleanup_target = CleanupTarget::Child;
    }
}

impl Drop for ProcessGuard {
    fn drop(&mut self) {
        let Some(mut process) = self.process.take() else {
            return;
        };

        eprintln!(
            "[GUARD] Dropping guard for {} (PID: {}), killing process...",
            self.name,
            process.id()
        );
        #[cfg(target_os = "linux")]
        if let CleanupTarget::ProcessGroup { id, use_sudo } = self.cleanup_target {
            terminate_process_group(id, use_sudo, &self.name);
        }
        stop_and_reap(&mut process, &self.name);
        #[cfg(target_os = "linux")]
        if let CleanupTarget::ProcessGroup { id, use_sudo } = self.cleanup_target {
            report_lingering_process_group(id, use_sudo, &self.name);
        }
    }
}

/// Stops an owned, unreaped child; the caller must check liveness first and reap it.
pub fn stop_child(process: &mut Child, graceful: bool, name: &str) {
    #[cfg(target_os = "linux")]
    if graceful && terminate_child(process, GRACEFUL_STOP_TIMEOUT) {
        return;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = graceful;
    if let Err(error) = process.kill()
        && error.kind() != io::ErrorKind::InvalidInput
    {
        eprintln!("[GUARD] Could not kill {name}: {error}");
    }
}

#[cfg(target_os = "linux")]
fn terminate_child(process: &mut Child, timeout: Duration) -> bool {
    let Ok(process_id) = libc::pid_t::try_from(process.id()) else {
        return false;
    };
    if unsafe { libc::kill(process_id, libc::SIGTERM) } != 0 {
        return false;
    }
    let deadline = Instant::now() + timeout;
    loop {
        match process.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) if Instant::now() < deadline => thread::sleep(PROCESS_GROUP_POLL_INTERVAL),
            _ => return false,
        }
    }
}

#[cfg(target_os = "linux")]
pub fn spawn_privileged_process(
    program: &Path,
    name: impl Into<String>,
    configure: impl FnOnce(&mut Command),
) -> io::Result<ProcessGuard> {
    let startup_directory = tempfile::tempdir()?;
    let (process_group_file, acknowledgement_file, ready_file) =
        create_marker_files(startup_directory.path())?;
    let mut command = session_command(
        program,
        &process_group_file,
        &acknowledgement_file,
        &ready_file,
        startup_directory.path(),
    );
    configure(&mut command);

    let process = command.spawn()?;
    activate_session(
        process,
        name,
        &process_group_file,
        &acknowledgement_file,
        &ready_file,
    )
}

#[cfg(target_os = "linux")]
fn create_marker_files(startup_directory: &Path) -> io::Result<(PathBuf, PathBuf, PathBuf)> {
    let process_group_file = startup_directory.join("process-group");
    let acknowledgement_file = startup_directory.join("continue");
    let ready_file = startup_directory.join("ready");
    fs::write(&process_group_file, [])?;
    fs::write(&ready_file, [])?;
    Ok((process_group_file, acknowledgement_file, ready_file))
}

#[cfg(target_os = "linux")]
fn activate_session(
    mut process: Child,
    name: impl Into<String>,
    process_group_file: &std::path::Path,
    acknowledgement_file: &std::path::Path,
    ready_file: &std::path::Path,
) -> io::Result<ProcessGuard> {
    let process_group_id = await_group(&mut process, process_group_file, acknowledgement_file)?;
    let mut guard = ProcessGuard::with_process_group(process, name, process_group_id, true);
    publish_startup_acknowledgement(acknowledgement_file, "continue")?;
    wait_for_startup_marker(guard.child_mut(), ready_file, PRIVILEGED_START_TIMEOUT)?;

    Ok(guard)
}

#[cfg(target_os = "linux")]
fn session_command(
    program: &std::path::Path,
    process_group_file: &std::path::Path,
    acknowledgement_file: &std::path::Path,
    ready_file: &std::path::Path,
    startup_directory: &std::path::Path,
) -> Command {
    let mut command = Command::new("sudo");
    command
        .args(["-n", "-E", "--", "setsid", "--wait", "sh", "-c"])
        .arg(PRIVILEGED_SESSION_SCRIPT)
        .arg("blazecore-test-session")
        .arg(process_group_file)
        .arg(acknowledgement_file)
        .arg(ready_file)
        .arg(startup_directory)
        .arg(program);
    command
}

#[cfg(target_os = "linux")]
fn await_group(
    process: &mut Child,
    process_group_file: &std::path::Path,
    acknowledgement_file: &std::path::Path,
) -> io::Result<i32> {
    let process_group_id =
        match wait_for_session_process_group(process, process_group_file, PRIVILEGED_START_TIMEOUT)
        {
            Ok(process_group_id) => process_group_id,
            Err(error) => {
                cancel_privileged_start(process, acknowledgement_file);
                return Err(error);
            }
        };
    Ok(process_group_id)
}

#[cfg(not(target_os = "linux"))]
pub fn spawn_privileged_process(
    _program: &Path,
    _name: impl Into<String>,
    _configure: impl FnOnce(&mut Command),
) -> io::Result<ProcessGuard> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "privileged test processes are supported only on Linux",
    ))
}

#[cfg(target_os = "linux")]
fn wait_for_startup_marker(
    supervisor: &mut Child,
    path: &Path,
    timeout: Duration,
) -> io::Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        if marker_ready(path)? {
            return Ok(());
        }

        if child_exited_without_reaping(supervisor.id() as i32)? {
            return Err(io::Error::other(
                "privileged process supervisor exited before acknowledgement",
            ));
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out acknowledging privileged process startup",
            ));
        }
        thread::sleep(PROCESS_GROUP_POLL_INTERVAL);
    }
}

#[cfg(target_os = "linux")]
fn terminate_and_reap_child(process: &mut Child) {
    if process.try_wait().ok().flatten().is_none() {
        let _ = process.kill();
    }
    let _ = process.wait();
}

#[cfg(target_os = "linux")]
fn cancel_privileged_start(process: &mut Child, acknowledgement_file: &Path) {
    cancel_privileged_start_with_timeout(process, acknowledgement_file, PRIVILEGED_START_TIMEOUT);
}

#[cfg(target_os = "linux")]
fn cancel_privileged_start_with_timeout(
    process: &mut Child,
    acknowledgement_file: &Path,
    timeout: Duration,
) {
    let _ = publish_startup_acknowledgement(acknowledgement_file, "cancel");
    let deadline = Instant::now() + timeout;
    loop {
        match process.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) => {}
            Err(_) => break,
        }
        if Instant::now() >= deadline {
            break;
        }
        thread::sleep(PROCESS_GROUP_POLL_INTERVAL);
    }
    terminate_and_reap_child(process);
}

#[cfg(target_os = "linux")]
fn publish_startup_acknowledgement(path: &Path, value: &str) -> io::Result<()> {
    let pending_path = path.with_extension("pending");
    fs::write(&pending_path, format!("{value}\n"))?;
    fs::rename(pending_path, path)
}

#[cfg(target_os = "linux")]
fn child_exited_without_reaping(process_id: i32) -> io::Result<bool> {
    let mut information = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
    let result = unsafe {
        libc::waitid(
            libc::P_PID,
            process_id as libc::id_t,
            information.as_mut_ptr(),
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    let information = unsafe { information.assume_init() };
    Ok(unsafe { information.si_pid() } != 0)
}

#[cfg(target_os = "linux")]
fn wait_for_session_process_group(
    supervisor: &mut Child,
    process_group_file: &Path,
    timeout: Duration,
) -> io::Result<i32> {
    let deadline = Instant::now() + timeout;
    loop {
        let contents = fs::read_to_string(process_group_file)?;
        if !contents.trim().is_empty() {
            return validate_group(&contents);
        }

        if child_exited_without_reaping(supervisor.id() as i32)? {
            return Err(io::Error::other(
                "privileged process supervisor exited before startup",
            ));
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out waiting for privileged process startup",
            ));
        }
        thread::sleep(PROCESS_GROUP_POLL_INTERVAL);
    }
}

fn stop_and_reap(process: &mut Child, name: &str) {
    match process.try_wait() {
        Ok(Some(_)) => {}
        Ok(None) => stop_child(process, std::env::var_os(GRACEFUL_STOP_ENV).is_some(), name),
        Err(error) => eprintln!("[GUARD] Could not inspect {}: {}", name, error),
    }
    if let Err(error) = process.wait() {
        eprintln!("[GUARD] Could not reap {}: {}", name, error);
    }
}

#[cfg(target_os = "linux")]
fn marker_ready(path: &Path) -> io::Result<bool> {
    match fs::read_to_string(path) {
        Ok(contents) if contents == "ready\n" => return Ok(true),
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    Ok(false)
}

#[cfg(target_os = "linux")]
fn validate_group(contents: &str) -> io::Result<i32> {
    let process_group_id = contents.trim().parse::<i32>().map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid privileged process group ID: {error}"),
        )
    })?;
    if process_group_id <= 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "privileged process group ID must be positive",
        ));
    }
    check_group_leader(process_group_id)?;
    Ok(process_group_id)
}

#[cfg(target_os = "linux")]
fn check_group_leader(process_group_id: i32) -> io::Result<()> {
    let actual_process_group = unsafe { libc::getpgid(process_group_id) };
    let actual_session = unsafe { libc::getsid(process_group_id) };
    if actual_process_group != process_group_id || actual_session != process_group_id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "privileged process {process_group_id} did not become its own session and process-group leader"
            ),
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[path = "process/groups.rs"]
mod groups;
#[cfg(target_os = "linux")]
use groups::*;

#[cfg(all(test, target_os = "linux"))]
#[path = "process/tests.rs"]
mod tests;
