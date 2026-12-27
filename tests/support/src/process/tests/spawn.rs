use super::*;

pub(super) fn spawn_nested(
    startup: &Startup,
    descendant_file: &tempfile::NamedTempFile,
) -> io::Result<Child> {
    startup
        .command(supervised(), PRIVILEGED_SESSION_SCRIPT, "nested-session")
        .arg("sh")
        .arg("-c")
        .arg(NESTED_SERVICE_SCRIPT)
        .arg("nested-service")
        .arg(descendant_file.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
}

pub(super) fn spawn_delayed(
    startup: &Startup,
    service_marker: &std::path::Path,
    delayed_script: &str,
) -> io::Result<Child> {
    startup
        .command(setsid(), delayed_script, "delayed-session")
        .arg("sh")
        .arg("-c")
        .arg("printf 'executed\\n' > \"$1\"")
        .arg("service")
        .arg(service_marker)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
}

pub(super) fn spawn_persistent(startup: &Startup) -> io::Result<Child> {
    startup
        .command(setsid(), PRIVILEGED_SESSION_SCRIPT, "persistent-session")
        .arg("true")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
}

pub(super) fn spawn_unready(startup: &Startup) -> io::Result<Child> {
    startup
        .command(
            setsid(),
            PRIVILEGED_SESSION_SCRIPT,
            "readiness-failure-session",
        )
        .arg("true")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
}

pub(super) fn spawn_before_ack(
    startup: &Startup,
    service_marker: &std::path::Path,
) -> io::Result<Child> {
    startup
        .command(
            setsid(),
            PRIVILEGED_SESSION_SCRIPT,
            "term-before-ack-session",
        )
        .arg("sh")
        .arg("-c")
        .arg("printf 'executed\\n' > \"$1\"")
        .arg("service")
        .arg(service_marker)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
}

pub(super) fn spawn_stalled(startup: &Startup) -> io::Result<Child> {
    startup
        .command(supervised(), PRIVILEGED_SESSION_SCRIPT, "stalled-session")
        .arg("true")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
}

pub(super) fn spawn_term(
    startup: &Startup,
    service_pid_file: &std::path::Path,
) -> io::Result<Child> {
    startup
        .command(setsid(), PRIVILEGED_SESSION_SCRIPT, "term-session")
        .arg("sh")
        .arg("-c")
        .arg("printf '%s\\n' \"$$\" > \"$1\"; exec sleep 30")
        .arg("service")
        .arg(service_pid_file)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
}
