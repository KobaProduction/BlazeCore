use super::*;

pub(super) fn terminate_process_group(process_group_id: i32, use_sudo: bool, name: &str) {
    if let Err(error) = signal_process_group(process_group_id, libc::SIGTERM, use_sudo)
        && process_group_exists(process_group_id, use_sudo).unwrap_or(true)
    {
        eprintln!("[GUARD] Could not terminate process group for {name}: {error}");
    }

    if wait_for_process_group_exit(process_group_id, use_sudo, PROCESS_GROUP_TERM_TIMEOUT) {
        return;
    }

    if let Err(error) = signal_process_group(process_group_id, libc::SIGKILL, use_sudo)
        && process_group_exists(process_group_id, use_sudo).unwrap_or(true)
    {
        eprintln!("[GUARD] Could not kill process group for {name}: {error}");
    }
}

pub(super) fn report_lingering_process_group(process_group_id: i32, use_sudo: bool, name: &str) {
    if !wait_for_process_group_exit(process_group_id, use_sudo, PROCESS_GROUP_KILL_TIMEOUT) {
        eprintln!("[GUARD] Process group {process_group_id} for {name} still exists after cleanup");
    }
}

pub(super) fn signal_process_group(
    process_group_id: i32,
    signal: i32,
    use_sudo: bool,
) -> io::Result<()> {
    if use_sudo {
        sudo_signal(process_group_id, signal)
    } else {
        let result = unsafe { libc::kill(-process_group_id, signal) };
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

pub(super) fn process_group_exists(process_group_id: i32, use_sudo: bool) -> io::Result<bool> {
    if use_sudo {
        sudo_exists(process_group_id)
    } else {
        let result = unsafe { libc::kill(-process_group_id, 0) };
        if result == 0 {
            Ok(true)
        } else {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ESRCH) {
                Ok(false)
            } else if error.raw_os_error() == Some(libc::EPERM) {
                Ok(true)
            } else {
                Err(error)
            }
        }
    }
}

pub(super) fn sudo_kill(arguments: &[&str]) -> io::Result<std::process::Output> {
    Command::new("sudo")
        .args(["-n", "kill"])
        .args(arguments)
        .env("LC_ALL", "C")
        .output()
}

pub(super) fn wait_for_process_group_exit(
    process_group_id: i32,
    use_sudo: bool,
    timeout: Duration,
) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        match process_group_exists(process_group_id, use_sudo) {
            Ok(false) => return true,
            Ok(true) => {}
            Err(error) => {
                eprintln!("[GUARD] Could not inspect process group {process_group_id}: {error}");
                return false;
            }
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(PROCESS_GROUP_POLL_INTERVAL);
    }
}

pub(super) fn sudo_exists(process_group_id: i32) -> io::Result<bool> {
    let output = sudo_kill(&["-0", "--", &format!("-{process_group_id}")])?;
    if output.status.success() {
        Ok(true)
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("No such process") {
            Ok(false)
        } else {
            Err(io::Error::other(stderr.trim().to_string()))
        }
    }
}

pub(super) fn sudo_signal(process_group_id: i32, signal: i32) -> io::Result<()> {
    let signal = match signal {
        libc::SIGTERM => "-TERM",
        libc::SIGKILL => "-KILL",
        _ => return Err(io::Error::other("unsupported process-group signal")),
    };
    let output = sudo_kill(&[signal, "--", &format!("-{process_group_id}")])?;
    if output.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(
            String::from_utf8_lossy(&output.stderr).trim().to_string(),
        ))
    }
}
