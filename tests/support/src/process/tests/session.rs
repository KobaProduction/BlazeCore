use super::*;
pub(super) struct Startup {
    pub(super) directory: tempfile::TempDir,
    pub(super) group: PathBuf,
    pub(super) ack: PathBuf,
    pub(super) ready: PathBuf,
}
impl Startup {
    pub(super) fn new() -> io::Result<Self> {
        let directory = tempfile::tempdir()?;
        let group = directory.path().join("process-group");
        let ack = directory.path().join("continue");
        let ready = directory.path().join("ready");
        fs::write(&group, [])?;
        Ok(Self {
            directory,
            group,
            ack,
            ready,
        })
    }
    pub(super) fn command(&self, mut cmd: Command, script: &str, session: &str) -> Command {
        cmd.arg("sh")
            .arg("-c")
            .arg(script)
            .arg(session)
            .arg(&self.group)
            .arg(&self.ack)
            .arg(&self.ready)
            .arg(self.directory.path());
        cmd
    }
    pub(super) fn acquire(&self, supervisor: Child, name: &str) -> io::Result<(ProcessGuard, i32)> {
        acquire_test_process_group(
            supervisor,
            &self.group,
            &self.ack,
            name,
            Duration::from_secs(2),
        )
    }
    pub(super) fn continue_service(&self, guard: &mut ProcessGuard) -> io::Result<()> {
        publish_startup_acknowledgement(&self.ack, "continue")?;
        wait_for_startup_marker(guard.child_mut(), &self.ready, Duration::from_secs(2))
    }
}
pub(super) fn setsid() -> Command {
    let mut cmd = Command::new("setsid");
    cmd.arg("--wait");
    cmd
}
pub(super) fn supervised() -> Command {
    let mut cmd = Command::new("sh");
    cmd.arg("-c")
        .arg(r#"setsid --wait "$@" & wait"#)
        .arg("process-supervisor");
    cmd
}
