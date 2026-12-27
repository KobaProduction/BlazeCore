use super::*;
impl Process {
    pub(super) fn start(path: &Path, arguments: &[&str]) -> Self {
        Self::start_binary(Path::new(env!("CARGO_BIN_EXE_blazecore")), path, arguments)
    }

    pub(super) fn start_binary(executable: &Path, path: &Path, arguments: &[&str]) -> Self {
        let child = Command::new(executable)
            .args(["-t", "1"])
            .args(arguments)
            .arg(path)
            .env("RUST_LOG", "error")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        Self::from_child(child)
    }

    pub(super) fn from_child(mut child: Child) -> Self {
        let (tx, lines) = tokio::sync::mpsc::unbounded_channel();
        let readers: Vec<Box<dyn io::Read + Send>> = vec![
            Box::new(child.stdout.take().unwrap()),
            Box::new(child.stderr.take().unwrap()),
        ];
        for reader in readers {
            let tx = tx.clone();
            std::thread::spawn(move || {
                for line in io::BufReader::new(reader).lines().map_while(Result::ok) {
                    if tx.send(line).is_err() {
                        break;
                    }
                }
            });
        }
        Self { child, lines }
    }

    pub(super) async fn wait_for(&mut self, marker: &str) {
        self.wait_for_timeout(marker, Duration::from_secs(8)).await;
    }

    pub(super) async fn wait_for_timeout(&mut self, marker: &str, duration: Duration) {
        let mut seen = String::new();
        let result = timeout(duration, async {
            while let Some(line) = self.lines.recv().await {
                seen.push_str(&line);
                seen.push('\n');
                if line.contains(marker) {
                    return;
                }
            }
            panic!("process exited waiting for {marker}: {seen}");
        })
        .await;
        assert!(result.is_ok(), "timed out waiting for {marker}: {seen}");
    }

    pub(super) async fn exit(&mut self) -> ExitStatus {
        timeout(Duration::from_secs(8), async {
            loop {
                if let Some(status) = self.child.try_wait().unwrap() {
                    return status;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("process did not exit")
    }

    #[cfg(unix)]
    pub(super) fn signal(&self, signal: i32) {
        assert_eq!(unsafe { libc::kill(self.child.id() as i32, signal) }, 0);
    }

    pub(super) fn stop(&mut self, graceful: bool) {
        if matches!(self.child.try_wait(), Ok(None)) {
            blazecore_test_support::process::stop_child(
                &mut self.child,
                graceful,
                "process-contract",
            );
        }
        let _ = self.child.wait();
    }
}
