use super::*;

pub(super) async fn interrupt_debounce() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let config = http_config();
    std::fs::write(&path, &config).unwrap();
    let mut child = Process::start(&path, &[]);
    child.wait_for("Servers ready").await;
    std::fs::write(&path, config).unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    child.signal(libc::SIGTERM);
    assert_eq!(
        timeout(Duration::from_secs(2), child.exit())
            .await
            .unwrap()
            .code(),
        Some(0)
    );
}

pub(super) async fn sighup() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let config = http_config();
    std::fs::write(&path, &config).unwrap();
    let mut child = Process::start(&path, &[]);
    child.wait_for("Servers ready").await;
    std::fs::write(&path, config).unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    child.signal(libc::SIGHUP);
    timeout(Duration::from_secs(2), child.wait_for("Servers ready"))
        .await
        .unwrap();
    assert_no_duplicate(&mut child).await;
    child.signal(libc::SIGTERM);
    assert_eq!(child.exit().await.code(), Some(0));
}

async fn assert_no_duplicate(child: &mut Process) {
    assert!(
        timeout(Duration::from_millis(5500), async {
            while let Some(line) = child.lines.recv().await {
                assert!(!line.contains("Servers ready"), "duplicate reload");
            }
        })
        .await
        .is_err()
    );
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) async fn hard_links() {
    let directory = tempfile::tempdir().unwrap();
    let aliases = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let config = http_config();
    std::fs::write(&path, &config).unwrap();
    let mut child = Process::start(&path, &[]);
    child.wait_for("Servers ready").await;
    for alias in [
        directory.path().join("alias.json"),
        aliases.path().join("alias.json"),
    ] {
        std::fs::hard_link(&path, &alias).unwrap();
        std::fs::write(&alias, &config).unwrap();
        child.wait_for("Servers ready").await;
    }
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
}

pub(super) async fn symlinks() {
    let directory = tempfile::tempdir().unwrap();
    let targets = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let first = targets.path().join("first.json");
    let second = targets.path().join("second.json");
    let config = http_config();
    std::fs::write(&first, &config).unwrap();
    std::fs::write(&second, &config).unwrap();
    std::os::unix::fs::symlink(&first, &path).unwrap();
    let mut child = Process::start(&path, &[]);
    child.wait_for("Servers ready").await;
    std::fs::write(&first, &config).unwrap();
    child.wait_for("Servers ready").await;
    switch_target(&path, &directory, &second, &config, &mut child).await;
    recover_missing_file(&path, &directory, &targets, &config, &mut child).await;
    recover_missing_directory(&path, &directory, &targets, &config, &mut child).await;
    child.signal(libc::SIGTERM);
    assert_eq!(child.exit().await.code(), Some(0));
}

async fn switch_target(
    path: &std::path::Path,
    directory: &tempfile::TempDir,
    second: &std::path::Path,
    config: &str,
    child: &mut Process,
) {
    let link = directory.path().join("replacement.json");
    std::os::unix::fs::symlink(second, &link).unwrap();
    std::fs::rename(link, path).unwrap();
    child.wait_for("Servers ready").await;
    std::fs::write(second, config).unwrap();
    child.wait_for("Servers ready").await;
    std::fs::remove_file(second).unwrap();
    child.wait_for("Reload rejected").await;
    std::fs::write(second, config).unwrap();
    child.wait_for("Servers ready").await;
}

async fn recover_missing_file(
    path: &std::path::Path,
    directory: &tempfile::TempDir,
    targets: &tempfile::TempDir,
    config: &str,
    child: &mut Process,
) {
    let missing = targets.path().join("missing.json");
    let link = directory.path().join("replacement.json");
    std::os::unix::fs::symlink(&missing, &link).unwrap();
    std::fs::rename(link, path).unwrap();
    child.wait_for("Reload rejected").await;
    std::fs::write(&missing, config).unwrap();
    child.wait_for("Servers ready").await;
}

async fn recover_missing_directory(
    path: &std::path::Path,
    directory: &tempfile::TempDir,
    targets: &tempfile::TempDir,
    config: &str,
    child: &mut Process,
) {
    let missing_directory = targets.path().join("missing-directory");
    let nested = missing_directory.join("config.json");
    let link = directory.path().join("replacement.json");
    std::os::unix::fs::symlink(&nested, &link).unwrap();
    std::fs::rename(link, path).unwrap();
    child.wait_for("Reload rejected").await;
    std::fs::create_dir(&missing_directory).unwrap();
    child.wait_for("Reload rejected").await;
    std::fs::write(&nested, config).unwrap();
    child.wait_for("Servers ready").await;
}

pub(super) async fn traverse_only() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let private = directory.path().join("private");
    let config_dir = private.join("config");
    std::fs::create_dir_all(&config_dir).unwrap();
    let alias = directory.path().join("alias");
    std::os::unix::fs::symlink(&config_dir, &alias).unwrap();
    let path = alias.join("config.json");
    let config = http_config();
    std::fs::write(&path, &config).unwrap();
    for restricted in [&private, &config_dir] {
        restrict_directory(restricted, &path, &config).await;
    }
}

use std::os::unix::fs::PermissionsExt;
struct RestorePermissions(std::path::PathBuf);
impl Drop for RestorePermissions {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
    }
}

async fn restrict_directory(restricted: &Path, path: &Path, config: &str) {
    std::fs::set_permissions(restricted, std::fs::Permissions::from_mode(0o111)).unwrap();
    let _restore = RestorePermissions(restricted.to_owned());
    assert!(std::fs::read_dir(restricted).is_err());
    let mut child = Process::start(path, &[]);
    child.wait_for("Servers ready").await;
    std::fs::write(path, config).unwrap();
    child.wait_for("Servers ready").await;
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
}

fn http_config() -> String {
    format!(
        include_str!("templates/process/http.json.in"),
        available_address()
    )
}
