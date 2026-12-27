use super::*;

pub(super) async fn monitor() {
    timeout(Duration::from_secs(90), monitor_sources())
        .await
        .unwrap();
}

pub(super) async fn activate() {
    timeout(Duration::from_secs(20), activate_source())
        .await
        .unwrap();
}

async fn monitor_sources() {
    let sources = Sources::new();
    let mut config = sources.prepare();
    write_config(&sources.path, &config);
    let mut child = Process::start(&sources.path, &[]);
    child.wait_for("Servers ready").await;
    sources.debounce(&mut child).await;
    sources.replace_pems(&mut child).await;
    let missing = sources.switch_key(&mut child, &mut config).await;
    sources.detach(&mut child, &mut config, missing).await;
    sources.no_reload().await;
}

async fn activate_source() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let pem = directory.path().join("new/unused.pem");
    let address = available_address();
    let mut child = rejected_source(&path, address, &pem).await;
    std::fs::create_dir(pem.parent().unwrap()).unwrap();
    std::fs::write(&pem, "unused material").unwrap();
    child.wait_for("Servers ready").await;
    std::fs::write(&pem, "still unused").unwrap();
    assert_no_reload(
        &mut child,
        Duration::from_millis(5500),
        "unused declaration after activation",
    )
    .await;
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
}

async fn rejected_source(
    path: &std::path::Path,
    address: std::net::SocketAddr,
    pem: &std::path::Path,
) -> Process {
    let mut config = json!([{"address": address.to_string(), "protocol": {"type": "socks"}}]);
    write_config(path, &config);
    let mut child = Process::start(path, &[]);
    child.wait_for("Servers ready").await;
    config
        .as_array_mut()
        .unwrap()
        .push(json!({"pem": "unused", "path": pem}));
    write_config(path, &config);
    child.signal(libc::SIGHUP);
    child.wait_for("Reload rejected").await;
    child
}

struct Sources {
    directory: tempfile::TempDir,
    path: std::path::PathBuf,
    cert_path: std::path::PathBuf,
    key_path: std::path::PathBuf,
    ca_path: std::path::PathBuf,
    shadow_cert: std::path::PathBuf,
    shadow_key: std::path::PathBuf,
    first: Pair,
    second: Pair,
}
impl Sources {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config.json");
        let cert_path = directory.path().join("client.crt");
        let key_path = directory.path().join("client.key");
        let ca_path = directory.path().join("ca.crt");
        let shadow_cert = directory.path().join("shadow.crt");
        let shadow_key = directory.path().join("shadow.key");
        let first = rcgen::generate_simple_self_signed(vec!["proxy.test".into()]).unwrap();
        let second = rcgen::generate_simple_self_signed(vec!["proxy.test".into()]).unwrap();
        Self {
            directory,
            path,
            cert_path,
            key_path,
            ca_path,
            shadow_cert,
            shadow_key,
            first,
            second,
        }
    }
    fn prepare(&self) -> Value {
        for cert in [&self.cert_path, &self.ca_path, &self.shadow_cert] {
            std::fs::write(cert, self.first.cert.pem()).unwrap();
        }
        for key in [&self.key_path, &self.shadow_key] {
            std::fs::write(key, self.first.signing_key.serialize_pem()).unwrap();
        }
        json!([
            {"pem": "outbound-cert", "path": self.cert_path},
            {"pem": "roots", "path": self.ca_path},
            {"address": available_address().to_string(), "protocol": {"type": "tls",
                "default_tls_target": {"cert": self.first.cert.pem(), "key": self.first.signing_key.serialize_pem(),
                    "client_ca_certs": "roots", "protocol": {"type": "socks"}},
                "shadowtls_targets": {"shadow.test": {"password": "test",
                    "handshake": {"cert": self.shadow_cert, "key": self.shadow_key}, "protocol": {"type": "socks"}}}},
                "rules": [{"masks": "0.0.0.0/0", "action": "allow", "client_chain": [{
                    "address": "127.0.0.1:9", "protocol": {"type": "tls", "cert": "outbound-cert", "key": self.key_path,
                        "protocol": {"type": "socks"}}
                }]}]}
        ])
    }
    async fn debounce(&self, child: &mut Process) {
        std::fs::write(&self.cert_path, self.second.cert.pem()).unwrap();
        assert_no_reload(child, Duration::from_millis(3500), "first write debounce").await;
        std::fs::write(&self.key_path, self.second.signing_key.serialize_pem()).unwrap();
        assert_no_reload(child, Duration::from_secs(4), "second write debounce").await;
        child.wait_for("Servers ready").await;

        std::fs::write(&self.key_path, self.first.signing_key.serialize_pem()).unwrap();
        child.wait_for("Reload rejected").await;
        std::fs::write(&self.key_path, self.second.signing_key.serialize_pem()).unwrap();
        child.wait_for("Servers ready").await;
    }
    async fn replace_pems(&self, child: &mut Process) {
        std::fs::write(&self.ca_path, "incomplete").unwrap();
        child.wait_for("Reload rejected").await;
        let replacement = self.directory.path().join("next.crt");
        std::fs::write(&replacement, self.second.cert.pem()).unwrap();
        std::fs::rename(&replacement, &self.ca_path).unwrap();
        child.wait_for("Servers ready").await;

        std::fs::write(&self.shadow_cert, self.second.cert.pem()).unwrap();
        std::fs::write(&self.shadow_key, self.second.signing_key.serialize_pem()).unwrap();
        child.wait_for("Servers ready").await;

        std::fs::remove_file(&self.key_path).unwrap();
        child.wait_for("Reload rejected").await;
        std::fs::write(&self.key_path, self.second.signing_key.serialize_pem()).unwrap();
        child.wait_for("Servers ready").await;
    }
    async fn switch_key(&self, child: &mut Process, config: &mut Value) -> std::path::PathBuf {
        let missing = self.directory.path().join("new/client.key");
        config[2]["rules"][0]["client_chain"][0]["protocol"]["key"] = json!(missing);
        write_config(&self.path, config);
        child.wait_for("Reload rejected").await;
        std::fs::create_dir(missing.parent().unwrap()).unwrap();
        std::fs::write(&missing, self.second.signing_key.serialize_pem()).unwrap();
        child.wait_for("Servers ready").await;
        missing
    }
    async fn detach(&self, child: &mut Process, config: &mut Value, missing: std::path::PathBuf) {
        config[2]["rules"] = json!(["allow-all-direct"]);
        config.as_array_mut().unwrap().remove(0);
        write_config(&self.path, config);
        child.wait_for("Servers ready").await;
        std::fs::write(&self.cert_path, "removed dependency").unwrap();
        std::fs::write(&missing, "removed dependency").unwrap();
        assert_no_reload(child, Duration::from_millis(5500), "removed dependencies").await;
        child.signal(libc::SIGTERM);
        assert!(child.exit().await.success());
    }
    async fn no_reload(&self) {
        let mut child = Process::start(&self.path, &["--no-reload"]);
        child.wait_for("Servers ready").await;
        std::fs::write(&self.ca_path, "incomplete").unwrap();
        assert_no_reload(&mut child, Duration::from_millis(5500), "disabled reload").await;
        child.signal(libc::SIGHUP);
        child.wait_for("Reload rejected").await;
        std::fs::write(&self.ca_path, self.second.cert.pem()).unwrap();
        child.signal(libc::SIGHUP);
        child.wait_for("Servers ready").await;
        child.signal(libc::SIGTERM);
        assert!(child.exit().await.success());
    }
}
