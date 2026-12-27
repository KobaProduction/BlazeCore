use super::*;
const PROCESS_TEST_CONFIG: &str = "/run/process-test.json";

pub(super) async fn process_recovery(port: u16, redirect: bool) -> io::Result<()> {
    let config = process_config(port, redirect)?;
    let (marker_address, _marker_tcp, _marker_udp) = start_process_recovery_marker().await?;
    let (connection, handle, _) = rtnetlink::new_connection().map_err(io::Error::other)?;
    let _connection = AbortOnDropHandle::new(tokio::spawn(connection));
    for shutdown_signal in [libc::SIGTERM, libc::SIGKILL] {
        check_process_recovery(
            &config,
            marker_address,
            &handle,
            ProcessMode { port, redirect },
            shutdown_signal,
        )
        .await?;
    }
    Ok(())
}

async fn start_process_recovery_marker() -> io::Result<(
    std::net::SocketAddr,
    AbortOnDropHandle<()>,
    AbortOnDropHandle<()>,
)> {
    let marker = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let marker_address = marker.local_addr()?;
    let marker_udp = tokio::net::UdpSocket::bind(marker_address).await?;
    let marker_tcp = tcp_recovery_marker(marker);
    let marker_udp = AbortOnDropHandle::new(tokio::spawn(async move {
        let mut bytes = [0; 128];
        loop {
            let (_, peer) = marker_udp.recv_from(&mut bytes).await.unwrap();
            marker_udp.send_to(b"changed", peer).await.unwrap();
        }
    }));
    Ok((marker_address, marker_tcp, marker_udp))
}

fn tcp_recovery_marker(marker: tokio::net::TcpListener) -> AbortOnDropHandle<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    AbortOnDropHandle::new(tokio::spawn(async move {
        loop {
            let (mut stream, _) = marker.accept().await.unwrap();
            let mut bytes = [0; 7];
            stream.read_exact(&mut bytes).await.unwrap();
            stream.write_all(b"changed").await.unwrap();
        }
    }))
}

async fn check_process_recovery(
    config: &serde_json::Value,
    marker_address: std::net::SocketAddr,
    handle: &rtnetlink::Handle,
    ProcessMode { port, redirect }: ProcessMode,
    shutdown_signal: libc::c_int,
) -> io::Result<()> {
    write_process_test_config(config)?;
    let mut process = RecoveryProcess::start(port, shutdown_signal).await?;
    let index = process_tun_index(handle).await?;
    let original_identity = process_identity()?;
    process
        .check_traffic("initial activation", b"process")
        .await?;
    process.reject_topology_reload(config).await?;
    process
        .change_routes(config, marker_address, &original_identity)
        .await?;
    process
        .restore_routes(config, &original_identity, handle, index)
        .await?;
    process
        .profile_reload(redirect, config, &original_identity)
        .await?;
    process.stop_and_recover(handle).await
}

fn write_process_test_config(config: &serde_json::Value) -> io::Result<()> {
    std::fs::write(
        PROCESS_TEST_CONFIG,
        blazecore_test_support::config::to_string(&vec![config]).map_err(io::Error::other)?,
    )
}

async fn wait_process_line(
    reader: &mut (impl tokio::io::AsyncBufRead + Unpin),
    expected: &str,
) -> io::Result<()> {
    tokio::time::timeout(Duration::from_secs(15), read_process_line(reader, expected)).await?
}
async fn read_process_line(
    reader: &mut (impl tokio::io::AsyncBufRead + Unpin),
    expected: &str,
) -> io::Result<()> {
    use tokio::io::AsyncBufReadExt;
    let mut line = String::new();
    let mut output = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line).await? == 0 {
            return Err(io::Error::other(format!(
                "process exited before {expected}; captured output:\n{}",
                output.trim_end()
            )));
        }
        if line.contains(expected) {
            return Ok(());
        }
        if output.len().saturating_add(line.len()) <= 16 * 1024 {
            output.push_str(&line);
        }
    }
}

fn process_identity() -> io::Result<serde_json::Value> {
    let links: serde_json::Value =
        serde_json::from_str(&run("ip", &["-j", "link", "show", "blazecore0"])?)?;
    let tables: serde_json::Value = serde_json::from_str(&run("nft", &["-j", "list", "tables"])?)?;
    let tables: Vec<_> = tables["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|entry| entry["table"]["name"].as_str())
        .filter(|name| name.starts_with("blazecore_"))
        .collect();
    assert_eq!(tables.len(), 1);
    let firewall: serde_json::Value =
        serde_json::from_str(&run("nft", &["-j", "list", "table", "inet", tables[0]])?)?;
    let ports = redirect_ports(&firewall);
    Ok(
        json!({"ifindex": links[0]["ifindex"], "alias": links[0]["ifalias"],
        "table": tables[0], "ports": ports}),
    )
}

async fn process_tun_index(handle: &rtnetlink::Handle) -> io::Result<u32> {
    Ok(routes::link(handle, "blazecore0")
        .await?
        .unwrap()
        .header
        .index)
}

struct RecoveryProcess {
    child: tokio::process::Child,
    stdout: tokio::io::BufReader<tokio::process::ChildStdout>,
    stderr: tokio::io::BufReader<tokio::process::ChildStderr>,
    port: u16,
    shutdown_signal: libc::c_int,
}

impl RecoveryProcess {
    async fn change_routes(
        &mut self,
        config: &serde_json::Value,
        marker_address: std::net::SocketAddr,
        original_identity: &serde_json::Value,
    ) -> io::Result<()> {
        let mut candidate = config.clone();
        candidate["rules"][0]["override_address"] = json!(marker_address.to_string());
        self.rollback_invalid_descriptor(&candidate, original_identity)
            .await?;
        self.reload_routes(&candidate, original_identity).await?;
        Ok(())
    }
    async fn start(port: u16, shutdown_signal: libc::c_int) -> io::Result<Self> {
        use tokio::io::AsyncReadExt;
        let mut child = spawn_process()?;
        let mut stdout = tokio::io::BufReader::new(child.stdout.take().unwrap());
        let mut stderr = tokio::io::BufReader::new(child.stderr.take().unwrap());
        if let Err(error) = wait_process_line(&mut stdout, "Servers ready").await {
            let mut diagnostic = String::new();
            let read = stderr.read_to_string(&mut diagnostic);
            tokio::time::timeout(Duration::from_secs(1), read).await??;
            return Err(io::Error::other(format!("{error}: {diagnostic}")));
        }
        Ok(Self {
            child,
            stdout,
            stderr,
            port,
            shutdown_signal,
        })
    }

    fn signal(&self, signal: libc::c_int) {
        assert_eq!(
            unsafe { libc::kill(self.child.id().unwrap() as i32, signal) },
            0
        );
    }

    async fn check_traffic(&mut self, phase: &str, payload: &[u8; 7]) -> io::Result<()> {
        captured_process_traffic(
            &mut self.child,
            phase,
            self.shutdown_signal,
            self.port,
            payload,
        )
        .await
    }

    async fn reject_topology_reload(&mut self, config: &serde_json::Value) -> io::Result<()> {
        let mut changed = config.clone();
        changed["mtu"] = json!(1400);
        write_process_test_config(&changed)?;
        self.signal(libc::SIGHUP);
        wait_process_line(
            &mut self.stderr,
            "Reload rejected; current servers retained",
        )
        .await?;
        self.check_traffic("rejected topology reload", b"process")
            .await
    }

    async fn rollback_invalid_descriptor(
        &mut self,
        candidate: &serde_json::Value,
        original_identity: &serde_json::Value,
    ) -> io::Result<()> {
        write_invalid_candidate(candidate)?;
        self.signal(libc::SIGHUP);
        self.await_restored().await?;
        // Both the failed candidate and rollback must start the retained TUN.
        for _ in 0..2 {
            wait_process_line(&mut self.stdout, "Starting TUN server on device blazecore0").await?;
        }
        assert!(self.child.try_wait()?.is_none());
        assert_eq!(process_identity()?, *original_identity);
        self.check_traffic("rollback after invalid descriptor", b"process")
            .await
    }

    async fn await_restored(&mut self) -> io::Result<()> {
        if let Err(error) = wait_process_line(
            &mut self.stderr,
            "Reload rejected; previous servers restored",
        )
        .await
        {
            let status = self.child.try_wait()?;
            return Err(io::Error::other(format!(
                "{error}; child status: {status:?}"
            )));
        }
        Ok(())
    }

    async fn reload_routes(
        &mut self,
        candidate: &serde_json::Value,
        original_identity: &serde_json::Value,
    ) -> io::Result<()> {
        write_process_test_config(candidate)?;
        self.signal(libc::SIGHUP);
        wait_process_line(&mut self.stdout, "Servers ready").await?;
        assert_eq!(process_identity()?, *original_identity);
        self.check_traffic("successful route reload", b"changed")
            .await
    }

    async fn restore_routes(
        &mut self,
        config: &serde_json::Value,
        original_identity: &serde_json::Value,
        handle: &rtnetlink::Handle,
        index: u32,
    ) -> io::Result<()> {
        write_process_test_config(config)?;
        self.signal(libc::SIGHUP);
        wait_process_line(&mut self.stdout, "Servers ready").await?;
        assert_eq!(process_tun_index(handle).await?, index);
        assert_eq!(process_identity()?, *original_identity);
        self.check_traffic("restored original routes", b"process")
            .await
    }

    async fn profile_reload(
        &mut self,
        redirect: bool,
        config: &serde_json::Value,
        original_identity: &serde_json::Value,
    ) -> io::Result<()> {
        if outbound_profile::should_run(redirect, self.shutdown_signal) {
            let fixture = outbound_profile::Fixture::prepare()?;
            for profiled in [true, false] {
                fixture.write_config(PROCESS_TEST_CONFIG, config, profiled)?;
                self.signal(libc::SIGHUP);
                wait_process_line(&mut self.stdout, "Servers ready").await?;
                assert_eq!(process_identity()?, *original_identity);
                fixture.exchange(profiled).await?;
            }
        }
        Ok(())
    }

    async fn stop_and_recover(mut self, handle: &rtnetlink::Handle) -> io::Result<()> {
        self.signal(self.shutdown_signal);
        let status = tokio::time::timeout(Duration::from_secs(15), self.child.wait()).await??;
        assert_eq!(status.success(), self.shutdown_signal == libc::SIGTERM);
        assert!(routes::link(handle, "blazecore0").await?.is_none());
        if self.shutdown_signal == libc::SIGTERM {
            assert!(Journal::lock()?.load()?.is_none());
            assert_no_owned_firewall()?;
        }
        cleanup().await?;
        cleanup().await?;
        assert!(Journal::lock()?.load()?.is_none());
        assert_no_owned_firewall()?;
        Ok(())
    }
}

fn process_config(port: u16, redirect: bool) -> io::Result<serde_json::Value> {
    let mut config = serde_json::to_value(configuration(redirect))?;
    if std::env::var_os("BLAZECORE_RESOLVED_ROOT").is_some() {
        config["auto_dns"] = json!(true);
        config["dns_hijack"] = json!(true);
    }
    config["rules"] = json!([{"masks":["0.0.0.0/0", "::/0"], "action":"allow", "override_address":format!("127.0.0.1:{port}")}]);
    Ok(config)
}
struct ProcessMode {
    port: u16,
    redirect: bool,
}
pub(super) fn redirect_ports(firewall: &serde_json::Value) -> Vec<u64> {
    firewall["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|entry| entry["rule"]["expr"].as_array())
        .flatten()
        .filter_map(|expr| expr["redirect"]["port"].as_u64())
        .collect()
}
fn spawn_process() -> io::Result<tokio::process::Child> {
    tokio::process::Command::new(std::env::current_exe()?)
        .env("BLAZECORE_MANAGED_PROCESS_CONFIG", PROCESS_TEST_CONFIG)
        .args(KERNEL_TEST_ARGS)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
}
fn write_invalid_candidate(candidate: &serde_json::Value) -> io::Result<()> {
    // The invalid descriptor fails only after the managed candidate has started.
    std::fs::write(
        PROCESS_TEST_CONFIG,
        blazecore_test_support::config::to_string(&[
            candidate.clone(),
            json!({"device_fd": -1, "rules": "allow-all-direct"}),
        ])
        .map_err(io::Error::other)?,
    )
}
