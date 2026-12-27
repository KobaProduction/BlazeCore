use super::*;

pub(super) async fn start(kind: Kind, port: u16, config: Value) -> Peer {
    start_options(kind, port, config, kind.binary(), None).await
}

pub(super) async fn start_options(
    kind: Kind,
    port: u16,
    mut config: Value,
    binary: PathBuf,
    go_debug: Option<&str>,
) -> Peer {
    let port_reservation = reserve(port).await;
    let mut readiness = prepare_readiness(kind, &mut config).await;
    let socks_reservation = readiness
        .as_ref()
        .and_then(|(socks, _, _)| take_port_reservation(*socks));
    let (directory, path) = peer_config(kind, config);
    let mut command = peer_command(kind, binary, &directory, &path, go_debug);
    // Keep readiness listeners from claiming peer ports before the child starts.
    drop((port_reservation, socks_reservation));
    let child = command.spawn().unwrap();
    let mut peer = Peer {
        process: ProcessGuard::new(child, format!("vless-{kind:?}")),
        directory,
    };
    wait_peer(&mut peer, port, &readiness).await;
    if let Some((_, _, task)) = &mut readiness {
        task.stop().await;
    }
    peer
}

async fn reserve(port: u16) -> PortReservation {
    match take_port_reservation(port) {
        Some(reservation) => reservation,
        None => reserve_peer_port(port)
            .await
            .unwrap_or_else(|error| panic!("reserve peer port {port}: {error}")),
    }
}

async fn prepare_readiness(kind: Kind, config: &mut Value) -> Readiness {
    // Mihomo opens listeners before its tunnel becomes Running. A separate
    // direct route probes readiness without warming any native ticket cache.
    if kind == Kind::Mihomo {
        let (target, _, task) = echo().await;
        let socks = match config["socks-port"].as_u64() {
            Some(port) => port as u16,
            None => free_port().await,
        };
        config["socks-port"] = json!(socks);
        config["allow-lan"] = json!(true);
        config["bind-address"] = json!("0.0.0.0");
        config["rules"]
            .as_array_mut()
            .unwrap()
            .insert(0, json!(format!("DST-PORT,{target},DIRECT")));
        Some((socks, target, task))
    } else {
        None
    }
}

fn peer_config(kind: Kind, config: Value) -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::Builder::new()
        .prefix("vless-peer-")
        .tempdir_in(std::env::var_os("HOME").unwrap())
        .unwrap();
    let path = directory.path().join("config.json");
    let source = if kind == Kind::BlazeCore {
        blazecore_test_support::config::to_string(&config).unwrap()
    } else {
        config.to_string()
    };
    std::fs::write(&path, source).unwrap();
    (directory, path)
}

fn peer_command(
    kind: Kind,
    binary: PathBuf,
    directory: &tempfile::TempDir,
    path: &std::path::Path,
    go_debug: Option<&str>,
) -> Command {
    let log = std::fs::File::create(directory.path().join("peer.log")).unwrap();
    let mut command = Command::new(binary);
    arguments(&mut command, kind, directory, path);
    if let Some(value) = go_debug {
        command.env("GODEBUG", value);
    }
    command
        .env("GOMAXPROCS", "1")
        .env("RUST_LOG", "blazecore=debug,shoes=debug")
        .stdin(Stdio::null())
        .stdout(log.try_clone().unwrap())
        .stderr(log);
    command
}

fn arguments(
    command: &mut Command,
    kind: Kind,
    directory: &tempfile::TempDir,
    path: &std::path::Path,
) {
    match kind {
        Kind::BlazeCore => {
            command.args(["--threads", "1", "--no-reload"]);
            command.arg(path);
        }
        Kind::Xray | Kind::SingBox => {
            command.args(["run", "-c"]).arg(path);
        }
        Kind::Mihomo => {
            command.arg("-d").arg(directory.path()).arg("-f").arg(path);
        }
    }
}

async fn probe(readiness: &Readiness) -> bool {
    let Some((socks, target, _)) = readiness else {
        return true;
    };
    matches!(
        timeout(
            Duration::from_millis(200),
            exchange(*socks, *target, b"ready")
        )
        .await,
        Ok(Ok(()))
    )
}

async fn wait_peer(peer: &mut Peer, port: u16, readiness: &Readiness) {
    timeout(LIMIT, async {
        loop {
            assert!(
                peer.process.try_wait().unwrap().is_none(),
                "peer exited: {}",
                peer.logs()
            );
            if TcpStream::connect(("127.0.0.1", port)).await.is_ok() && probe(readiness).await {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("peer startup timed out: {}", peer.logs()));
}

pub(super) async fn reserve_peer_port(port: u16) -> io::Result<PortReservation> {
    let tcp = TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, port)).await?;
    let port = tcp.local_addr()?.port();
    // SOCKS and QUIC peers also bind UDP on this port.
    let udp = tokio::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, port)).await?;
    Ok((tcp.into_std()?, udp.into_std()?))
}

pub(super) fn take_port_reservation(port: u16) -> Option<PortReservation> {
    PEER_PORTS
        .lock()
        .unwrap()
        .iter_mut()
        .find(|allocated| allocated.port == port)
        .and_then(|allocated| allocated.reservation.take())
}

pub(super) async fn free_port() -> u16 {
    for _ in 0..100 {
        match reserve_peer_port(0).await {
            Ok(reservation) => {
                if let Some(port) = remember_reservation(reservation) {
                    return port;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => continue,
            Err(error) => panic!("reserve peer port: {error}"),
        }
    }
    panic!("could not find a free TCP/UDP port");
}
fn remember_reservation(reservation: PortReservation) -> Option<u16> {
    let port = reservation.0.local_addr().unwrap().port();
    let mut allocated = PEER_PORTS.lock().unwrap();
    if allocated.iter().any(|allocated| allocated.port == port) {
        return None;
    }
    allocated.push(PeerPort {
        port,
        reservation: Some(reservation),
    });
    Some(port)
}

type Readiness = Option<(u16, u16, Task)>;
